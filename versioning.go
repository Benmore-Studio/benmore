//go:build !cli

package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// VersionedConfig holds the list of tables with content versioning enabled.
type VersionedConfig struct {
	Tables []string
	// Derived holds, per table, the columns a same-row computed field writes.
	// It never comes from app.yaml: withComputedVersionMaintenance fills it
	// from computed.yaml so the history trigger can tell a recalculation from
	// a change.
	Derived map[string][]string
}

// withComputedVersionMaintenance returns config with the computed columns of
// its tables attached. Every installer of history triggers runs after the
// computed triggers of the same generation, so both describe one config.
func withComputedVersionMaintenance(config *VersionedConfig, computed *ComputedFieldConfig) *VersionedConfig {
	if config == nil {
		return nil
	}
	next := &VersionedConfig{Tables: config.Tables}
	for _, table := range config.Tables {
		if cols := computedExprColumns(computed, table); len(cols) != 0 {
			if next.Derived == nil {
				next.Derived = map[string][]string{}
			}
			next.Derived[table] = cols
		}
	}
	return next
}

// LoadVersionedConfig reads the versioned: section from app.yaml.
func LoadVersionedConfig(dir string) *VersionedConfig {
	data, err := os.ReadFile(dir + "/app.yaml")
	if err != nil {
		return nil
	}
	return parseVersionedConfig(data)
}

func parseVersionedConfig(data []byte) *VersionedConfig {
	var raw map[string]any
	if err := decodeConfigYAML(data, &raw); err != nil {
		return nil
	}
	config, _ := parseVersionedSection(raw["versioned"])
	return config
}

// Startup/reload and write validation use the same section parser as on-demand
// consumers, so a malformed replacement cannot silently disable history.
//
// History is kept for the app's own tables only. A framework table in the
// list is dropped here, for every consumer: no history table, no trigger and
// no versions route exists for it (config_framework_tables.go; the write gate
// refuses the entry and the load logs it).
func parseVersionedSection(value any) (*VersionedConfig, error) {
	if value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("app.yaml: versioned must be a list of table names")
	}
	if len(items) == 0 {
		return nil, nil
	}
	config := &VersionedConfig{Tables: make([]string, 0, len(items))}
	seen := make(map[string]bool, len(items))
	for i, item := range items {
		table, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("app.yaml: versioned[%d] must be a table name", i)
		}
		if err := configIdentError(fmt.Sprintf("app.yaml: versioned[%d]", i), table); err != nil {
			return nil, err
		}
		if frameworkOwnedTableName(table) {
			continue
		}
		identity := sqliteIdentifierFold(table)
		if seen[identity] {
			return nil, fmt.Errorf("app.yaml: versioned repeats table %q", table)
		}
		seen[identity] = true
		config.Tables = append(config.Tables, table)
	}
	if len(config.Tables) == 0 {
		return nil, nil
	}
	return config, nil
}

// RegisterVersioningAPI sets up version history and revert endpoints.
func RegisterVersioningAPI(mux appRouteRegistrar, app *App, config *VersionedConfig) {
	if config == nil {
		return
	}

	for _, table := range config.Tables {
		t := table
		// The name becomes a route pattern; InstallVersioningTriggers logged it.
		if !membershipIdentRe.MatchString(t) {
			continue
		}

		// GET /api/{table}/{id}/versions - list all versions
		mux.HandleFunc(fmt.Sprintf("GET /api/%s/{id}/versions", t), func(w http.ResponseWriter, r *http.Request) {
			handleListVersions(w, r, app, t)
		})

		// GET /api/{table}/{id}/versions/{version} - get a specific version
		mux.HandleFunc(fmt.Sprintf("GET /api/%s/{id}/versions/{version}", t), func(w http.ResponseWriter, r *http.Request) {
			handleGetVersion(w, r, app, t)
		})

		// POST /api/{table}/{id}/revert/{version} - revert to a specific version
		mux.HandleFunc(fmt.Sprintf("POST /api/%s/{id}/revert/{version}", t), func(w http.ResponseWriter, r *http.Request) {
			handleRevert(w, r, app, t)
		})

		log.Printf("  versioning: %s (history + revert API)", t)
	}
}

func handleListVersions(w http.ResponseWriter, r *http.Request, app *App, table string) {
	if tableOpOff(app, table, OpRead) {
		writeUnmatchedAPINotFound(w)
		return
	}
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if !EnforceCRUDAccess(w, r, app, table, OpRead, 0) {
		return
	}

	id := r.PathValue("id")

	if err := checkScope(session, table, "read"); err != nil {
		httpJSON(w, http.StatusForbidden, scopeDeniedBody(err))
		return
	}

	// Verify the user can access this row (same scoping as handleRead)
	if !requireRowAccess(w, r, app, table, id, session, "not found") {
		return
	}

	scope, scopeArgs := versionSnapshotScope(app, table, session)
	rows, err := queryNativeRowsWith(app.DB, app, table,
		fmt.Sprintf("SELECT _version, _valid_from, _valid_to, _changed_by, _change_type FROM %s WHERE id = ?%s ORDER BY _version DESC", historyFrom(table), scope),
		append([]any{id}, scopeArgs...)...,
	)
	if err != nil {
		serverErrorJSON(w, r, app, table+" versions", err, "version query failed")
		return
	}
	// The listing reveals who changed the row and when; audited tables
	// record it.
	if IsReadAudited(app, table) {
		if err := LogReadAccess(app, r, table, id, "versions", session); err != nil {
			readAuditRefused(w, r, app, table, err)
			return
		}
	}

	if rows == nil {
		rows = []map[string]any{}
	}
	httpJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"versions": rows,
	})
}

func handleGetVersion(w http.ResponseWriter, r *http.Request, app *App, table string) {
	if tableOpOff(app, table, OpRead) {
		writeUnmatchedAPINotFound(w)
		return
	}
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if !EnforceCRUDAccess(w, r, app, table, OpRead, 0) {
		return
	}

	id := r.PathValue("id")

	if err := checkScope(session, table, "read"); err != nil {
		httpJSON(w, http.StatusForbidden, scopeDeniedBody(err))
		return
	}

	if !requireRowAccess(w, r, app, table, id, session, "not found") {
		return
	}

	version := r.PathValue("version")
	historyTable := table + "_history"

	// Use history table's actual columns - source table may have columns added after history was created
	historyCols, err := GetTableColumns(app.DB, historyTable)
	if err != nil {
		serverErrorJSON(w, r, app, table+" versions", err, "version query failed")
		return
	}
	var colNames []string
	for _, col := range historyCols {
		colNames = append(colNames, quoteColumn(table, col.Name)) // historyFrom aliases the history table as table
	}
	if len(colNames) == 0 {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "version not found"})
		return
	}

	scope, scopeArgs := versionSnapshotScope(app, table, session)
	rows, err := queryNativeRowsWith(app.DB, app, table,
		fmt.Sprintf("SELECT %s FROM %s WHERE id = ? AND _version = ?%s", strings.Join(colNames, ", "), historyFrom(table), scope),
		append([]any{id, version}, scopeArgs...)...,
	)
	if err != nil {
		serverErrorJSON(w, r, app, table+" versions", err, "version query failed")
		return
	}
	if len(rows) == 0 {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "version not found"})
		return
	}

	// Mask encrypted columns with the caller's role, same as the live read
	// path (crud_read.go handleRead). The history row mirrors the source table's
	// columns and QueryRows decrypts the ciphertext-at-rest, so without this a
	// caller who can read the row but is NOT in the column's unmask_roles would
	// recover the plaintext through version history. The history table shares
	// the source table's encrypted-field config (same column names).
	sanitizeResponseRows(app, table, rows, session)
	// ?fields= as on the live single-row read (crud_read.go), after masking.
	projectResponseRows(rows, crudSelectFields(r, app, table, "*"))
	// A version snapshot is the row's past content: an audited table
	// records the read like a live GET.
	if IsReadAudited(app, table) {
		if err := LogReadAccess(app, r, table, id, "version", session); err != nil {
			readAuditRefused(w, r, app, table, err)
			return
		}
	}
	httpJSON(w, http.StatusOK, rows[0])
}

func handleRevert(w http.ResponseWriter, r *http.Request, app *App, table string) {
	if tableOpOff(app, table, OpRead) || tableOpOff(app, table, OpUpdate) {
		writeUnmatchedAPINotFound(w)
		return
	}
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}

	// A table the caller may not read answers the unmatched-route 404 before
	// any CSRF, scope or row message, so the answer does not tell a real
	// table from a name that matches nothing.
	if !tableReadGateFor(app, table, session) {
		writeUnmatchedAPINotFound(w)
		return
	}

	if !isBearerAuth(r) && !validateCSRF(r) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid CSRF token"})
		return
	}

	id := r.PathValue("id")

	if err := checkScope(session, table, "write"); err != nil {
		httpJSON(w, http.StatusForbidden, scopeDeniedBody(err))
		return
	}

	if !requireRowAccess(w, r, app, table, id, session, "not found") {
		return
	}
	version := r.PathValue("version")

	// Restore the source columns the version has (see revertSnapshotColumns).
	cols, _ := GetTableColumns(app.DB, table)
	historyCols, _ := GetTableColumns(app.DB, table+"_history")
	restore, notInVersion := revertSnapshotColumns(cols, historyCols)
	if len(restore) == 0 {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "version not found"})
		return
	}
	colNames := make([]string, 0, len(restore))
	for _, col := range restore {
		colNames = append(colNames, quoteColumn(table, col.Name)) // historyFrom aliases the history table as table
	}

	// Fetch the historical version
	// A snapshot the caller could not have read (pre-transfer owner or
	// tenant) is "not found": reverting to it would copy that content into
	// the row the caller now reads.
	selectCols := strings.Join(colNames, ", ")
	scope, scopeArgs := versionSnapshotScope(app, table, session)
	rows, err := queryNativeRowsWith(app.DB, app, table,
		fmt.Sprintf("SELECT %s FROM %s WHERE id = ? AND _version = ?%s", selectCols, historyFrom(table), scope),
		append([]any{id, version}, scopeArgs...)...,
	)
	if err != nil {
		serverErrorJSON(w, r, app, table+" revert", err, "version query failed")
		return
	}
	if len(rows) == 0 {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "version not found"})
		return
	}

	versionRow := rows[0]
	// History gains a column added to the source with NULL for every older
	// version, so NULL under a column the table now declares NOT NULL means
	// the version predates it. Copying that NULL would fail the whole revert.
	for _, col := range restore {
		if v, ok := versionRow[col.Name]; col.NotNull && ok && versionedValueIsNull(v) {
			delete(versionRow, col.Name)
			notInVersion = append(notInVersion, col.Name)
		}
	}
	// A revert restores every column except command-owned ones, which only
	// their command may change; they keep their current value.
	skippedOwned := stripOwnedFields(app, table, versionRow)
	// Hidden credential columns keep their current value too (see
	// revertHiddenColumn).
	for column := range versionRow {
		if revertHiddenColumn(app, table, column) {
			delete(versionRow, column)
		}
	}
	kept := revertKeptColumns(app, table, cols, skippedOwned, notInVersion)

	// Reverts are updates, including write policy, edit ACLs, locks, validators,
	// protected columns, membership, before/after hooks, audit and broadcasts.
	// Reuse the transaction pipeline rather than issuing a privileged raw UPDATE.
	// The update writes only the columns the revert changes (revertChanges).
	result := newFlowResponseBuffer()
	executeCRUDTransaction(result, r, app, []transactionOp{{
		Table: table, Action: "update", ID: id, Data: revertChanges(app, session, table, id, versionRow),
	}})
	if result.status != http.StatusOK {
		result.flushTo(w)
		return
	}
	LogAudit(app, "revert", table, id, session,
		map[string]any{"_reverted_to_version": version}, nil)
	appendHXTrigger(w, "benmore:changed")

	if skippedOwned == nil {
		skippedOwned = []string{}
	}
	if kept == nil {
		kept = []revertKept{}
	}
	httpJSON(w, http.StatusOK, map[string]any{
		"status":              "reverted",
		"id":                  id,
		"reverted_to_version": version,
		"owned_fields_kept":   skippedOwned,
		"kept":                kept,
	})
}

// revertChanges narrows a version's columns to the ones a revert changes:
// those the update pipeline writes whose value in the version differs from
// the row's current value. The update's before-hooks read the columns it
// writes as {{_submitted}}, so a revert that sent every column of the version
// would look like a request setting all of them, and a hook that refuses a
// caller-set column would refuse every revert of the table, whatever the
// version changed. A column left out here is not written at
// all, so a hook is told about every column whose value the revert changes;
// one that changes after this read is left at its newer value.
//
// The current row is read like the version (same declared column types, same
// decryption), so equal values compare equal; anything else counts as a
// change. Columns the pipeline drops are not changes: protected ones
// (protectedUpdateFields) and an encrypted value that is the caller's mask
// or the decrypt-failure placeholder (maskedEchoFields). When nothing is
// left, the version's columns are written as they are: an update
// needs a column to write, and that write still runs the pipeline's checks
// and records the revert.
func revertChanges(app *App, session *Session, table, id string, versionRow map[string]any) map[string]any {
	rows, err := queryNativeRowsWith(app.DB, app, table,
		fmt.Sprintf("SELECT * FROM main.%s WHERE id = ?", quoteIdent(table)), id)
	if err != nil || len(rows) != 1 {
		return versionRow
	}
	current := rows[0]
	protected := protectedFields(protectedUpdateFields(app, table))
	echoes := maskedEchoFields(app.DB, app, session, table, current, versionRow)
	changes := make(map[string]any, len(versionRow))
	for column, value := range versionRow {
		if protected.has(column) || slices.Contains(echoes, column) {
			continue
		}
		if now, ok := current[column]; !ok || !revertSameValue(now, value) {
			changes[column] = value
		}
	}
	if len(changes) == 0 {
		return versionRow
	}
	return changes
}

// revertSameValue reports whether a version's value is the row's current one,
// both as scanned from columns of the same declared type.
func revertSameValue(current, version any) bool {
	if versionedValueIsNull(current) || versionedValueIsNull(version) {
		return versionedValueIsNull(current) && versionedValueIsNull(version)
	}
	return reflect.DeepEqual(current, version)
}

// revertSnapshotColumns splits the source table's non-key columns into those
// a revert reads from the version and those no version can hold: a column the
// history table lacks (added after history last reconciled) keeps its current
// value. The version snapshot records no column set of its own, so a column
// added later that history does carry is judged by its value in handleRevert.
func revertSnapshotColumns(cols, historyCols []Column) (restore []Column, notInVersion []string) {
	for _, col := range cols {
		if col.PK {
			continue // don't overwrite id
		}
		if !versionHasColumn(historyCols, col.Name) {
			notInVersion = append(notInVersion, col.Name)
			continue
		}
		restore = append(restore, col)
	}
	return restore, notInVersion
}

// revertKept is one column a revert left at its current value, and why.
type revertKept struct {
	Column string `json:"column"`
	Reason string `json:"reason"`
}

// revertHiddenColumn reports whether a revert leaves column at its current
// value because it is a hidden credential column (apiHiddenColumn: `*_token`,
// `*_secret`, `api_key`, ...). No response carries such a column, version
// snapshots included, so the reverting caller cannot see what the version
// holds; restoring it would let anyone who may edit the row bring back a token
// or secret that was rotated or revoked. App admins are no exception: they
// cannot read hidden columns either. A deliberate change of the value is an
// ordinary update that names it. Protected columns (a blind-index sibling,
// password_hash) are reported as protected, not hidden.
func revertHiddenColumn(app *App, table, column string) bool {
	return apiHiddenColumn(app, table, column)
}

// revertKeptColumns lists, sorted, the columns a revert did not take from the
// version: command-owned ones (only their command writes them), the workflow
// state column (it moves only through transitions), protected ownership,
// tenant, identity and derived columns (protectedUpdateFields: no update
// writes them), hidden credential columns (revertHiddenColumn), and columns
// the version predates. id, and updated_at (the revert's own write sets it),
// are not listed.
func revertKeptColumns(app *App, table string, cols []Column, owned, notInVersion []string) []revertKept {
	ownedSet := newProtectedFields(owned...)
	workflowSet := newProtectedFields(workflowProtectedFields(app, table)...)
	protected := protectedFields(protectedUpdateFields(app, table))
	absent := newProtectedFields(notInVersion...)
	kept := []revertKept{}
	for _, col := range cols {
		reason := ""
		switch {
		case col.PK || identIs(col.Name, "updated_at"):
		case ownedSet.has(col.Name):
			reason = "command_owned"
		case workflowSet.has(col.Name):
			reason = "workflow_state"
		case protected.has(col.Name):
			reason = "protected"
		case revertHiddenColumn(app, table, col.Name):
			reason = "hidden"
		case absent.has(col.Name):
			reason = "not_in_version"
		}
		if reason != "" {
			kept = append(kept, revertKept{Column: col.Name, Reason: reason})
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Column < kept[j].Column })
	return kept
}

// historyFrom names a table's history table ALIASED AS the source table, so
// a rowScopeClause predicate written for the source (unqualified columns, and
// member-of's `<table>.<col>` correlation) evaluates against each snapshot.
func historyFrom(table string) string {
	return quoteIdent(table+"_history") + " AS " + quoteIdent(table)
}

// versionSnapshotScope restricts history rows to snapshots the caller could
// have read: the canonical row scope (owner, tenant, membership, ACL grant)
// evaluated on the SNAPSHOT's own columns. Version history follows the row
// id, so without this a row moved to a new owner or tenant would hand its whole
// pre-transfer history to the new owner. Returns an " AND ..." suffix, empty
// for an admin who bypasses row scope (and for tables with no scope
// columns, where the current-row gate already decided). A history table that
// lacks a scope column fails the query - closed, not open.
func versionSnapshotScope(app *App, table string, session *Session) (string, []any) {
	pred, args, bypass := rowScopeClause(app, table, session, "view")
	if bypass || pred == "" {
		return "", nil
	}
	return " AND " + pred, args
}

// hasColumnInList checks if a column name exists in a slice of Column structs.
func hasColumnInList(cols []Column, name string) bool {
	for _, c := range cols {
		if c.Name == name {
			return true
		}
	}
	return false
}

// canAccessRow checks if the session user can READ a specific row. Delegates
// to the canonical rowScopeClause (access.go) so versioning, signed-URL
// authorization, locks, etc. all share ONE policy - act-as aware
// (IsAdminBypass + effective group + ACL). A separate copy built on
// IsAdmin() and the native group would let a stepped-in admin bypass
// scoping and would scope to the wrong tenant under act-as.
func canAccessRow(app *App, table string, id string, session *Session) bool {
	if session == nil {
		return false
	}
	// Access-MODE gate first (off/admin/role:/perm:). canAccessRowScoped only
	// does per-ROW scoping, which is empty for a table with no user_id/group
	// key - so without this an admin-only or role-gated UNSCOPED table would
	// leak through every canAccessRow caller that isn't already mode-gated:
	// /versions, /versions/{v}, /revert, record locks, and the ?as_of=
	// point-in-time read. The two callers that DO pre-gate (the main CRUD read
	// path via EnforceCRUDAccess, and signed-URL authorization) already
	// satisfy the mode, so this is a no-op for them.
	if !SessionCanAccessTable(app, table, OpRead, session) {
		return false
	}
	return canAccessRowScoped(app, table, id, session, "view")
}

// requireRowAccess is canAccessRow for a route: it answers 404 for a row the
// caller cannot read, and a server error when the row could not be looked up.
func requireRowAccess(w http.ResponseWriter, r *http.Request, app *App, table, id string, session *Session, missing string) bool {
	found := false
	if session != nil && SessionCanAccessTable(app, table, OpRead, session) {
		var err error
		if found, err = rowInScope(app, table, id, session, "view"); err != nil {
			serverErrorJSON(w, r, app, table+" read", err, "read failed")
			return false
		}
	}
	if !found {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": missing})
	}
	return found
}

// handlePointInTime returns the state of a row at a specific point in time.
// GET /api/{table}/{id}?as_of=2026-03-01T00:00:00Z
// Searches the version history for the version that was active at that timestamp.
func handlePointInTime(app *App, r *http.Request, table string, id string, asOf string, session *Session) (map[string]any, error) {
	var err error
	asOf, err = normalizePointInTime(asOf)
	if err != nil {
		return nil, err
	}
	historyTable := table + "_history"

	// A missing history table retains the native current-row fallback. Other
	// private query failures must not turn into a successful fallback read.
	tables, err := appMCPReadRows(app, r, "", "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name=? COLLATE NOCASE", historyTable)
	if err != nil {
		return nil, err
	}
	historyPresent := len(tables) > 0
	var rows []map[string]any
	if historyPresent {
		// Find the version that was valid at the given time
		rows, err = appMCPReadRows(app, r, table,
			"SELECT _version FROM "+quoteIdent(historyTable)+" WHERE id = ? AND _valid_from <= ? AND _valid_to > ? ORDER BY _version DESC LIMIT 1",
			id, asOf, asOf,
		)
	}
	if err != nil {
		return nil, err
	}
	if err == nil && len(rows) == 1 {
		// The state at as_of is a snapshot; it is returned only when the
		// caller could have read it then (same owner/tenant scope). Not
		// found otherwise - never the current row in its place.
		scope, scopeArgs := versionSnapshotScope(app, table, session)
		visible, verr := appMCPReadRows(app, r, table,
			fmt.Sprintf("SELECT * FROM %s WHERE id = ? AND _version = ? AND _valid_from <= ? AND _valid_to > ?%s", historyFrom(table), scope),
			append([]any{id, rows[0]["_version"], asOf, asOf}, scopeArgs...)...)
		if verr != nil {
			return nil, verr
		}
		if len(visible) == 0 {
			return nil, errNoVersionThen
		}
		rows = visible
	}
	if len(rows) == 0 {
		// If no history entry, maybe the current row was created before as_of and never updated
		scope, scopeArgs := versionSnapshotScope(app, table, session)
		if hasColumn(app, table, "deleted_at") {
			scope += " AND deleted_at IS NULL"
		}
		// Missing/pruned/inverted history is not evidence that today's value
		// existed earlier. Require the current state's latest known boundary.
		// Capture payload and raw boundaries in one SQLite snapshot. The driver
		// decodes malformed DATETIME values as zero time, so validation needs
		// raw text without changing the normal response representation.
		updated := "NULL"
		if hasColumn(app, table, "updated_at") {
			updated = "CAST(updated_at AS TEXT)"
		}
		expressions := []string{"CAST(created_at AS TEXT)", updated}
		if historyPresent {
			for _, column := range []string{"_valid_from", "_valid_to"} {
				expressions = append(expressions, "(SELECT CAST("+column+" AS TEXT) FROM "+quoteIdent(historyTable)+" WHERE id="+quoteIdent(table)+".id ORDER BY _version DESC LIMIT 1)")
			}
		}
		projection := "*"
		aliases := make([]string, len(expressions))
		for i, expression := range expressions {
			alias := fmt.Sprintf("_benmore_asof_boundary_%d", i)
			for hasColumn(app, table, alias) {
				alias += "_"
			}
			aliases[i] = alias
			projection += ", " + expression + " AS " + quoteIdent(alias)
		}
		currentRows, err := appMCPReadRows(app, r, table,
			fmt.Sprintf("SELECT %s FROM %s WHERE id = ? AND created_at <= ?%s", projection, quoteIdent(table), scope),
			append([]any{id, asOf}, scopeArgs...)...)
		if err != nil {
			return nil, err
		}
		if len(currentRows) == 0 {
			return nil, errNoVersionThen
		}
		boundaries := make([]any, len(aliases))
		for i, alias := range aliases {
			boundaries[i] = currentRows[0][alias]
			delete(currentRows[0], alias)
		}
		for _, boundary := range boundaries {
			if versionedValueIsNull(boundary) {
				continue
			}
			if _, valid := parseUpdateTimestamp(stringifyForCrypto(boundary)); !valid {
				return nil, errNoVersionThen
			}
		}
		start, known := versionLatestInstant(boundaries...)
		instant, valid := parseUpdateTimestamp(asOf)
		if !known || !valid || instant.Before(start) {
			return nil, errNoVersionThen
		}
		return currentRows[0], nil
	}
	return rows[0], nil
}

// errNoVersionThen answers a row that has no known state at as_of.
var errNoVersionThen = errors.New("no version found at that time")

var errInvalidPointInTime = errors.New("invalid as_of timestamp: use RFC3339 or a SQLite date/time")

// normalizePointInTime matches SQLite's UTC timestamp text used by the
// versioning triggers. Comparing RFC3339 directly puts 'T' after the stored
// space separator and can select today's row in place of a historical one.
// Keep fractions: truncating or rounding a query could cross a version boundary.
func normalizePointInTime(value string) (string, error) {
	instant, ok := crossFieldInstant(value)
	if !ok {
		return "", errInvalidPointInTime
	}
	return instant.UTC().Format("2006-01-02 15:04:05.999999999"), nil
}
