//go:build !cli

package main

// Write gates shared by every auto-CRUD create and update path (single row,
// batch, ingest, /api/_transaction): the mass-assignment protected set,
// foreign-key target visibility, and the redaction of database constraint
// errors. Keeping them in one place is what stops the bulk paths drifting
// from the single-row path.

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"

	sqlite3 "github.com/mattn/go-sqlite3"
)

// protectedFields is a set of column names a client may never write.
// Membership is case-insensitive, like SQLite identifiers: a column declared
// USER_ID is the same column as user_id to the scoping predicates, so it must
// be the same column to the mass-assignment guard too.
type protectedFields map[string]bool

func newProtectedFields(names ...string) protectedFields {
	p := protectedFields{}
	p.add(names...)
	return p
}

func (p protectedFields) add(names ...string) {
	for _, n := range names {
		if n != "" {
			p[sqliteIdentifierFold(n)] = true
		}
	}
}

func (p protectedFields) has(name string) bool {
	return p[sqliteIdentifierFold(name)]
}

// identIs reports whether a column name is the given framework column,
// ignoring ASCII case.
func identIs(name, want string) bool {
	return want != "" && sqliteIdentifierFold(name) == sqliteIdentifierFold(want)
}

// userSignInStateColumns are the _benmore_users columns only the sign-in and
// account endpoints write, beside password_hash, role and
// password_change_required (protected on every table): the TOTP factor (a
// pending enrollment is a value of totp_secret too), its backup codes, the
// spent-code watermark, the setup nonce, the mark that an address was
// trusted before verification was required, and the time of the last
// sign-in. The admin panel runs generic create and update on this table;
// were these writable there, one admin could replace or clear another
// admin's factor, or seed a new row with one. This is the one
// list: a column the framework adds to _benmore_users joins it or the
// writable list in TestUserTableColumnsAreClassifiedForGenericWrites.
// deactivated_at and verified stay writable (the panel manages them, under
// the last-admin guard); the identifiers are guarded by userIdentifierUpdate.
var userSignInStateColumns = []string{
	"totp_secret", "backup_codes", "mfa_last_totp", "mfa_last_totp_at", mfaSetupNonceColumn,
	"email_grandfathered",
	// Written by every completed sign-in. A value typed into the panel would
	// make an account look used (or never used) to whoever reviews it.
	"last_login_at",
	// Written by POST /api/_switch_group alone.
	lastSwitchedGroupColumn,
	// Written by POST /api/_auth/phone/verify alone.
	verifiedPhoneColumn,
}

// userRecordColumns are the framework's other columns of that table; any
// column in neither list is the app's own (frameworkUserColumn).
var userRecordColumns = []string{
	"id", "username", "email", "phone", "password_hash", "first_name", "last_name", "avatar_url", "role",
	"verified", "deactivated_at", "created_at", "password_change_required",
}

// frameworkUserColumn reports whether the framework, not the app, defines a
// _benmore_users column.
func frameworkUserColumn(name string) bool {
	is := func(col string) bool { return strings.EqualFold(col, name) }
	return slices.ContainsFunc(userRecordColumns, is) || slices.ContainsFunc(userSignInStateColumns, is)
}

// protectedCreateFields is the mass-assignment set for a create on table:
// framework identity columns, the timestamps the framework manages
// (created_at, updated_at, and deleted_at, which only DELETE and restore
// write: a create that stored it would make a row already in the trash,
// absent from every list), the tenant key, the in-tenant role field on the
// membership table, the account's sign-in state on _benmore_users, and the
// columns triggers derive: computed columns and blind-index siblings
// (`<col>_blind`, the HMAC of an encrypted column).
//
// This is the one list. Updates (protectedUpdateFields), bulk import
// (importableColumns), /api/_groups/create and the request descriptions
// (requestWritable) all start from it.
func protectedCreateFields(app *App, table string) protectedFields {
	p := newProtectedFields("user_id", "created_at", "updated_at", "deleted_at", "password_hash", "role", "password_change_required")
	if identIs(table, "_benmore_users") {
		p.add(userSignInStateColumns...)
	}
	if app == nil {
		return p
	}
	if app.Group != nil && app.Group.Key != "" {
		p.add(app.Group.Key)
	}
	// Protect the configurable in-tenant RoleField (e.g. member_role) on the
	// membership table so a member cannot self-elevate via CRUD.
	if app.Group != nil && app.Group.RoleField != "" && app.Group.Table != "" && identIs(table, app.Group.Table) {
		p.add(app.Group.RoleField)
	}
	p.add(computedColumns(app, table)...)
	p.add(blindIndexSiblingColumns(app, table)...)
	return p
}

// blindIndexSiblingColumns returns table's `<col>_blind` columns. The
// blind-index triggers write them from the encrypted column; a value a client
// supplied would survive a create that omits the base column and any update
// of the sibling alone, detaching the row from equality search.
func blindIndexSiblingColumns(app *App, table string) []string {
	encrypted := app.encryptedConfig()
	if encrypted == nil {
		return nil
	}
	var cols []string
	for t, defs := range encrypted.Fields {
		if !identIs(t, table) {
			continue
		}
		for _, d := range defs {
			if d.BlindIndex && d.Column != "" {
				cols = append(cols, d.Column+blindColSuffix)
			}
		}
	}
	return cols
}

// fkTargetError refuses a write whose foreign key names a parent row the
// caller cannot read. The message is identical whether the parent is missing
// or belongs to someone else, so the refusal is not an existence oracle.
type fkTargetError struct{ column string }

func (e *fkTargetError) Error() string {
	return fmt.Sprintf("%s references a record that does not exist or is not accessible", e.column)
}

// foreignKeyRefs returns table's foreign-key columns: the schema's declared
// FKs (app.JoinMap) plus the FK columns aggregate computed fields use to pick
// the parent row they rewrite.
func foreignKeyRefs(app *App, table string) map[string]ForeignKey {
	refs := map[string]ForeignKey{}
	if app == nil {
		return refs
	}
	for t, fks := range app.joinMapSnapshot() {
		if sqliteIdentifierFold(t) != sqliteIdentifierFold(table) {
			continue
		}
		for col, fk := range fks {
			refs[col] = fk
		}
	}
	for col, fk := range computedAggregateRefs(app, table) {
		if _, declared := refs[col]; !declared {
			refs[col] = fk
		}
	}
	return refs
}

// foreignKeyTargetDenial checks every submitted foreign-key value against the
// caller's READ scope on the parent table, using the transaction's connection
// so parents created earlier in the same transaction count. Only values the
// client submitted are checked: user_id and the tenant key are filled from the
// session. Returns nil when the write may proceed.
//
// The parent is visible when rows of its table are not scoped per row (no
// owner/tenant/membership columns, or an anon/everyone read mode) or when
// the row matches the same predicate the list endpoint applies. Platform
// admins (not stepped into a tenant) are not restricted.
func foreignKeyTargetDenial(q mutationQuerier, app *App, table string, session *Session, submitted map[string]any) error {
	if app == nil || len(submitted) == 0 || session.IsAdminBypass() {
		return nil
	}
	refs := foreignKeyRefs(app, table)
	if len(refs) == 0 {
		return nil
	}
	for col, v := range submitted {
		if v == nil {
			continue
		}
		val := strings.TrimSpace(fmt.Sprint(v))
		if val == "" {
			continue
		}
		var fk ForeignKey
		found := false
		for refCol, ref := range refs {
			if identIs(col, refCol) {
				fk, found = ref, true
				break
			}
		}
		if !found || strings.HasPrefix(sqliteIdentifierFold(fk.Table), "_benmore_") {
			continue
		}
		parentCol := fk.Column
		if parentCol == "" {
			parentCol = "id"
		}
		if !safeIdent(fk.Table) || !safeIdent(parentCol) {
			return &fkTargetError{column: col}
		}
		pred, args, restricted := fkParentScope(app, fk.Table, session)
		if !restricted {
			continue
		}
		query := fmt.Sprintf("SELECT 1 FROM main.%s WHERE %s = ?", quoteIdent(fk.Table), quoteIdent(parentCol))
		qargs := []any{val}
		if pred != "" {
			query += " AND " + pred
			qargs = append(qargs, args...)
		}
		var one int
		if err := q.QueryRow(query+" LIMIT 1", qargs...).Scan(&one); err != nil {
			return &fkTargetError{column: col}
		}
	}
	return nil
}

// fkParentScope returns the read predicate a caller's FK value must satisfy
// on parent. restricted=false means the parent table has no per-row read
// scoping for this caller, so any existing row may be referenced (the schema's
// own FK constraint still checks existence).
func fkParentScope(app *App, parent string, session *Session) (string, []any, bool) {
	hasUID := hasColumn(app, parent, "user_id")
	hasGroupKey := app.Group != nil && app.Group.Key != "" && hasColumn(app, parent, app.Group.Key)
	mode := app.Access.ModeFor(parent, OpRead, hasUID, hasGroupKey)
	if app.Access.ReadAllowsBroaderRows(mode) {
		return "", nil, false
	}
	scoped := hasUID || hasGroupKey || memberOfFor(app, parent, OpRead) != nil
	if !scoped {
		return "", nil, false
	}
	publicReadWhen := ""
	if sc, ok := app.Scopes[parent]; ok {
		publicReadWhen = sc.PublicReadWhen
	}
	if session == nil {
		// An anonymous writer can read only the public slice of a scoped table.
		if publicReadWhen != "" {
			return "(" + publicReadWhen + ")", nil, true
		}
		return "0", nil, true
	}
	pred, args := queryScopeFilter(app, parent, session)
	if pred == "" {
		// Scoped table but no usable identity to scope by: only an explicit
		// public slice is readable.
		return "0", nil, true
	}
	return pred, args, true
}

// foreignKeyConstraintDenial names the submitted foreign key behind a FOREIGN
// KEY constraint failure. foreignKeyTargetDenial checks only parents the
// caller's read scope restricts: a parent table with no row scope (no owner
// or tenant column, an anon/everyone read mode) and every parent of an
// admin's write are left to the schema's constraint, whose error names no
// column. This turns that failure into the same *fkTargetError a forbidden
// parent gets, so a missing parent answers one way whatever the parent's read
// mode is.
//
// Only a write the database already refused reaches it, and only declared
// foreign keys (the ones SQLite enforces) are looked at, in column order, with
// the value the write bound. A submitted parent that exists was either
// readable to the caller (the check before the write) or sits in a table the
// caller may read in full, so "this one is missing" tells nothing new.
// Returns nil when err is another failure or no submitted column names a
// missing parent (a composite key, a deferred constraint, a trigger's write):
// the caller keeps its generic answer.
func foreignKeyConstraintDenial(q mutationQuerier, app *App, table string, submitted map[string]any, err error) error {
	if err == nil || app == nil || len(submitted) == 0 || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		return nil
	}
	var declared map[string]ForeignKey
	for t, fks := range app.joinMapSnapshot() {
		if sqliteIdentifierFold(t) == sqliteIdentifierFold(table) {
			declared = fks
			break
		}
	}
	cols := make([]string, 0, len(submitted))
	for col := range submitted {
		cols = append(cols, col)
	}
	sort.Strings(cols)
	for _, col := range cols {
		v := submitted[col]
		if v == nil {
			continue
		}
		for refCol, fk := range declared {
			if !identIs(col, refCol) {
				continue
			}
			parentCol := fk.Column
			if parentCol == "" {
				parentCol = "id"
			}
			if !safeIdent(fk.Table) || !safeIdent(parentCol) {
				break
			}
			var one int
			lookup := fmt.Sprintf("SELECT 1 FROM main.%s WHERE %s = ? LIMIT 1", quoteIdent(fk.Table), quoteIdent(parentCol))
			if errors.Is(q.QueryRow(lookup, v).Scan(&one), sql.ErrNoRows) {
				return &fkTargetError{column: col}
			}
			break
		}
	}
	return nil
}

// writeFKTargetDenial renders a foreign-key refusal.
func writeFKTargetDenial(w http.ResponseWriter, err error) bool {
	var fkErr *fkTargetError
	if !errors.As(err, &fkErr) {
		return false
	}
	httpJSON(w, http.StatusUnprocessableEntity, withRefusalDocs(map[string]any{"error": fkErr.Error()}, refusalForeignKey))
	return true
}

// publicConstraintMessage turns a database error from a write into text safe
// to return to the client. The raw SQLite message names constraints, columns
// and sometimes values; a UNIQUE or FOREIGN KEY failure echoed verbatim lets a
// caller probe for other tenants' ids and unique values. Dev mode keeps the
// raw text for debugging; production logs it server-side instead.
func publicConstraintMessage(app *App, context string, err error) string {
	if err == nil {
		return ""
	}
	if app != nil && app.DevMode {
		return err.Error()
	}
	log.Printf("write rejected (%s): %v", context, err)
	msg := err.Error()
	// The message of the app's own trigger (RAISE in a migration) is text its
	// author wrote for this answer. SQLite marks it apart from the constraint
	// failures below, which name columns and other rows' values.
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintTrigger && !frameworkTriggerMessage(msg) {
		return msg
	}
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"), strings.Contains(msg, "PRIMARY KEY"):
		return "a record with the same unique value already exists"
	case strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return "a referenced record does not exist or is not accessible"
	case strings.Contains(msg, "NOT NULL constraint failed"):
		return "a required field is missing"
	case strings.Contains(msg, "CHECK constraint failed"):
		return "a field value is not allowed"
	default:
		return "the write was rejected"
	}
}

// frameworkTriggerMessage reports a refusal of the triggers the framework
// itself puts on an app's tables (appMCPRevisionTriggerSQL): nothing the app's
// author wrote or a caller can act on.
func frameworkTriggerMessage(msg string) bool {
	switch msg {
	case "unsupported revision key type", "revision overflow", "revision ledger row missing":
		return true
	}
	return false
}

// mutationValidationError marks an error from validators or before-hooks:
// author-written text that is meant for the client (422), unlike a database
// error, which is redacted.
type mutationValidationError struct{ err error }

func (e *mutationValidationError) Error() string { return e.err.Error() }
func (e *mutationValidationError) Unwrap() error { return e.err }

// errNoValidFields: a create named no writable column (and none was filled in
// from the session).
var errNoValidFields = errors.New("no valid fields")

// mutationErrorResponse maps an error from the shared create/delete pipeline
// onto a status and client-safe message. Command-owned, storage-full and
// database-busy errors have their own responders, which callers run first.
func mutationErrorResponse(app *App, context string, err error) (int, string) {
	var fkErr *fkTargetError
	var validationErr *mutationValidationError
	var membershipErr *membershipManageError
	var identityErr *membershipIdentityError
	switch {
	case errors.As(err, &membershipErr):
		return http.StatusForbidden, membershipErr.Error()
	case errors.As(err, &identityErr):
		return http.StatusUnprocessableEntity, identityErr.Error()
	case errors.As(err, &fkErr):
		return http.StatusUnprocessableEntity, fkErr.Error()
	case errors.As(err, &validationErr):
		return http.StatusUnprocessableEntity, validationErr.Error()
	case errors.Is(err, errNoValidFields):
		return http.StatusBadRequest, errNoValidFields.Error()
	case isDatabaseBusyError(err):
		// For a caller with no request to answer; an HTTP route has answered
		// through respondDatabaseBusy before it gets here.
		return http.StatusServiceUnavailable, databaseBusyMessage
	}
	return http.StatusBadRequest, publicConstraintMessage(app, context, err)
}
