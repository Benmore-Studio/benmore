//go:build !cli

package main

// Bulk import - the load runner.
//
// One transaction per file, one prepared statement reused for every row,
// and a streaming parser. Memory is constant regardless of file size.
//
// Two deliberate departures from how /ingest behaves, both required by
// all-or-nothing semantics:
//   - A bad row aborts the whole load instead of being skipped and counted.
//   - Per-row hooks, audit rows, broadcasts and webhook fan-out are not
//     fired. Millions of hook firings are the difference between a load
//     that takes seconds and one that never finishes; this surface is for
//     reference data.
//
// Progress is kept in memory, NOT in the _benmore_imports row. An
// uncommitted transaction cannot publish its own row count - a write from
// the same transaction is invisible to readers, and a write from a second
// connection would deadlock against SQLite's single writer. importProgress
// is what GET /api/_import/{id} reads while a load is in flight.

import (
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// importProgress maps import id -> rows loaded so far, for in-flight loads.
var importProgress sync.Map

// gzipExpansionBound returns the byte count runImportInner/
// runSQLRestoreInner refuse to let a decompressed stream exceed - the
// RUNTIME half of the gzip-bomb guard. It is a thin *importSession-shaped
// wrapper over gzipDecompressedBound (import.go), the ONE function that
// answers "how many decompressed bytes might this produce?" - the
// CREATE/COMMIT-time disk arithmetic (importDataBytes, import.go) calls
// the same function, so the disk gate and this runtime guard can never
// drift out of sync. See gzipDecompressedBound's doc comment for the
// full rationale (the ISIZE-wraps / multi-member-stream under-claim cases
// that make the ratio floor necessary) and importDataBytes's for the
// disk-side consequence. A declared UncompressedBytes is a CLIENT CLAIM,
// not a server-verified fact - trusting it alone would let a claim of
// "500MB" mask a payload that actually expands to 500GB, so this bound is
// enforced by counting real bytes as they emerge from gzip.Reader, not by
// trusting the claim.
func gzipExpansionBound(sess *importSession) int64 {
	return gzipDecompressedBound(sess.BytesTotal, sess.UncompressedBytes)
}

// boundedReader aborts a read once more than limit bytes have passed
// through it. Wrapped around gzip.Reader's OUTPUT (never its input) in
// runImportInner/runSQLRestoreInner, this is what turns "the decompressed
// stream exceeds its declared/assumed bound" from a disk-exhaustion
// eventuality into an immediate, atomic (zero rows land - it surfaces as
// an ordinary error from the row source or statement walk, which already
// aborts the whole transaction) failure.
type boundedReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.read >= b.limit {
		var extra [1]byte
		if n, err := b.r.Read(extra[:]); n == 0 {
			return 0, err
		}
		return 0, fmt.Errorf("decompressed stream exceeds %d bytes (declared or assumed uncompressed size) - refusing to continue (possible decompression bomb)", b.limit)
	}
	if room := b.limit - b.read; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := b.r.Read(p)
	b.read += int64(n)
	return n, err
}

// importFlags tracks whether an import is in flight, keyed by app.Dir -
// the same per-app-instance key import.go's own staging paths use
// (importStagingDir). The guard must be PER APP, not process-global:
// `benmore host` loads many apps into one process, each
// with its own data.db, so one tenant's SQLite writer has nothing to do
// with another tenant's. A process-wide guard would let one tenant's
// long import return "already running" to every other tenant in the
// process. The flags live in a package-level map keyed by the
// already-unique app.Dir.
var importFlags sync.Map // app.Dir (string) -> *atomic.Bool

// importFlagFor returns the in-flight flag for this app, creating it on
// first use. LoadOrStore is atomic, so two callers racing on an app.Dir
// neither has seen yet still converge on the same one flag.
func importFlagFor(app *App) *atomic.Bool {
	v, _ := importFlags.LoadOrStore(app.Dir, &atomic.Bool{})
	return v.(*atomic.Bool)
}

// importSlotWait bounds how long a commit waits for an import that has ended
// to give its slot back.
const importSlotWait = 5 * time.Second

// takeImportSlot takes the app's import slot, or reports that an import holds
// it. An import's row turns completed (or failed) before the runner has removed
// the staged file and released the slot, so a caller that saw "completed" and
// commits its next file at once meets a slot that is about to be free: with no
// import running, the commit waits for it instead of being refused.
func takeImportSlot(app *App, flag *atomic.Bool) bool {
	for deadline := time.Now().Add(importSlotWait); ; time.Sleep(5 * time.Millisecond) {
		if flag.CompareAndSwap(false, true) {
			return true
		}
		var running bool
		err := app.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM _benmore_imports WHERE state = ?)`, importStateRunning).Scan(&running)
		if err != nil || running || time.Now().After(deadline) {
			return false
		}
	}
}

// importProgressOf returns the live row count for an in-flight import.
func importProgressOf(id string) (int64, bool) {
	v, ok := importProgress.Load(id)
	if !ok {
		return 0, false
	}
	p, ok := v.(*atomic.Int64)
	if !ok {
		return 0, false
	}
	return p.Load(), true
}

// importRunning reports whether an import is currently in flight for this
// app. Per-app, same as the startImport guard - see importFlags.
func importRunning(app *App) bool { return importFlagFor(app).Load() }

// importableColumns returns the columns a bulk import may write: every
// column except the primary key and the mass-assignment-protected set.
// The protected set is auto-CRUD create's (protectedCreateFields: owner,
// timestamps including deleted_at, credentials, in-tenant role field,
// computed columns) plus workflow state columns, matched case-insensitively.
//
// The tenant key IS importable: only a platform admin (not stepped in) or
// the owner token can import, and auto-CRUD create honors an explicit tenant
// from exactly that caller. Without it every imported row of a tenant-keyed
// table would land with a NULL tenant, visible to no tenant at all. The owner
// column is never read from the file; runImportInner fills it like create,
// and writes a workflow's `initial` state into its state column.
func importableColumns(db *sql.DB, table string, app *App) ([]Column, error) {
	cols, err := GetTableColumns(db, table)
	if err != nil {
		return nil, err
	}
	protected := protectedCreateFields(app, table)
	if app != nil {
		protected.add(workflowProtectedFields(app, table)...)
	}
	isTenantKey := func(name string) bool {
		return app != nil && app.Group != nil && identIs(name, app.Group.Key)
	}

	// Command-owned columns are never importable through Mode A.
	var owned map[string]string
	if app != nil {
		owned = commandOwnedColumns(app, table)
	}

	var out []Column
	for _, c := range cols {
		if _, isOwned := owned[sqliteIdentifierFold(c.Name)]; isOwned || c.PK || (protected.has(c.Name) && !isTenantKey(c.Name)) {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("table %s has no importable columns", table)
	}
	return out, nil
}

// validateImportColumns checks a caller-DECLARED column list (the
// importCreateReq.Columns field, import_http.go) against the importable
// set at CREATE time, before a single byte uploads: an unknown or
// protected column fails the session before any bytes are uploaded.
// Without this, the same rejection would only happen inside
// runImportInner's header check, which a caller only reaches after paying
// for the ENTIRE upload and commit - the concrete case being a CSV exported
// from a source table that still carries its own `id` primary key.
//
// Each declared name is run through normalizeImportHeaderName (strip a
// leading BOM, trim whitespace) before matching, identically to how
// newCSVSource (import_parse.go) treats the actual file header at load
// time. `benmore import` normalizes locally before sending this
// field (in the import client), so this only matters for a
// third-party client posting raw header names directly - without it, such
// a caller would get a spurious 400 for a file the loader itself accepts.
func validateImportColumns(db *sql.DB, table string, app *App, want []string) error {
	normalized := make([]string, len(want))
	for i, name := range want {
		normalized[i] = normalizeImportHeaderName(name)
	}
	if app != nil {
		if v := ownedFieldViolation(app, table, normalized...); v != nil {
			return v
		}
	}
	cols, err := importableColumns(db, table, app)
	if err != nil {
		return err
	}
	allowed := make(map[string]bool, len(cols))
	for _, c := range cols {
		allowed[c.Name] = true
	}
	var bad []string
	for _, name := range want {
		norm := normalizeImportHeaderName(name)
		if !allowed[norm] {
			bad = append(bad, name+" ("+importColumnRefusal(db, table, app, norm, allowed)+")")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("column(s) not importable: %s - remove them from the file or the declared columns list", strings.Join(bad, ", "))
	}
	return nil
}

// importIgnoredKeys names the keys of a loaded NDJSON file that no column took,
// with the reason a declared column of that name would be refused for.
func importIgnoredKeys(app *App, table string, keys []string, importable []Column) []importIgnoredKey {
	names := make(map[string]bool, len(importable))
	for _, c := range importable {
		names[c.Name] = true
	}
	out := make([]importIgnoredKey, 0, len(keys))
	for _, key := range keys {
		if len(out) == importIgnoredKeysMax {
			out = append(out, importIgnoredKey{Key: "...", Reason: "more keys were ignored"})
			break
		}
		out = append(out, importIgnoredKey{Key: truncate(key, 200), Reason: importColumnRefusal(app.DB, table, app, key, names)})
	}
	return out
}

// importColumnRefusal says why one declared column is not importable. Each
// case has its own reason: a misspelt column, `id`, `user_id` and a
// workflow's state column are fixed by a builder in four different ways.
func importColumnRefusal(db *sql.DB, table string, app *App, name string, importable map[string]bool) string {
	cols, _ := GetTableColumns(db, table)
	at := slices.IndexFunc(cols, func(c Column) bool { return identIs(c.Name, name) })
	switch {
	case at < 0:
		return "no such column in " + table
	case cols[at].PK:
		return "the primary key: the database assigns it"
	case identIs(name, "user_id"):
		return "the owner column: the import fills it, see import.owner"
	case app != nil && slices.ContainsFunc(workflowProtectedFields(app, table), func(f string) bool { return identIs(f, name) }):
		return "a workflow's state column: every imported row starts in the workflow's initial state, see import.workflow_state"
	case importable[cols[at].Name]:
		return "the table spells it " + cols[at].Name
	}
	return "set by the framework, never from a file"
}

// startImport launches a load in a dedicated goroutine.
//
// The in-flight guard is per app (importFlagFor) and uses CompareAndSwap
// to make the check-and-set atomic without a separate mutex.
//
// It deliberately does NOT use _benmore_jobs: that worker is serial
// (jobs.go), so a multi-minute import parked there would starve every
// hook, email, notification and webhook for the app, and its exponential
// backoff would silently re-run a multi-million-row load on a transient
// error. Failure here is terminal; the client re-commits explicitly.
func startImport(app *App, sess *importSession) error {
	flag := importFlagFor(app)
	if !flag.CompareAndSwap(false, true) {
		return fmt.Errorf("an import is already running for this app")
	}
	startImportWithGuard(app, sess, flag)
	return nil
}

func startImportWithGuard(app *App, sess *importSession, flag *atomic.Bool) {
	sess.stop = app.workerStopGeneration()

	safeGo("import:"+sess.ID, func() {
		defer flag.Store(false)
		var err error
		if sess.Format == "sql" {
			err = runSQLRestore(app, sess)
		} else {
			err = runImport(app, sess)
		}
		if err != nil {
			log.Printf("IMPORT %s FAILED (%s): %v", sess.ID, sess.TableName, err)
		}
	})
}

// runImport performs the load synchronously. Exported behaviour: on
// return, the _benmore_imports row is in a terminal state and, on failure,
// zero rows from this file exist in the target table.
//
// Outer terminal bookkeeping - progress-map cleanup, failure persistence,
// staging purge, audit, broadcast - lives in one defer so it still runs
// if runImportInner panics; without it a panic mid-load would leave the
// _benmore_imports row stuck non-terminal forever (the client polls
// indefinitely with nothing logged) and leak the importProgress entry.
// recover() is needed (not just a bare defer) to correctly classify a
// panic as a FAILURE: without it, the deferred closure would read err's
// zero value and record a panicked load as "completed" with 0 rows -
// silently wrong, worse than the leak it would replace. The panic is
// re-raised once cleanup has run so safeGo's own recover still logs it.
func runImport(app *App, sess *importSession) error {
	var rows int64
	var err error
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic during import: %v", rec)
			defer panic(rec)
		}
		importProgress.Delete(sess.ID)
		if err != nil {
			reason := err.Error()
			if isStorageFullError(err) {
				reason = storageFullMessage(app) + " (" + reason + "; the import was rolled back)"
			}
			changed, serr := saveImportStateIf(app.DB, sess.ID, importStateRunning, importStateFailed, 0, reason)
			if serr != nil {
				log.Printf("IMPORT %s: failed to persist failed state: %v", sess.ID, serr)
			}
			if !changed && !replaceLapsedFailure(app.DB, sess.ID, reason) {
				return
			}
			// A "failed" session is terminal - the resume match
			// (handleImportCreate) only ever resumes 'staging' rows, so a
			// retry of the identical file always starts a brand-new
			// session regardless. The staged bytes serve no further
			// purpose once the state transition above lands, and no
			// client call can remove them: DELETE /api/_import/{id}
			// (handleImportCancel) REFUSES a terminal state to protect
			// sess.Error from being overwritten - so the purge has to
			// happen here, unconditionally, as part of terminal
			// bookkeeping, the same as the success path does below.
			purgeImportStaging(app, sess.ID)
			return
		}
		purgeImportStaging(app, sess.ID)
		Broadcast(app, sess.TableName, "insert", nil)
		log.Printf("IMPORT %s: %d rows into %s", sess.ID, rows, sess.TableName)
	}()

	rows, err = runImportInner(app, sess)
	return err
}

// stagedRawReader opens the staged chunks as one stream with NO gzip
// unwrap - the same on-disk bytes stagedBytes measures and the client's
// declared checksum describes, compressed or not. runImportInner tees
// its hasher off of this raw stream and applies gzip decoding (if any)
// downstream of that tee; see the comment at the call site for why.
// stagedReader (import.go) does the gzip unwrap internally by design and
// isn't reusable for that, so this sits alongside it as the raw-stream
// equivalent.
func stagedRawReader(app *App, id string) (io.ReadCloser, error) {
	idx, err := partIndices(app, id)
	if err != nil {
		return nil, err
	}
	if len(idx) == 0 {
		return nil, fmt.Errorf("no chunks staged for import %s", id)
	}
	return &lazyPartsReader{dir: importStagingDir(app, id), idx: idx}, nil
}

// runImportInner does the actual load and returns the row count on
// success. Returning it directly (rather than making the caller re-read
// importProgress by id) matters: if that map entry were ever absent for
// any reason, reading it back would silently report 0 rows for what was
// actually a successful load - exactly the silent-failure class this
// codebase forbids.
func runImportInner(app *App, sess *importSession) (int64, error) {
	stop := sess.stop
	if stop == nil {
		stop = app.Stop
	}
	// Size check first - it costs a few stat calls and catches a truncated
	// upload before any parsing work. stagedBytes sums the on-disk part
	// files, which for a gzip upload are the COMPRESSED bytes - see the
	// tee comment below for why bytes_total/sha256 must describe that same
	// (possibly compressed) stream.
	staged, err := stagedBytes(app, sess.ID)
	if err != nil {
		return 0, fmt.Errorf("stat staged chunks: %w", err)
	}
	if staged != sess.BytesTotal {
		return 0, fmt.Errorf("staged %d bytes but the session declared %d - upload is incomplete", staged, sess.BytesTotal)
	}

	cols, err := importableColumns(app.DB, sess.TableName, app)
	if err != nil {
		return 0, err
	}
	// A table that requires an owner is refused before parsing when the
	// session has none, instead of failing row 1 with a NOT NULL error.
	if err := checkImportOwnerPlan(app.DB, sess.TableName, sess.CreatedBy, sess.OwnerUserID); err != nil {
		return 0, err
	}

	raw, err := stagedRawReader(app, sess.ID)
	if err != nil {
		return 0, err
	}
	defer raw.Close()

	// bytes_total and sha256 both describe the UPLOADED bytes - compressed,
	// if sess.Gzip - because that is the only stream the client can ever
	// measure. So the tee sits on the RAW stream, before any gzip unwrap:
	// hashing the decompressed stream instead would demand a checksum the
	// client has no way to have produced, and every gzip import would fail
	// the checksum check after doing all the parsing work.
	hasher := sha256.New()
	tee := io.TeeReader(raw, hasher)

	var parseSrc io.Reader = tee
	if sess.Gzip {
		gz, err := gzip.NewReader(tee)
		if err != nil {
			return 0, fmt.Errorf("open gzip stream: %w", err)
		}
		defer gz.Close()
		// Bounded on the DECOMPRESSED output, not the (already
		// size-checked) compressed input - see boundedReader's doc
		// comment. This is the runtime backstop for the exact hole the
		// disk preflight alone can't close: bytes_total/sha256 describe
		// the compressed upload, so a 50 MB .csv.gz claiming a modest
		// uncompressed_bytes (or none at all) that actually expands to
		// 5 GB would otherwise sail through the size check and only be
		// caught by running out of disk mid-load - or not at all, on a
		// box with room to spare.
		parseSrc = &boundedReader{r: gz, limit: gzipExpansionBound(sess)}
	}

	// The source returns the EFFECTIVE column list - the columns this file
	// actually provides. The INSERT is built from that list, not from every
	// importable column, so a column the file omits takes its DEFAULT
	// instead of being explicitly bound NULL.
	var src rowSource
	var effective []Column
	switch sess.Format {
	case "csv":
		src, effective, err = newCSVSource(parseSrc, cols, sess.NullAs)
	case "ndjson":
		src, effective, err = newNDJSONSource(parseSrc, cols)
	default:
		return 0, fmt.Errorf("unsupported import format %q", sess.Format)
	}
	if err != nil {
		return 0, err
	}
	// The owner column is filled like an auto-CRUD create: the importing
	// admin owns the rows. An owner-token import has no user in this app
	// (CreatedBy is 0); its rows go to the app user the caller chose
	// (OwnerUserID, `--owner`), else stay unowned, as an anonymous create's do.
	owner := sess.CreatedBy
	if sess.OwnerUserID != 0 {
		owner = sess.OwnerUserID
	}
	// NDJSON leaves out keys that are not importable columns and reports them
	// with the finished load (importIgnoredKeys); a command-owned
	// key, or a membership row naming someone other than the row's owner, must
	// instead fail the load.
	if ns, ok := src.(*ndjsonSource); ok {
		if err := ns.refuseObjects(func(obj map[string]any) error {
			if v := ownedFieldViolation(app, sess.TableName, mapKeys(obj)...); v != nil {
				return v
			}
			return membershipNamedIdentityDenial(app, sess.TableName, owner, owner != 0, obj)
		}); err != nil {
			return 0, err
		}
	}

	names := make([]string, len(effective))
	marks := make([]string, len(effective))
	for i, c := range effective {
		names[i] = c.Name
		marks[i] = "?"
	}
	ownerCol := ""
	all, err := GetTableColumns(app.DB, sess.TableName)
	if err != nil {
		return 0, err
	}
	if owner != 0 {
		for _, c := range all {
			if identIs(c.Name, "user_id") {
				ownerCol = c.Name
			}
		}
	}
	// Values the framework binds on every row, after the file's.
	var fixed []any
	if ownerCol != "" {
		names = append(names, ownerCol)
		marks = append(marks, "?")
		fixed = append(fixed, owner)
	}
	// A workflow's state column is not importable (importableColumns), so the
	// file never sets it; like every other create, each row starts in the
	// workflow's `initial` state instead of the column default.
	hasCol := func(name string) bool {
		return slices.ContainsFunc(all, func(c Column) bool { return identIs(c.Name, name) })
	}
	stateCols, stateVals := workflowInitialColumns(app, sess.TableName, hasCol, names)
	for i, name := range stateCols {
		names = append(names, name)
		marks = append(marks, "?")
		fixed = append(fixed, stateVals[i])
	}
	// Mode A has its own prepared INSERT path. Omitted Prisma UUID defaults
	// use the same compatibility rule as CRUD, evaluated separately per row.
	for _, name := range prismaUUIDDefaultColumns(prismaWriteColumns(app, sess.TableName), all) {
		present := false
		for _, provided := range names {
			if identIs(provided, name) {
				present = true
				break
			}
		}
		if !present {
			names = append(names, name)
			marks = append(marks, SQLiteUUID4Default)
		}
	}
	// Column names come from GetTableColumns and the table from the import
	// session; both are written quoted so a name a migration created with
	// SQL punctuation addresses the right table and column. Values are bound.
	insertSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
		quoteIdent(sess.TableName), strings.Join(quoteIdents(names), ", "), strings.Join(marks, ", "))

	tx, err := beginImportTx(app, "bulk import", stop)
	if err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()
	if sess.OwnerUserID != 0 {
		if err := confirmImportOwnerTx(tx, sess.OwnerUserID); err != nil {
			return 0, err
		}
	}

	var replaced int64
	if sess.Replace {
		if replaced, err = replaceImportRows(tx, sess.TableName); err != nil {
			return 0, err
		}
	}

	// Values for a column the published Prisma schema declares are checked
	// and normalized like CRUD writes and NDJSON ingest (normalizePrismaValue):
	// "abc" in an Int column is refused, true in a Boolean becomes 1. Tables
	// of a SQL-only app keep SQLite's affinity rules.
	prismaCols := map[string]Column{}
	for name, c := range prismaWriteColumns(app, sess.TableName) {
		prismaCols[strings.ToLower(name)] = c
	}

	stmt, err := tx.Prepare(insertSQL)
	if err != nil {
		return 0, fmt.Errorf("prepare insert: %w", err)
	}
	defer stmt.Close()

	progress := &atomic.Int64{}
	importProgress.Store(sess.ID, progress)

	var parsed int64
	lastBeat := time.Now()
	for {
		vals, err := src.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("row %d: %w", parsed+1, err)
		}
		if len(prismaCols) > 0 {
			vals = append([]any(nil), vals...) // never write into a source's buffer
			for i, c := range effective {
				pc, ok := prismaCols[strings.ToLower(c.Name)]
				if !ok || i >= len(vals) || vals[i] == importMissing {
					continue
				}
				if vals[i], err = normalizePrismaValue(pc, vals[i]); err != nil {
					return 0, fmt.Errorf("row %d: %w", parsed+1, err)
				}
			}
		}
		// NDJSON objects/arrays on non-Prisma (SQL-schema) columns must be
		// serialized to JSON text before binding into SQLite.
		for i, v := range vals {
			if _, isMap := v.(map[string]any); isMap {
				encoded, merr := json.Marshal(v)
				if merr != nil {
					return 0, fmt.Errorf("row %d: encode JSON value: %w", parsed+1, merr)
				}
				vals[i] = string(encoded)
			} else if _, isSlice := v.([]any); isSlice {
				encoded, merr := json.Marshal(v)
				if merr != nil {
					return 0, fmt.Errorf("row %d: encode JSON value: %w", parsed+1, merr)
				}
				vals[i] = string(encoded)
			}
		}
		if len(fixed) > 0 {
			// Full slice expression: never write into a source's reused buffer.
			vals = append(vals[:len(vals):len(vals)], fixed...)
		}
		// Source values precede any generated UUID SQL expressions in names.
		// Prefix-looking encrypted inputs are plaintext, just as native CRUD.
		if len(vals) > len(names) {
			return 0, fmt.Errorf("row %d: source returned too many values", parsed+1)
		}
		// A key this NDJSON object left out is not in its INSERT, so the
		// column takes its DEFAULT.
		sourceLen := len(vals)
		rowNames, rowVals := names[:sourceLen], vals
		for _, v := range vals {
			if v == importMissing {
				rowNames, rowVals = nil, nil
				for i, v := range vals {
					if v != importMissing {
						rowNames = append(rowNames, names[i])
						rowVals = append(rowVals, v)
					}
				}
				break
			}
		}
		sealedFields, sealedValues, err := sealNativeCiphertextLiterals(tx, app, sess.TableName, rowNames, rowVals)
		if err != nil {
			return 0, fmt.Errorf("row %d: %w", parsed+1, err)
		}
		changed := len(rowVals) != sourceLen || len(sealedValues) != len(rowVals)
		for i, value := range rowVals {
			if text, ok := value.(string); ok && sealedValues[i] != text {
				changed = true
				break
			}
		}
		if changed {
			boundMarks := make([]string, len(sealedFields))
			for i := range boundMarks {
				boundMarks[i] = "?"
			}
			boundMarks = append(boundMarks, marks[sourceLen:]...)
			sealedFields = append(sealedFields, names[sourceLen:]...)
			if len(sealedFields) == 0 {
				_, err = tx.Exec(fmt.Sprintf("INSERT INTO %s DEFAULT VALUES", quoteIdent(sess.TableName)))
			} else {
				_, err = tx.Exec(fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", quoteIdent(sess.TableName), strings.Join(quoteIdents(sealedFields), ", "), strings.Join(boundMarks, ", ")), sealedValues...)
			}
		} else {
			_, err = stmt.Exec(vals...)
		}
		if err != nil {
			return 0, fmt.Errorf("row %d: %w", parsed+1, err)
		}
		parsed++
		if time.Since(lastBeat) > 2*time.Second {
			progress.Store(parsed)
			lastBeat = time.Now()
		}
		select {
		case <-stop:
			return 0, fmt.Errorf("app shutting down after %d rows - import rolled back", parsed)
		default:
		}
	}
	progress.Store(parsed)

	// Silent failure is a bug: a non-empty file that produced no rows is an
	// error, not a success.
	if parsed == 0 {
		return 0, fmt.Errorf("parsed 0 rows from a %d byte file - nothing was imported", sess.BytesTotal)
	}

	// Drain any bytes not consumed while parsing - a trailing newline after
	// the last CSV record, or (for gzip) any raw bytes gzip.Reader left
	// unread once it hit its end-of-stream trailer - so the hash covers
	// the whole staged file, compressed or not.
	io.Copy(io.Discard, tee)
	if got := hex.EncodeToString(hasher.Sum(nil)); got != sess.SHA256 {
		return 0, fmt.Errorf("checksum mismatch: staged data hashes to %s but the session declared %s", got, sess.SHA256)
	}

	details := map[string]any{"rows": parsed, "bytes": sess.BytesTotal, "sha256": sess.SHA256, "format": sess.Format}
	if sess.OwnerUserID != 0 {
		// The chosen owner (`--owner`) is part of the record: it decides
		// who can read every imported row.
		details["owner_user_id"] = sess.OwnerUserID
		details["owner_email"] = sess.OwnerEmail
	}
	if sess.Replace {
		details["replaced_rows"] = replaced
	}
	if ns, ok := src.(*ndjsonSource); ok && len(ns.ignored) > 0 {
		sess.IgnoredKeys = importIgnoredKeys(app, sess.TableName, ns.ignored, cols)
		details["ignored_keys"] = sess.IgnoredKeys
	}
	if err := completeImport(app, tx, sess, parsed, details); err != nil {
		return 0, fmt.Errorf("complete import: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	committed = true
	return parsed, nil
}

// completeImport records the finished load in its own transaction: the
// session's state and one audit row, which stands for every row it wrote. The
// actor is who created the session: the admin's account and email, or for an
// owner token no account (0) and the token's subject.
func completeImport(app *App, tx *sql.Tx, sess *importSession, rows int64, details map[string]any) error {
	ignored := ""
	if len(sess.IgnoredKeys) > 0 {
		encoded, err := json.Marshal(sess.IgnoredKeys)
		if err != nil {
			return err
		}
		ignored = string(encoded)
	}
	res, err := tx.Exec(`UPDATE _benmore_imports
		SET state = 'completed', rows_loaded = ?, error = '', ignored_keys = ?, completed_at = datetime('now'), lease_expires_at = NULL
		WHERE id = ? AND state = 'running'`, rows, ignored, sess.ID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("import is no longer running")
	}
	actor := &Session{UserID: sess.CreatedBy, Email: sess.CreatedBySubject}
	if err := LogAuditTx(tx, app, "import", sess.TableName, "", actor, nil, details); err != nil {
		return fmt.Errorf("record the import: %w", err)
	}
	return nil
}
