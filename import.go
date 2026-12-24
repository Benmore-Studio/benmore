//go:build !cli

package main

// Bulk import - session record, on-disk staging, and preflight.
//
//
// Chunks are staged as individual part files under
// <appdir>/.benmore/imports/<id>/. That directory is gitignored
// (git_app.go), so a large staging file never reaches the app's git
// history or GitHub sync. Assembly opens the parts one at a time in numeric
// order (lazyPartsReader) - nothing is ever concatenated on disk, nothing
// is held in memory, and descriptor use stays O(1) regardless of chunk
// count.

import (
	"compress/gzip"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxImportChunkBytes bounds a single PUT. 32 MB sits well inside the
// ~100 MB request-body cap a CDN edge commonly applies, with margin for
// headers and an edge that is stricter.
const maxImportChunkBytes = 32 << 20

// errImportChunkTooLarge is the sentinel writeImportChunk returns when a
// chunk exceeds maxImportChunkBytes. The HTTP layer (import_http.go)
// distinguishes this, via errors.Is, from every OTHER write failure
// (mkdir/create/copy/close/rename - disk full, permissions, etc): those are
// server-side faults that must not be reported to the client as a 413
// ("send a smaller chunk" is useless advice for a full disk) and must not
// leak the absolute staging path in a client-visible error message.
var errImportChunkTooLarge = errors.New("chunk exceeds maximum chunk size")

// defaultMaxImportBytes is the per-file ceiling when
// BENMORE_MAX_IMPORT_BYTES is unset. It is a denial-of-service backstop,
// not a capability limit - the real bounds are free disk and the app's
// storage cap.
const defaultMaxImportBytes int64 = 50 << 30

// importIDRe constrains an import id to characters that are safe as a
// single path segment. The id reaches the filesystem, so this is the guard
// that makes traversal structurally impossible rather than filtered - the
// character class (no '.' or '/') is what does the work, not the length.
// Real ids are 32 hex characters (minted in the HTTP layer); the 8-char
// floor is a sanity bound, not load-bearing for the traversal guard.
var importIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// importSession mirrors one _benmore_imports row.
type importSession struct {
	ID         string
	TableName  string
	Format     string // "csv" | "ndjson" | "sql"
	Gzip       bool
	BytesTotal int64
	// UncompressedBytes is the caller's declared decompressed size for a
	// gzip import - a CLIENT CLAIM, not a server-verified fact. 0 means
	// "not declared", which falls back to a generous ratio of BytesTotal
	// (defaultGzipExpansionRatio) both for the disk preflight and for the
	// runtime decompression-bomb guard (import_run.go / import_sql.go).
	UncompressedBytes int64
	SHA256            string
	NullAs            string
	State             string // staging | running | completed | failed | cancelled
	RowsLoaded        int64
	Error             string
	CreatedBy         int64
	// CreatedBySubject is the human-readable identity behind CreatedBy -
	// the admin session's real email, or an owner token's subject
	// (verifyImportOwnerToken, import_sql.go) when CreatedBy is the 0
	// sentinel an owner token always carries (it has no per-app
	// _benmore_users row to point at). Threaded into the audit log's
	// user_email column so an owner-token import is attributable to a
	// real actor instead of dropping to an empty string.
	CreatedBySubject string
	// OwnerUserID / OwnerEmail are the app user an owner-token import assigns
	// every row to (the create request's "owner", `benmore import --owner`).
	// 0 means no chosen owner: an admin-session import owns its rows itself
	// (CreatedBy) and an owner-token import leaves them unowned.
	OwnerUserID int64
	OwnerEmail  string
	// Replace: the load first deletes the table's rows, in its own transaction
	// (import_replace.go). Owner token only.
	Replace bool
	// IgnoredKeys lists the NDJSON keys a finished load left out of every row.
	IgnoredKeys []importIgnoredKey
	stop        <-chan struct{}
}

// importIgnoredKey is a key of the file that no column took, and why.
type importIgnoredKey struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

// EnsureImportsTable creates the import bookkeeping table and recovers
// from a process restart mid-load. The name is _benmore_-prefixed, so
// GetTableNames (db.go) filters it out and it never receives auto-CRUD
// routes.
func EnsureImportsTable(app *App) {
	db := app.DB
	EnsureAuditLogTable(db) // a load is rolled back without its audit row
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_imports (
		id TEXT PRIMARY KEY,
		table_name TEXT NOT NULL,
		format TEXT NOT NULL,
		gzip INTEGER NOT NULL DEFAULT 0,
		bytes_total INTEGER NOT NULL,
		sha256 TEXT NOT NULL,
		null_as TEXT NOT NULL DEFAULT '',
		state TEXT NOT NULL DEFAULT 'staging', -- importStates: staging | running | completed | failed | cancelled
		rows_loaded INTEGER NOT NULL DEFAULT 0,
		error TEXT NOT NULL DEFAULT '',
		created_by INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		started_at DATETIME,
		completed_at DATETIME
	)`)
	// The columns below are added by ALTER TABLE, the same
	// ALTER-TABLE-ADD-COLUMN pattern as EnsureSessionsTable (auth_sessions.go),
	// EnsureRoleColumn (roles.go) and the analytics table (analytics.go).
	// A data.db whose _benmore_imports lacks one of them would fail every
	// loadImportSession and every create INSERT with "no such column", and
	// CREATE TABLE IF NOT EXISTS is a no-op once the table exists, so a
	// column in the literal only ever reaches a BRAND NEW database.
	// db.Exec's error is intentionally
	// discarded (matching every sibling ALTER TABLE call in this codebase):
	// on a database that already has the column this errors "duplicate
	// column name", which is the expected, harmless outcome.
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN uncompressed_bytes INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN created_by_subject TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN owner_user_id INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN owner_email TEXT NOT NULL DEFAULT ''`)
	// The lease a running row carries (importLeaseTTL).
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN lease_expires_at DATETIME`)
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN replace_rows INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE _benmore_imports ADD COLUMN ignored_keys TEXT NOT NULL DEFAULT ''`)
	recoverInterruptedImports(app)
}

// importStagingSweepAge is how long a session may sit in "staging" -
// created but never committed - before the startup sweep below treats it
// as abandoned. Nothing else ever transitions such a row: the CLI's
// resume match (handleImportCreate) needs the ORIGINAL client to still be
// running and re-POST the identical create request, so a crashed or
// forgotten upload otherwise leaves its staged bytes on disk, and the row
// itself, forever. 24h is generous next to importPollTimeout (2h, the
// CLI's own poll ceiling for a COMMITTED load) while still bounding the
// leak to a day.
const importStagingSweepAge = 24 * time.Hour

// recoverInterruptedImports runs once per app load - called from
// EnsureImportsTable, itself called from RegisterImportRoutes inside
// buildAppMux at process start.
//
// Two sweeps, both terminal-izing rows nothing else will ever move:
//
//  1. A "running" row whose load is gone: its transaction died with its
//     process (SQLite has no way to resume an in-flight write across a
//     restart, and WAL recovery on next open rolls back anything not
//     committed), so the target table already has zero rows from it -
//     marking the bookkeeping row "failed" here just makes it match
//     reality instead of wedging permanently (commit 409s "already
//     running", cancel 409s "running is refused", status polls a frozen
//     row count forever, with no client action able to clear any of it).
//     A single process owns every load of its app, so at its start every
//     running row is gone. Under BENMORE_CLUSTER=true two processes share
//     one data.db and a row may be a sibling's live load, so only a row
//     whose lease has lapsed (importLeaseLapsedSQL) is swept there.
//  2. A "staging" row older than importStagingSweepAge: see that
//     constant's comment - an abandoned upload otherwise never leaves
//     staging.
//
// Both branches purge staging; purgeImportStaging wraps os.RemoveAll, so
// purging an already-clean directory is a no-op. Every sweep write goes
// through failImportsNoWait.
func recoverInterruptedImports(app *App) {
	flag := importFlagFor(app)
	if !flag.CompareAndSwap(false, true) {
		return
	}
	defer flag.Store(false)

	// 1. Running -> failed (see the doc comment above).
	if IsClusterMode() {
		failImportsNoWait(app, "state='running' AND "+importLeaseLapsedSQL, importLapsedMessage,
			time.Now().UTC().Format("2006-01-02 15:04:05"))
	} else {
		failImportsNoWait(app, "state='running'", "interrupted by a process restart")
	}

	// 2. Staging older than importStagingSweepAge -> failed. Computed in
	// Go (not a SQL 'now', '-24 hours' literal) so the cutoff stays tied
	// to the one named constant rather than drifting from it.
	cutoff := time.Now().Add(-importStagingSweepAge).UTC().Format("2006-01-02 15:04:05")
	failImportsNoWait(app, "state='staging' AND created_at < ?",
		fmt.Sprintf("staging abandoned - no commit within %s of creation", importStagingSweepAge),
		cutoff)
}

// importLeaseTTL is the lease a commit writes on the row it moves to
// running. It only has to cover the moments the runner does NOT hold the
// database's write lock: from the commit to its load transaction's BEGIN
// (a few reads), and from a rolled-back load to its "failed" write. While
// the load transaction is open the lock itself proves the load is alive: no
// other connection can write the row, so a sweep of a live load fails with
// SQLITE_BUSY and leaves it alone (failImportsNoWait), and the transaction
// moves the row to completed before it releases the lock. A heartbeat
// written through another connection could not land during the load
// either, for the same reason.
const importLeaseTTL = 2 * time.Minute

// importLeaseLapsedSQL matches a running row whose lease has passed (the
// argument is now) or that has none (a row written without one).
const importLeaseLapsedSQL = "(lease_expires_at IS NULL OR lease_expires_at < ?)"

const importLapsedMessage = "interrupted: the process running the load stopped (its lease lapsed)"

// replaceLapsedFailure lets a runner's own failure win over the lapsed-lease
// marker a sweep wrote while the runner was between its rolled-back load and
// its failed write (a load longer than importLeaseTTL has no lease left
// then): the sweep's guess must not hide why the load really failed.
func replaceLapsedFailure(db *sql.DB, id, reason string) bool {
	res, err := db.Exec(`UPDATE _benmore_imports SET error = ? WHERE id = ? AND state = 'failed' AND error = ?`, reason, id, importLapsedMessage)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// failLapsedImport fails one running import whose lease has lapsed, so a
// row left by a process that died is cleared by the next status, commit or
// cancel call (in cluster mode no restart of this process may ever sweep
// it). A load this process is running is skipped outright.
func failLapsedImport(app *App, id string) bool {
	if _, live := importProgressOf(id); live {
		return false
	}
	return failImportsNoWait(app, "id=? AND state='running' AND "+importLeaseLapsedSQL, importLapsedMessage,
		id, time.Now().UTC().Format("2006-01-02 15:04:05")) > 0
}

// failImportsNoWait moves the rows matching where to failed and purges
// their staging. It collects the ids BEFORE mutating anything (so it never
// conflates a row this call is about to fail with one a prior sweep already
// failed for a different reason), then fails each with the guard repeated,
// on a connection that does not wait for the write lock: a live load holds
// that lock for its whole transaction, so SQLITE_BUSY means the row's load
// may be alive and it is left alone. Returns the rows failed.
func failImportsNoWait(app *App, where, errMsg string, args ...any) int {
	db := app.DB
	rows, err := db.Query(`SELECT id FROM _benmore_imports WHERE `+where, args...)
	if err != nil {
		return 0
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return 0
	}
	ctx := context.Background()
	conn, release, err := noWaitConn(ctx, db)
	if err != nil {
		return 0
	}
	defer release()
	failed := 0
	for _, id := range ids {
		res, err := conn.ExecContext(ctx, `UPDATE _benmore_imports
			SET state='failed', rows_loaded=0, error=?, completed_at=datetime('now'), lease_expires_at=NULL
			WHERE id=? AND `+where, append([]any{errMsg, id}, args...)...)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 1 {
			failed++
			purgeImportStaging(app, id)
		}
	}
	return failed
}

// noWaitConn returns a connection of the pool that answers a busy error at
// once instead of waiting for the write lock. release puts it back as it was:
// a pooled connection left at busy_timeout=0 would fail ordinary writes with
// "database is locked", so one that cannot be restored is discarded.
func noWaitConn(ctx context.Context, db *sql.DB) (*sql.Conn, func(), error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, nil, err
	}
	var wait int
	err = conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&wait)
	if err == nil {
		_, err = conn.ExecContext(ctx, "PRAGMA busy_timeout=0")
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, func() {
		if _, err := conn.ExecContext(context.Background(), "PRAGMA busy_timeout="+strconv.Itoa(wait)); err != nil {
			log.Printf("could not restore busy_timeout (%v); discarding the connection", err)
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		conn.Close()
	}, nil
}

// Import states (_benmore_imports.state). The table has no CHECK
// constraint; writers keep to this set.
const (
	importStateStaging   = "staging"
	importStateRunning   = "running"
	importStateCompleted = "completed"
	importStateFailed    = "failed"
	importStateCancelled = "cancelled"
)

// importLocks serialize a chunk upload's check-write-recheck (read lock,
// so chunks still upload in parallel) with a commit of the same import
// (write lock) in this process: unserialized, a chunk PUT racing a commit
// could see the commit's running state after its write and remove the part
// the load is about to read, failing the import. Striped by app dir + id hash (one
// `benmore host` process serves many apps), so the set never grows.
var importLocks [64]sync.RWMutex

func importLockFor(app *App, id string) *sync.RWMutex {
	h := fnv.New32a()
	h.Write([]byte(app.Dir + "\x00" + id))
	return &importLocks[h.Sum32()%uint32(len(importLocks))]
}

// importStagingDir returns the per-import staging directory.
func importStagingDir(app *App, id string) string {
	return filepath.Join(app.Dir, ".benmore", "imports", id)
}

// writeImportChunk stores chunk n, returning the bytes written. The write
// is temp-then-rename, which makes a retried PUT idempotent: a partial
// write from an interrupted request never becomes a visible part file.
func writeImportChunk(app *App, id string, n int, r io.Reader) (int64, error) {
	if !importIDRe.MatchString(id) {
		return 0, fmt.Errorf("invalid import id")
	}
	if n < 0 {
		return 0, fmt.Errorf("invalid chunk index %d", n)
	}
	dir := importStagingDir(app, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, fmt.Errorf("create staging dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		return 0, fmt.Errorf("create temp chunk: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds

	written, err := io.Copy(tmp, io.LimitReader(r, maxImportChunkBytes+1))
	if err != nil {
		tmp.Close()
		return 0, fmt.Errorf("write chunk: %w", err)
	}
	if written > maxImportChunkBytes {
		tmp.Close()
		return 0, fmt.Errorf("%w: got %d bytes, limit is %d", errImportChunkTooLarge, written, int64(maxImportChunkBytes))
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("close chunk: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, fmt.Sprintf("part-%d", n))); err != nil {
		return 0, fmt.Errorf("commit chunk: %w", err)
	}
	return written, nil
}

// partIndices returns the chunk indices present on disk, ascending.
func partIndices(app *App, id string) ([]int, error) {
	if !importIDRe.MatchString(id) {
		return nil, fmt.Errorf("invalid import id")
	}
	entries, err := os.ReadDir(importStagingDir(app, id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var idx []int
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "part-") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "part-"))
		if err != nil {
			continue
		}
		idx = append(idx, n)
	}
	// Numeric sort, not lexical: chunk 10 follows 9, and clients upload
	// out of order when retrying a gap.
	sort.Ints(idx)
	return idx, nil
}

// receivedChunks reports which chunk indices have landed, so a resuming
// client can re-send only the gaps.
func receivedChunks(app *App, id string) ([]int, error) {
	return partIndices(app, id)
}

// stagedReader assembles the parts into one stream without concatenating
// them on disk. The caller must Close.
func stagedReader(app *App, id string, gzipped bool) (io.ReadCloser, error) {
	idx, err := partIndices(app, id)
	if err != nil {
		return nil, err
	}
	if len(idx) == 0 {
		return nil, fmt.Errorf("no chunks staged for import %s", id)
	}

	rc := &lazyPartsReader{dir: importStagingDir(app, id), idx: idx}
	if !gzipped {
		return rc, nil
	}
	gz, err := gzip.NewReader(rc)
	if err != nil {
		rc.Close()
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	return &gzipPartReader{Reader: gz, gz: gz, under: rc}, nil
}

// lazyPartsReader assembles part-N files into one stream, opening at most
// one at a time. A naive io.MultiReader over pre-opened *os.Files costs an
// FD per chunk - O(chunks) descriptors to assemble a single stream, which
// at the 50 GiB default ceiling and 32 MiB chunks is ~1600 open FDs for
// ONE import. This keeps descriptor use O(1): the current part is closed
// the instant it hits EOF, before the next one is opened.
type lazyPartsReader struct {
	dir    string
	idx    []int // ascending chunk indices, from partIndices
	pos    int   // idx[pos] is the next part to open
	cur    *os.File
	closed bool
}

func (l *lazyPartsReader) Read(p []byte) (int, error) {
	if l.closed {
		return 0, fmt.Errorf("read from closed import stream")
	}
	for {
		if l.cur == nil {
			if l.pos >= len(l.idx) {
				return 0, io.EOF
			}
			n := l.idx[l.pos]
			f, err := os.Open(filepath.Join(l.dir, fmt.Sprintf("part-%d", n)))
			if err != nil {
				// A part vanishing mid-assembly (e.g. a racing purge) must
				// surface as an error, not a stream that quietly ends
				// early and looks like a complete, if short, import.
				return 0, fmt.Errorf("open chunk %d: %w", n, err)
			}
			l.pos++
			l.cur = f
		}
		n, err := l.cur.Read(p)
		if n > 0 {
			return n, nil
		}
		if err == io.EOF {
			cerr := l.cur.Close()
			l.cur = nil
			if cerr != nil {
				return 0, cerr
			}
			continue // advance to the next part
		}
		if err != nil {
			l.cur.Close()
			l.cur = nil
			return 0, err
		}
	}
}

// Close releases whichever part is currently open, if any, and is
// idempotent - a caller that Closes after an error and again via defer
// must not double-close the underlying file.
func (l *lazyPartsReader) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	if l.cur == nil {
		return nil
	}
	err := l.cur.Close()
	l.cur = nil
	return err
}

type gzipPartReader struct {
	io.Reader
	gz    *gzip.Reader
	under io.Closer
}

func (g *gzipPartReader) Close() error {
	err := g.gz.Close()
	if cerr := g.under.Close(); err == nil {
		err = cerr
	}
	return err
}

// stagedBytes totals the staged parts, used to verify the declared size
// before a load starts.
func stagedBytes(app *App, id string) (int64, error) {
	idx, err := partIndices(app, id)
	if err != nil {
		return 0, err
	}
	dir := importStagingDir(app, id)
	var total int64
	for _, n := range idx {
		fi, err := os.Stat(filepath.Join(dir, fmt.Sprintf("part-%d", n)))
		if err != nil {
			return 0, err
		}
		total += fi.Size()
	}
	return total, nil
}

// purgeImportStaging removes an import's staged chunks.
func purgeImportStaging(app *App, id string) {
	if !importIDRe.MatchString(id) {
		return
	}
	os.RemoveAll(importStagingDir(app, id))
}

// maxImportBytes returns the configured per-file ceiling.
func maxImportBytes() int64 {
	if v := os.Getenv("BENMORE_MAX_IMPORT_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxImportBytes
}

// defaultGzipExpansionRatio bounds decompressed size when a gzip create
// request omits uncompressed_bytes. It is a DoS backstop, not a promise:
// text/CSV routinely compresses better than this, but the point of a
// fallback ratio is to survive an UNDECLARED expansion factor, not to
// model a specific one. Consumed by gzipDecompressedBound (import.go), the
// single function both the disk preflight (importDataBytes ->
// importDiskNeeded / importCommitDiskNeeded) and the runtime
// decompression-bomb guard (gzipExpansionBound, import_run.go) call - so
// the two never disagree about what "undeclared" means, and it is also
// the FLOOR BOTH impose on a declared/hinted uncompressed_bytes that comes
// in smaller than a plausible ratio of the compressed upload would imply.
const defaultGzipExpansionRatio = 20

// maxPlausibleGzipRatio bounds a CLIENT-DECLARED uncompressed_bytes at
// create time: reject a claim more than this many times the declared
// (compressed) bytes as implausible, independent of the absolute ceiling
// check below. It is deliberately far more generous than
// defaultGzipExpansionRatio (20x, a realistic assumption for ordinary
// text/CSV) - this exists only to catch a garbage or malicious value (a
// typo, a unit confusion, an attacker probing the disk-preflight
// arithmetic), not to model real compression behavior. The runtime
// decompression-bomb guard (gzipExpansionBound) is what actually protects
// against a genuine bomb; this is a create-time sanity bound on the CLAIM.
const maxPlausibleGzipRatio = 10000

// importSaturatingMul multiplies two non-negative int64s, clamping to
// math.MaxInt64 instead of wrapping into a negative number on overflow.
// importDiskNeeded/gzipExpansionBound multiply a client-influenced byte
// count (uncompressed_bytes, bytes_total) by a fixed ratio; a
// client-declared value near 1<<62 wraps a naive `a*b` negative, which
// then makes every `free < need` disk gate that exists to catch exactly
// this kind of claim silently PASS instead of reject.
func importSaturatingMul(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

// importSaturatingAdd adds two non-negative int64s, clamping to math.MaxInt64
// instead of wrapping on overflow. Same rationale as
// importSaturatingMul - the sum `wantBytes + 2*dataBytes` must saturate UP, not
// wrap negative, so it can never defeat the `free < need` comparison that
// depends on `need` staying positive.
func importSaturatingAdd(a, b int64) int64 {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// gzipDecompressedBound is the ONE function that answers "how many
// decompressed bytes might this gzip import produce?" Both halves of the
// gzip contract call it and only it: the CREATE/COMMIT-time disk
// arithmetic (importDataBytes below, in turn importDiskNeeded /
// importCommitDiskNeeded) and the RUNTIME decompression-bomb guard
// (gzipExpansionBound, import_run.go, which wraps this for the
// *importSession-shaped callers in import_run.go/import_sql.go). Two
// separate computations could disagree in the unsafe direction: declare
// bytes=1GB, uncompressed_bytes=1000, and a disk gate sized off the raw
// 1000-byte hint (~1GB from the staged copy alone) would pass while the
// runtime guard is authorized to emit up to
// bytes*defaultGzipExpansionRatio = 20GB into an open transaction - a
// disk gate is worthless if it is sized off a smaller ceiling than the
// guard it exists to backstop actually enforces.
//
// Returns max(uncompressedBytes, wantBytes * defaultGzipExpansionRatio):
// a declared/hinted uncompressed_bytes can only ever RAISE the bound
// above the ratio floor, never lower it below what the compressed size
// alone already implies is plausible. This matters because
// gzipUncompressedSizeHint UNDER-claims by construction
// on exactly the advertised paths - gzip's ISIZE trailer is the
// decompressed size mod 2^32 (wraps for anything over 4 GiB) and
// describes only the last member of a multi-member stream (`cat a.gz
// b.gz`) - so a hint below the ratio floor is exactly the case that must
// not be trusted at face value.
//
// Cost, stated plainly: a gzip import needs disk headroom for the
// worst case the runtime guard will actually permit, not for the
// (possibly under-claiming) declared hint. Sizing the disk gate off a
// smaller number than the guard enforces is how a load runs the disk out
// mid-transaction instead of failing preflight in milliseconds.
func gzipDecompressedBound(wantBytes, uncompressedBytes int64) int64 {
	ratioBound := importSaturatingMul(wantBytes, defaultGzipExpansionRatio)
	if uncompressedBytes > ratioBound {
		return uncompressedBytes
	}
	return ratioBound
}

// importDataBytes returns the on-disk footprint of the LOADED DATA once an
// import completes - not the staged copy. For a non-gzip upload the staged
// bytes ARE the data (dataBytes == wantBytes). For a gzip upload the
// footprint is gzipDecompressedBound(wantBytes, uncompressedBytes) - see
// that function's doc comment for why this is a floor, not a straight
// pass-through of the declared hint. Shared by importDiskNeeded
// (create-time: wantBytes is the declared upload size) and
// importCommitDiskNeeded (commit-time: wantBytes is the ACTUALLY staged
// size) so the two never compute "the data footprint" differently.
func importDataBytes(wantBytes int64, gzipped bool, uncompressedBytes int64) int64 {
	if !gzipped {
		return wantBytes
	}
	return gzipDecompressedBound(wantBytes, uncompressedBytes)
}

// importDiskNeeded computes the free-disk bytes an import needs to land AT
// CREATE TIME, given what the create request declared. Pure arithmetic -
// no syscall - so the 3x/gzip-bound math is directly unit-testable
// independent of the test machine's actual free disk; importDiskCheck
// below is the only caller that adds the syscall.
//
// The staged copy (wantBytes) sits on disk for the ENTIRE load, not just
// the upload: purgeImportStaging only runs in the terminal defer, after
// the transaction (import_run.go runImport / import_sql.go
// runSQLRestore), so at load time free disk is already F - wantBytes
// before a single data page or WAL frame is written. On top of that, the
// atomic load needs roughly 2x its DATA footprint - once for the table's
// own pages, once for the write-ahead log, which holds every dirty page
// until commit. See importCommitDiskNeeded for the COMMIT-time variant,
// where the staged copy is already on disk and therefore already
// reflected in the free-disk measurement - demanding it again there
// double-counts.
func importDiskNeeded(wantBytes int64, gzipped bool, uncompressedBytes int64) int64 {
	dataBytes := importDataBytes(wantBytes, gzipped, uncompressedBytes)
	return importSaturatingAdd(wantBytes, importSaturatingMul(2, dataBytes))
}

// importCommitDiskNeeded computes the free-disk bytes STILL needed AT
// COMMIT TIME, after stagedBytes has already been written to disk. Unlike
// importDiskNeeded (create-time, where free disk F0 predates the staged
// copy, so the requirement is F0 >= wantBytes + 2*dataBytes), free disk at
// commit is ALREADY F0 - stagedBytes - the staged copy is not a future
// cost, it already happened and the syscall already sees it missing.
// Passing stagedBytes again as the staged-copy term (as importDiskNeeded
// does) double-counts it, demanding F1 >= stagedBytes + 2*dataBytes when
// the true remaining need is only 2*dataBytes - which rejects, at commit,
// an import that had every reason to pass (nothing about the disk
// changed) on free disk in [stagedBytes+2*dataBytes, 2*stagedBytes+2*
// dataBytes) - destroying the "fail in milliseconds" property the
// create-time preflight exists to protect, after the client has already
// paid for the full upload.
func importCommitDiskNeeded(stagedBytes int64, gzipped bool, uncompressedBytes int64) int64 {
	dataBytes := importDataBytes(stagedBytes, gzipped, uncompressedBytes)
	return importSaturatingMul(2, dataBytes)
}

// importDiskCheck is importDiskNeeded plus the actual free-disk syscall -
// the CREATE-time half of the pair. See importCommitDiskCheck for the
// commit-time counterpart (importCommitDiskNeeded, not importDiskNeeded).
func importDiskCheck(app *App, wantBytes int64, gzipped bool, uncompressedBytes int64) error {
	free, err := freeDiskBytes(app.Dir)
	if err != nil {
		// Non-fatal: a preflight that cannot measure disk simply does not
		// apply this gate.
		return nil
	}
	need := importDiskNeeded(wantBytes, gzipped, uncompressedBytes)
	if free < need {
		return fmt.Errorf("insufficient disk: import needs ~%d bytes (staged copy + data + write-ahead log) but only %d are free", need, free)
	}
	return nil
}

// importCommitDiskCheck is handleImportCommit's disk gate: it re-checks
// free disk against GROUND TRUTH (the ACTUALLY staged byte count and
// CURRENT free disk) right before starting the load - create-time
// preflight only ever saw a DECLARED size and whatever free disk existed
// minutes-to-hours earlier. It is NOT importDiskCheck reused with the
// staged count as wantBytes: at commit time the staged copy is already on
// disk (already reflected in the freeDiskBytes syscall), so the
// outstanding need is importCommitDiskNeeded's 2x-data-only figure, not
// importDiskNeeded's staged-copy-plus-2x-data figure.
func importCommitDiskCheck(app *App, stagedBytes int64, gzipped bool, uncompressedBytes int64) error {
	free, err := freeDiskBytes(app.Dir)
	if err != nil {
		return nil
	}
	need := importCommitDiskNeeded(stagedBytes, gzipped, uncompressedBytes)
	if free < need {
		return fmt.Errorf("insufficient disk: import needs ~%d more bytes (data + write-ahead log) but only %d are free", need, free)
	}
	return nil
}

// importPreflight rejects an import that cannot possibly land, before the
// client uploads a single byte. Gates:
//
//  1. The configured ceiling (DoS backstop).
//  2. uncompressed_bytes range/plausibility: never negative,
//     never past the configured ceiling, never an implausible multiple of
//     the declared (compressed) bytes.
//  3. The app's storage cap, projected from current database bytes plus
//     the loaded data and transient WAL. Staging is not database usage.
//  4. Free disk - see importDiskNeeded for the arithmetic.
//
// An upload that cannot land must fail in milliseconds, not after the
// whole file has been sent.
func importPreflight(app *App, wantBytes int64, gzipped bool, uncompressedBytes int64) error {
	if wantBytes <= 0 {
		return fmt.Errorf("bytes must be a positive count of the file's size")
	}
	if ceiling := maxImportBytes(); wantBytes > ceiling {
		return fmt.Errorf("import of %d bytes exceeds the %d byte ceiling (raise BENMORE_MAX_IMPORT_BYTES to allow it)", wantBytes, ceiling)
	}
	if uncompressedBytes < 0 {
		return fmt.Errorf("uncompressed_bytes must not be negative")
	}
	if uncompressedBytes > 0 {
		if ceiling := maxImportBytes(); uncompressedBytes > ceiling {
			return fmt.Errorf("uncompressed_bytes of %d exceeds the %d byte import ceiling (raise BENMORE_MAX_IMPORT_BYTES to allow it)", uncompressedBytes, ceiling)
		}
		if ratioCap := importSaturatingMul(wantBytes, maxPlausibleGzipRatio); uncompressedBytes > ratioCap {
			return fmt.Errorf("uncompressed_bytes of %d is implausible for a %d byte upload (exceeds a %dx expansion ratio) - omit uncompressed_bytes to let the server assume a generous fallback ratio instead", uncompressedBytes, wantBytes, maxPlausibleGzipRatio)
		}
	}
	if reason, blocked := checkStorageCap(app, importCommitDiskNeeded(wantBytes, gzipped, uncompressedBytes)); blocked {
		return fmt.Errorf("storage cap reached: %s", reason)
	}
	return importDiskCheck(app, wantBytes, gzipped, uncompressedBytes)
}

// freeDiskBytes reports bytes available to an unprivileged process on the
// filesystem holding dir. An error is non-fatal to the caller: a preflight
// that cannot measure disk simply does not apply that gate. A package-level
// var (not a plain func) so tests can inject a synthetic free-disk value -
// the real syscall can't be made to report an arbitrary figure, and a
// commit-vs-create double-count is only observable at a specific
// free-disk band, not in the pure importDiskNeeded arithmetic.
var freeDiskBytes = realFreeDiskBytes

// loadImportSession reads one session row.
func loadImportSession(db *sql.DB, id string) (*importSession, error) {
	var s importSession
	var gz int
	var ignored string
	err := db.QueryRow(`SELECT id, table_name, format, gzip, bytes_total,
		uncompressed_bytes, sha256, null_as, state, rows_loaded, error,
		created_by, created_by_subject, owner_user_id, owner_email, replace_rows, ignored_keys
		FROM _benmore_imports WHERE id = ?`, id).
		Scan(&s.ID, &s.TableName, &s.Format, &gz, &s.BytesTotal,
			&s.UncompressedBytes, &s.SHA256, &s.NullAs, &s.State, &s.RowsLoaded,
			&s.Error, &s.CreatedBy, &s.CreatedBySubject, &s.OwnerUserID, &s.OwnerEmail, &s.Replace, &ignored)
	if err != nil {
		return nil, err
	}
	if ignored != "" {
		if err := json.Unmarshal([]byte(ignored), &s.IgnoredKeys); err != nil {
			return nil, fmt.Errorf("import %s: ignored_keys: %w", id, err)
		}
	}
	s.Gzip = gz != 0
	return &s, nil
}

// saveImportState records a terminal (or transitional) state. Progress
// during a run is NOT written here - see importProgress in import_run.go
// for why an in-flight transaction cannot publish its own row count.
func saveImportState(db *sql.DB, id, state string, rows int64, errMsg string) error {
	_, err := db.Exec(`UPDATE _benmore_imports
		SET state = ?, rows_loaded = ?, error = ?,
		    completed_at = CASE WHEN ? IN ('completed','failed','cancelled')
		                        THEN datetime('now') ELSE completed_at END
		WHERE id = ?`, state, rows, errMsg, state, id)
	return err
}

func saveImportStateIf(db *sql.DB, id, from, state string, rows int64, errMsg string) (bool, error) {
	res, err := db.Exec(`UPDATE _benmore_imports
		SET state = ?, rows_loaded = ?, error = ?, lease_expires_at = NULL,
		    completed_at = CASE WHEN ? IN ('completed','failed','cancelled')
		                        THEN datetime('now') ELSE completed_at END
		WHERE id = ? AND state = ?`, state, rows, errMsg, state, id, from)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
