//go:build !cli

package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

// txCommitGuard wraps an in-flight *sql.Tx so it is finalized (rolled back)
// exactly once, even if the caller's stack unwinds via a PANIC between
// Begin() and the caller's own explicit commit/rollback logic.
//
// The pattern: `defer guard.rollbackUnlessHandled()` immediately after
// Begin() - before running any step/flow logic - then call
// guard.MarkHandled() right alongside every explicit Commit()/Rollback()
// call on the normal paths. If a panic unwinds the stack before reaching
// those explicit calls, MarkHandled has not been called, so the deferred
// rollbackUnlessHandled fires and finalizes the tx; on the normal
// success/error paths it becomes a no-op.
//
// Both runCron (cron.go) and runFlowJob (below) need it: a panic
// inside executeSteps unwinds straight past the commit/rollback logic to an
// OUTER recover() (runCron's own, or processNextJob's top-level one),
// which only logs the panic and does not finalize the *sql.Tx. Without the
// guard its connection would not return to the pool, and under SQLite WAL
// an unreturned write-tx holds the app's write lock until restart. See
// TestJobTxCommitGuard* in jobs_transaction_test.go for a direct test of
// this exact panic path.
type txCommitGuard struct {
	tx      *sql.Tx
	handled bool
}

// rollbackUnlessHandled is the function to `defer`. No-op if MarkHandled
// was already called (the normal commit/rollback path ran to completion)
// or if the guard wraps no tx (non-transactional run).
func (g *txCommitGuard) rollbackUnlessHandled() {
	if g == nil || g.tx == nil || g.handled {
		return
	}
	if err := g.tx.Rollback(); err != nil && err != sql.ErrTxDone {
		log.Printf("txCommitGuard: panic-path rollback error: %s", err)
	}
}

// MarkHandled tells the guard the tx has already been explicitly committed
// or rolled back by the normal code path, so the deferred
// rollbackUnlessHandled becomes a no-op. Call it right next to EVERY
// explicit Commit()/Rollback() - including when Commit() itself returns an
// error, since database/sql treats the Tx as done either way and a second
// Rollback attempt would just be a harmless (but confusing) sql.ErrTxDone.
func (g *txCommitGuard) MarkHandled() {
	if g != nil {
		g.handled = true
	}
}

// EnsureJobsTable creates the background jobs table.
func EnsureJobsTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_jobs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		job_type TEXT NOT NULL DEFAULT 'flow',
		flow_name TEXT NOT NULL DEFAULT '',
		payload TEXT,
		status TEXT DEFAULT 'pending', -- jobStatuses: pending | running | completed | failed
		attempts INTEGER DEFAULT 0,
		max_attempts INTEGER DEFAULT 3,
		error TEXT,
		run_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		not_before DATETIME,
		started_at DATETIME,
		completed_at DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	db.Exec("CREATE INDEX IF NOT EXISTS idx_jobs_status ON _benmore_jobs(status, run_at)")
	// Add job_type column if upgrading from older schema
	db.Exec("ALTER TABLE _benmore_jobs ADD COLUMN job_type TEXT NOT NULL DEFAULT 'flow'")
	// Capability token for the public status endpoint. The status_url
	// handed to an async-flow submitter carries this unguessable token, so
	// a serial job id cannot be enumerated to read another caller's job
	// status + error strings. Best-effort ALTER covers both fresh and
	// upgraded tables.
	db.Exec("ALTER TABLE _benmore_jobs ADD COLUMN status_token TEXT")
	// Lease expiry for in-flight ('running') jobs. A claimed job carries
	// a lease the worker heartbeats while it runs; if the worker dies the lease
	// expires and a recovery pass can act on the orphan. Without a lease an
	// orphaned 'running' job either sticks forever or (worse) gets blindly
	// re-run. Best-effort ALTER covers fresh + upgraded tables.
	db.Exec("ALTER TABLE _benmore_jobs ADD COLUMN lease_expires_at DATETIME")
	// Optional idempotency/uniqueness key. Active jobs (pending/running)
	// sharing a key collapse to the existing job instead of duplicating work
	// (double-click, client retry, redelivered webhook). The partial UNIQUE
	// index enforces this only while a job is active; completed/failed rows
	// release the key. Best-effort ALTER covers fresh + upgraded tables.
	db.Exec("ALTER TABLE _benmore_jobs ADD COLUMN unique_key TEXT")
	db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_unique_active ON _benmore_jobs(unique_key) WHERE unique_key IS NOT NULL AND unique_key != '' AND status IN ('pending', 'running')")
	ensureCronJobUniqueIndex(db)
	// Retry gate that preserves ordering. The strictly ordered job chains
	// (several jobs for one project) guarantee order purely via
	// strictly-increasing PAST run_at on the single serial worker. A retry
	// that rewrote run_at = now + backoff - a FUTURE time later than every
	// queued `-1 days` stamp - would let a transient failure on an early
	// stage land its retry AFTER the whole chain, so later stages would run
	// without that stage's output. A failed attempt keeps its original
	// run_at and instead sets not_before to the backoff time; the claim
	// query treats not_before as a head-of-line gate so the retry stays in
	// its original position and never jumps behind later stages. Best-effort
	// ALTER covers fresh + upgraded tables.
	db.Exec("ALTER TABLE _benmore_jobs ADD COLUMN not_before DATETIME")
	// How many rows a completed cron or flow job wrote; NULL for other job
	// types and for a run that did not complete.
	db.Exec("ALTER TABLE _benmore_jobs ADD COLUMN rows_written INTEGER")
	// Partial index over ONLY the pending, backing-off rows (not_before set).
	// processNextJob's scoped ordering gate runs a correlated NOT EXISTS looking
	// for an earlier same-project predecessor that is currently in backoff; that
	// set is normally tiny (backoff happens only on real failures), and this
	// index keeps the subquery from scanning the whole pending backlog to find
	// it. Idempotent; the not_before column exists by now (CREATE + ALTER above).
	db.Exec("CREATE INDEX IF NOT EXISTS idx_jobs_backoff ON _benmore_jobs(run_at) WHERE status = 'pending' AND not_before IS NOT NULL")
	// The claim's NOT EXISTS probes the backing-off rows of the CANDIDATE's
	// project. Indexing the project expression over that same partial set
	// turns the probe into one index seek per candidate instead of a walk of
	// every backing-off row with four json_extract calls each. The expression
	// is guarded by json_valid so a malformed payload can neither fail an
	// UPDATE that moves its row into backoff (index maintenance would raise
	// "malformed JSON") nor error the claim query (it counts as group-less).
	// The claim query must spell the expression identically for SQLite to
	// match the index (jobProjectExprK / jobProjectExprJ).
	db.Exec("CREATE INDEX IF NOT EXISTS idx_jobs_backoff_project ON _benmore_jobs(" + jobProjectExpr("payload") + ", run_at) WHERE status = 'pending' AND not_before IS NOT NULL")
	// Reload can overlap worker generations. Probe the small running set by
	// project without scanning every historical job for each pending candidate.
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_jobs_running_project ON _benmore_jobs(" + jobProjectExpr("payload") + ") WHERE status = 'running'"); err != nil {
		log.Printf("jobs: running-project index unavailable: %v", err)
	}
}

// ensureCronJobUniqueIndex makes a cron key (cron:<id>:<minute>) unique in
// every status. The active-only index above alone would let a sibling
// scheduler insert a second run of a minute whose first run completed
// between its lookup and its insert. Duplicates of one minute are removed
// once, before the index first exists (keeping the oldest row, and never a
// running one: a sibling may be executing it); while a running duplicate
// remains the index is not created and the next start tries again.
func ensureCronJobUniqueIndex(db *sql.DB) {
	const where = "job_type = 'cron' AND unique_key IS NOT NULL"
	var exists int
	if db.QueryRow("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_jobs_cron_unique'").Scan(&exists) == nil {
		return
	}
	if res, err := db.Exec("DELETE FROM _benmore_jobs WHERE " + where + " AND status <> 'running' AND id NOT IN (SELECT MIN(id) FROM _benmore_jobs WHERE " + where + " GROUP BY unique_key)"); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("jobs: removed %d duplicate cron run(s) of an already-fired minute", n)
		}
	}
	if _, err := db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_cron_unique ON _benmore_jobs(unique_key) WHERE " + where); err != nil {
		log.Printf("jobs: cron same-minute unique index not created (%v); a cluster sibling can fire a minute twice", err)
	}
}

// Job statuses (_benmore_jobs.status). The table has no CHECK constraint;
// writers keep to this set.
const (
	jobStatusPending   = "pending"
	jobStatusRunning   = "running"
	jobStatusCompleted = "completed"
	jobStatusFailed    = "failed"
)

var jobStatuses = []string{jobStatusPending, jobStatusRunning, jobStatusCompleted, jobStatusFailed}

// jobProjectExpr is the ordering-group expression for a payload column
// reference. It is shared by the expression index and the claim query.
func jobProjectExpr(payloadCol string) string {
	return "(CASE WHEN json_valid(" + payloadCol + ") THEN json_extract(" + payloadCol + ", '$.project_id') END)"
}

var (
	jobProjectExprJ = jobProjectExpr("j.payload")
	jobProjectExprK = jobProjectExpr("k.payload")
)

// jobClaimSQL selects the next claimable job (see processNextJob for the
// ordering-gate semantics). The NOT EXISTS probes use the backoff-project and
// running-project partial indexes. This selection must be part of the atomic
// UPDATE below when actually claiming work.
var jobClaimSQL = `
		SELECT j.id, j.job_type, j.flow_name, j.payload, j.attempts, j.max_attempts
		FROM _benmore_jobs j
		WHERE j.status = 'pending'
		  AND j.run_at <= datetime('now')
		  AND (j.not_before IS NULL OR j.not_before <= datetime('now'))
		  AND NOT EXISTS (
		        SELECT 1 FROM _benmore_jobs k
		         WHERE k.status = 'pending'
		           AND k.run_at <= datetime('now')
		           AND k.not_before IS NOT NULL AND k.not_before > datetime('now')
		           AND ` + jobProjectExprJ + ` IS NOT NULL
		           AND ` + jobProjectExprK + ` IS NOT NULL
		           AND ` + jobProjectExprK + `
		               IS ` + jobProjectExprJ + `
		           AND (k.run_at < j.run_at
		                OR (k.run_at = j.run_at AND k.id < j.id))
		  )
		  AND NOT EXISTS (
		        SELECT 1 FROM _benmore_jobs k
		         WHERE k.status = 'running'
		           AND ` + jobProjectExprJ + ` IS NOT NULL
		           AND ` + jobProjectExprK + ` IS ` + jobProjectExprJ + `
		  )
		ORDER BY j.run_at ASC, j.id ASC
		LIMIT 1
	`

// Claim and group exclusion share SQLite's atomic write statement. RETURNING
// reports the pre-claim attempt count expected by execution/retry bookkeeping.
// QueryRow.Scan closes the returning rows before any job body is executed.
var jobClaimAndStartSQL = `UPDATE _benmore_jobs
	SET status = 'running', started_at = datetime('now'),
	    attempts = COALESCE(attempts, 0) + 1, lease_expires_at = ?
	WHERE status = 'pending' AND id = (SELECT id FROM (` + jobClaimSQL + `))
	RETURNING id, job_type, flow_name, COALESCE(payload, ''), attempts - 1, COALESCE(max_attempts, 1)`

// defaultJobsLeaseTTL bounds how long a claimed job may run before its lease is
// considered orphaned. The worker heartbeats (extends) the lease on this
// cadence while the job body runs, so a live worker never loses its claim;
// only a crashed/hung worker lets the lease lapse. Sized well above a typical
// hook/flow runtime; long jobs are kept alive by the heartbeat.
const defaultJobsLeaseTTL = 5 * time.Minute

// jobsLeaseTTL resolves the effective lease window, overridable per-deployment
// via the BENMORE_JOB_LEASE_SECONDS env var (the main knob for crash-recovery
// latency: shorter recovers faster but heartbeats more often). Invalid or
// absent values fall back to the 5m default.
func jobsLeaseTTL() time.Duration {
	if v := os.Getenv("BENMORE_JOB_LEASE_SECONDS"); v != "" {
		if secs, err := strconv.ParseInt(v, 10, 64); err == nil && secs > 0 && secs <= math.MaxInt64/int64(time.Second) {
			return time.Duration(secs) * time.Second
		}
	}
	return defaultJobsLeaseTTL
}

// jobsHeartbeatInterval is how often the running worker re-extends its lease.
// Must be comfortably below the lease window so a brief stall never drops the
// claim (one third gives two renewal chances before expiry). A 1s floor keeps
// it sane for very short test windows. (A fixed lease with no heartbeat
// would let a second worker re-run any job that outran the lease.)
func jobsHeartbeatInterval() time.Duration {
	hb := jobsLeaseTTL() / 3
	if hb < time.Second {
		hb = time.Second
	}
	return hb
}

// jobsRerunSafeTypes is the allowlist of job types whose side effects are
// idempotent enough to re-run after a worker crash mid-execution
// (at-least-once delivery). Lease-recovery only requeues these; every other
// type is failed-closed rather than risk a duplicate email / webhook / SQL
// mutation.
//
//   - "flow" / "hook" are NOT here: their bodies can send mail or mutate rows
//     and the framework can't prove a partial run left no trace.
//   - "cron" is NOT here either: a cron body runs the SAME arbitrary flow steps
//     (run: api/email/sql) as a flow job, so it is not categorically safe to
//     re-run. Cron recovery is handled CONDITIONALLY in jobsRecoverOrphanedJobs
//     (only when the cron opted into at-least-once retries with budget left).
//   - "webhook_subscription" is the one genuinely safe entry: subscribers are
//     contractually expected to dedupe deliveries by id/HMAC.
func jobsRerunSafeTypes() map[string]bool {
	safe := map[string]bool{
		"webhook_subscription": true,
	}
	for _, typ := range splitCommaList(os.Getenv("BENMORE_JOB_RERUN_SAFE_TYPES")) {
		if typ != "" {
			safe[typ] = true
		}
	}
	return safe
}

// EnqueueJob adds a flow job to the background queue.
//
// `run_at` is stored in SQLite's `datetime()` text format -
// `2006-01-02 15:04:05` with a literal space separator, no `T`, no
// `Z`. The worker compares it to `datetime('now')` in SQL text-wise:
// RFC3339 here would put `T`(84) where `datetime('now')` puts ` `(32),
// so the lexicographic `<=` check would never fire and the job would
// sit in `pending` forever.
const sqliteDateTimeLayout = "2006-01-02 15:04:05"

type jobEnqueueExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// EnqueueJob and its variants queue a flow job that runs once (max_attempts
// 1); enqueueFlowJob queues one with the attempts its flow declares.
//
// EnqueueJob returns (id, statusToken, error). statusToken is the unguessable
// capability the caller embeds in the status_url so the submitter (authed OR
// anonymous) can poll GET /api/_jobs/{id}/status?token=... without exposing
// every job to id-enumeration.
func EnqueueJob(db *sql.DB, flowName string, payload map[string]any, runAt *time.Time) (int64, string, error) {
	return enqueueTypedJob(db, "flow", "", flowName, payload, runAt, jobEnqueueOpts{})
}

func EnqueueJobUnique(db *sql.DB, uniqueKey, flowName string, payload map[string]any, runAt *time.Time) (int64, string, error) {
	return enqueueTypedJob(db, "flow", uniqueKey, flowName, payload, runAt, jobEnqueueOpts{})
}

// enqueueFlowJob queues a run of flowName that may take maxAttempts runs
// (flowJobMaxAttempts: 1 unless the flow declares on.request.max_attempts).
func enqueueFlowJob(exec jobEnqueueExecer, uniqueKey, flowName string, payload map[string]any, runAt *time.Time, maxAttempts int) (int64, string, error) {
	return enqueueTypedJob(exec, "flow", uniqueKey, flowName, payload, runAt, jobEnqueueOpts{maxAttempts: maxAttempts})
}

// EnqueueCronJob enqueues a durable cron run.
//
// maxAttempts is the per-cron retry budget; pass 1 for at-most-once
// behavior (a failing step is NOT retried), or >1 to opt into
// at-least-once retries. See cron.go cronMaxAttempts for how a cron
// definition selects this.
//
// dedupAnyStatus closes the same-minute duplicate-fire window: the cron
// unique_key is minute-specific
// (cron:<id>:<minute>), so the existence of ANY prior row with that key
// - including a `completed` one - means that minute already fired. The
// generic active-only dedup would let a completed row be re-enqueued
// after a restart inside the same minute; for cron we additionally
// collapse against completed/failed rows so a lost last_fire can never
// cause a double fire.
func EnqueueCronJob(db jobEnqueueExecer, cronID, uniqueKey string, payload map[string]any, runAt *time.Time, maxAttempts int) (int64, string, error) {
	return enqueueTypedJob(db, "cron", uniqueKey, cronID, payload, runAt, jobEnqueueOpts{
		maxAttempts:    maxAttempts,
		dedupAnyStatus: true,
	})
}

// jobEnqueueOpts carries optional, type-specific enqueue behavior so the
// generic enqueue path stays a single code path.
type jobEnqueueOpts struct {
	// maxAttempts overrides the column DEFAULT (3) when > 0. A flow job
	// without one gets 1: it runs once (flows_job_attempts.go).
	maxAttempts int
	// dedupAnyStatus, when set, treats a matching unique_key in ANY status
	// (including completed/failed) as a duplicate to collapse against.
	dedupAnyStatus bool
}

func enqueueTypedJob(exec jobEnqueueExecer, jobType, uniqueKey, flowName string, payload map[string]any, runAt *time.Time, opts jobEnqueueOpts) (int64, string, error) {
	uniqueKey = strings.TrimSpace(uniqueKey)
	if uniqueKey != "" {
		if id, token, ok := findJobByUniqueKey(exec, uniqueKey, opts.dedupAnyStatus); ok {
			return id, token, nil
		}
	}
	if jobType == "flow" && opts.maxAttempts <= 0 {
		opts.maxAttempts = 1
	}
	// Surface marshal failures rather than silently enqueuing an
	// empty/partial body: a payload that fails to marshal (e.g. a
	// non-serializable value) would otherwise run the flow with no input.
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, "", fmt.Errorf("marshal job payload: %w", err)
	}
	ra := time.Now()
	if runAt != nil {
		ra = *runAt
	}
	token := generateToken(18)
	// err is already declared by the json.Marshal above; only result is new.
	var result sql.Result
	if opts.maxAttempts > 0 {
		result, err = exec.Exec(
			"INSERT INTO main._benmore_jobs (job_type, flow_name, payload, run_at, status_token, unique_key, max_attempts) VALUES (?, ?, ?, ?, ?, ?, ?)",
			jobType, flowName, string(data), ra.UTC().Format(sqliteDateTimeLayout), token, nullIfEmpty(uniqueKey), opts.maxAttempts,
		)
	} else {
		result, err = exec.Exec(
			"INSERT INTO main._benmore_jobs (job_type, flow_name, payload, run_at, status_token, unique_key) VALUES (?, ?, ?, ?, ?, ?)",
			jobType, flowName, string(data), ra.UTC().Format(sqliteDateTimeLayout), token, nullIfEmpty(uniqueKey),
		)
	}
	if err != nil {
		if uniqueKey != "" && isUniqueJobConstraintErr(err) {
			// The index refused the key, so the row holding it is visible
			// here: an insert only reaches the index on a current snapshot
			// (a stale one fails with SQLITE_BUSY_SNAPSHOT instead). The
			// lookup above missed it because a competitor inserted it since,
			// or because it has no status token; such a row gets one so the
			// caller has the job's id and a usable status_url, never id 0.
			var id int64
			var held string
			if exec.QueryRow(`UPDATE main._benmore_jobs SET status_token = COALESCE(NULLIF(status_token, ''), ?)
				WHERE id = (SELECT id FROM main._benmore_jobs WHERE unique_key = ? AND (? OR status IN ('pending', 'running')) ORDER BY id DESC LIMIT 1)
				RETURNING id, status_token`, token, uniqueKey, opts.dedupAnyStatus).Scan(&id, &held) == nil {
				return id, held, nil
			}
		}
		return 0, "", err
	}
	// SQLite can report success for an ignored INSERT and retain the
	// connection's previous insert id. Never issue a receipt for that row.
	if n, err := result.RowsAffected(); err != nil {
		return 0, "", err
	} else if n != 1 {
		return 0, "", fmt.Errorf("job enqueue wrote %d rows, expected one", n)
	}
	id, err := result.LastInsertId()
	return id, token, err
}

// mutationJobEnqueuer is implemented by a mutation transaction whose owner must
// learn about, and may stamp, every durable job the mutation queues (a
// connector command records each one as an effect). Anything else queues
// the job as is.
type mutationJobEnqueuer interface {
	enqueueMutationJob(kind, table, action, jobType, flowName string, payload map[string]any) error
}

// enqueueMutationJob queues the job a hook or webhook subscription needs, in
// the mutation's own transaction. kind is "hook" or "webhook".
func enqueueMutationJob(tx mutationTx, kind, table, action, jobType, flowName string, payload map[string]any) error {
	if q, ok := tx.(mutationJobEnqueuer); ok {
		return q.enqueueMutationJob(kind, table, action, jobType, flowName, payload)
	}
	_, _, err := enqueueTypedJob(tx, jobType, "", flowName, payload, nil, jobEnqueueOpts{})
	return err
}

// findJobByUniqueKey looks up an existing job by unique_key. When
// anyStatus is false it only matches active (pending/running) rows - the
// partial-index semantics that let a key be reused once the prior job
// finished. When anyStatus is true it matches a row in any status, used
// by cron's minute-specific keys so a completed run can never be
// re-enqueued for the same minute.
func findJobByUniqueKey(q jobEnqueueExecer, uniqueKey string, anyStatus bool) (int64, string, bool) {
	var id int64
	var token string
	query := `
		SELECT id, COALESCE(status_token, '')
		FROM main._benmore_jobs
		WHERE unique_key = ?
		  AND status IN ('pending', 'running')
		ORDER BY id DESC
		LIMIT 1
	`
	if anyStatus {
		query = `
		SELECT id, COALESCE(status_token, '')
		FROM main._benmore_jobs
		WHERE unique_key = ?
		ORDER BY id DESC
		LIMIT 1
	`
	}
	if err := q.QueryRow(query, uniqueKey).Scan(&id, &token); err != nil {
		return 0, "", false
	}
	// Guard against a row without a status_token carrying the same key:
	// returning an empty token would make the caller build a status_url the
	// status endpoint rejects. Treat a tokenless row as "no usable dedup hit"
	// so a fresh row (with a token) is inserted instead of handing back a
	// broken status URL.
	if token == "" {
		return 0, "", false
	}
	return id, token, true
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// isUniqueJobConstraintErr reports whether err is the UNIQUE-constraint
// violation from idx_jobs_unique_active. It matches the typed go-sqlite3 error
// (ErrConstraint + ErrConstraintUnique extended code) rather than scraping the
// error string, which is fragile across driver/SQLite versions and locales.
func isUniqueJobConstraintErr(err error) bool {
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) {
		return sqliteErr.Code == sqlite3.ErrConstraint &&
			sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique
	}
	return false
}

// EnqueueHookJob adds a hook execution job to the background queue.
// Hooks are enqueued instead of executed in goroutines - this provides
// durability (survives crashes), retry on failure, and visibility. The row's
// encrypted.yaml values are sealed (sealJobPayloadRow); a job whose row can't
// be sealed is not queued.
func EnqueueHookJob(app *App, hook Hook, table string, row map[string]any) {
	db := app.DB
	payload := hookJobPayload(hook, table, row)
	if err := sealJobPayloadRow(db, app, table, payload); err != nil {
		log.Printf("HOOK [%s] not queued: %s", table, err)
		return
	}
	data, _ := json.Marshal(payload)
	if _, err := db.Exec(
		"INSERT INTO _benmore_jobs (job_type, flow_name, payload, run_at) VALUES ('hook', 'hook', ?, datetime('now'))",
		string(data),
	); err != nil {
		log.Printf("HOOK [%s] not queued: %v", table, err)
		reportError(app, errorEvent{Source: "server", Kind: "hook", Level: "error", Type: "hook_enqueue", Message: jobErrorText(app, err.Error()), Handled: true, Tags: map[string]string{"table": table}})
	}
}

// hookJobPayload serializes a Hook + its row into the durable job payload the
// worker later reconstructs via hookFromJobPayload. Every action the Hook can
// carry MUST be represented here or it is silently dropped crossing the queue
// (a hook whose `sms:` or `ws:` is absent here fires, reports job success,
// and does nothing). Keep this in lockstep with hookFromJobPayload. The
// event's table rides along so delivery can tell which row columns are
// hidden (hookDefaultBody).
func hookJobPayload(hook Hook, table string, row map[string]any) map[string]any {
	h := map[string]any{
		"sql":     hook.SQL,
		"webhook": hook.Webhook,
		"body":    hook.Body,
	}
	if table != "" {
		h["table"] = table
	}
	if hook.reportEvent != "" {
		h["event"] = hook.reportEvent
	}
	if hook.Email != nil {
		h["email_to"] = hook.Email.To
		h["email_subject"] = hook.Email.Subject
		h["email_template"] = hook.Email.Template
		// An inline body travels with the job: without it every queued hook
		// email with `body:` would go out empty (or be refused by the provider).
		h["email_body"] = hook.Email.Body
	}
	if hook.Notify != nil {
		h["notify"] = marshalNotifyHook(hook.Notify)
	}
	if hook.SMS != nil {
		h["sms"] = map[string]any{"to": hook.SMS.To, "body": hook.SMS.Body}
	}
	if hook.WS != nil {
		h["ws"] = map[string]any{"room": hook.WS.Room, "payload": hook.WS.Payload}
	}
	return map[string]any{"_hook": h, "_row": row}
}

// StartJobWorker runs a background goroutine that processes pending jobs.
// It exits when app.Stop is closed (hot reload / shutdown) so a build
// session's many pushes don't leave a pile of duplicate workers behind:
// every reload starts a worker, and N reloads must not mean N+1
// concurrent workers all racing to claim the same jobs. Adaptive
// cadence: drain back-to-back while the queue is non-empty, idle at 1s when
// empty (a fixed 1s sleep would cap throughput at one job/second regardless
// of backlog).
//
// The worker is tracked (app.startJobRunner), so a `serve` process's
// Shutdown lets the job in progress finish (up to jobDrainTimeout) before it
// closes the database. Untracked, a restart would close the database under
// the running job: its remaining steps would fail, its final status write
// would fail with them, and the row would stay 'running' until lease
// recovery marked it failed as a crash.
func StartJobWorker(app *App) {
	EnsureJobsTable(app.DB)

	app.startJobLoop("jobs.worker", func(stop <-chan struct{}) {
		recoverCheck := time.NewTicker(jobsHeartbeatInterval())
		defer recoverCheck.Stop()
		// Sweep stale leases left by a previous crash, once this worker may
		// run jobs: at start, or at resume when it started paused.
		swept := false
		for {
			select {
			case <-stop:
				return
			default:
			}
			// A paused hosted app claims nothing (app_pause.go): pending
			// jobs stay pending, and lapsed leases are left for resume. The
			// job in progress when the pause arrived has already finished,
			// because this is asked between jobs.
			if backgroundWorkPaused(app) {
				if !waitWhilePaused(stop) {
					return
				}
				continue
			}
			// Check even while draining a continuous backlog. A busy queue
			// must not keep crashed workers' project groups locked indefinitely.
			select {
			case <-recoverCheck.C:
				swept = false
			default:
			}
			if !swept {
				swept = true
				jobsRecoverOrphanedJobs(app)
			}
			if processNextJob(app) {
				continue // a job ran - more may be queued, drain without sleeping
			}
			select {
			case <-stop:
				return
			case <-recoverCheck.C:
				swept = false
			case <-time.After(1 * time.Second):
			}
		}
	})

	log.Printf("  jobs: background worker started")
}

// serveJobDrainTimeout is how long a single-app `serve` process's Shutdown
// waits for the job or scheduled flow in progress. It is short enough that
// the HTTP drain plus this wait fit inside a service manager's stop timeout.
const serveJobDrainTimeout = 8 * time.Second

// jobsRecoverRequeueGuard limits a crash requeue to jobs with attempts left.
// attempts is counted at claim, so a job whose body kills the process (an
// out-of-memory step, a hung upstream past the lease) exhausts max_attempts
// instead of being claimed, crashing the worker and requeued forever.
const jobsRecoverRequeueGuard = " AND attempts < max_attempts"

// jobLeaseLapsedSQL matches a running row whose lease has passed (first
// argument: now) or that never had one and started before the second
// argument. A claim always writes a lease; a running row without one would
// otherwise hold its project group and unique key forever, because a sweep
// that required a lease would never match it.
const jobLeaseLapsedSQL = "(lease_expires_at < ? OR (lease_expires_at IS NULL AND COALESCE(started_at, created_at) < ?))"

// jobsLegacyLeaseBound is how long a lease-less running row is given before
// recovery treats it as orphaned: far beyond any job a heartbeat keeps alive.
const jobsLegacyLeaseBound = time.Hour

// jobsRecoverOrphanedJobs handles 'running' jobs whose lease has expired - the
// signature of a worker that crashed mid-execution.
//
// Invariant (at-least-once vs duplicate side effects): the job body runs
// OUTSIDE the claim transaction, so we cannot know whether a crashed job's
// emails/webhooks/mutations already fired. Re-running could duplicate them.
// We therefore fail CLOSED: only job types on the jobsRerunSafeTypes allowlist
// (proven idempotent) are requeued to 'pending'; all others are marked
// 'failed' with an explanatory error so an admin can inspect/retry rather than
// risk a silent duplicate delivery.
func jobsRecoverOrphanedJobs(app *App) {
	types, err := recoverJobLeases(app.DB, idempotentFlowJobNames(app))
	if err != nil {
		log.Print("jobs: lease recovery could not complete; will retry on the next sweep")
		return
	}
	for jobType, n := range types {
		log.Printf("jobs: failed %d orphaned %s job(s) with expired lease (worker crash; not re-run to avoid duplicate side effects)", n, jobType)
		reportError(app, errorEvent{Source: "server", Kind: "job", Level: "error", Type: "job_worker_died", Message: "worker died mid-execution; not re-run to avoid duplicate side effects", Handled: true, Tags: map[string]string{"job_type": jobType}, Extra: map[string]any{"orphaned_jobs": n}})
	}
}

// A failed requeue must never fall through to the terminal sweep. Settle
// the entire batch in one transaction and report failures only after commit.
func recoverJobLeases(db *sql.DB, flowNames []string) (map[string]int, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(sqliteDateTimeLayout)
	legacyCutoff := time.Now().Add(-jobsLegacyLeaseBound).UTC().Format(sqliteDateTimeLayout)
	// Requeue only the safe-to-rerun types.
	for jobType := range jobsRerunSafeTypes() {
		if _, err := tx.Exec(
			"UPDATE _benmore_jobs SET status = 'pending', lease_expires_at = NULL WHERE status = 'running' AND job_type = ? AND "+jobLeaseLapsedSQL+jobsRecoverRequeueGuard+" AND json_valid(payload) = 1 AND json_type(payload, '$._mcp_effect') IS NULL",
			jobType, now, legacyCutoff,
		); err != nil {
			return nil, err
		}
	}
	// A flow job runs once on failure unless its flow opts in (max_attempts
	// 1), but a crash of an idempotent flow's job has its own crash budget
	// (idempotentFlowCrashClaims claims).
	for _, flowName := range flowNames {
		if _, err := tx.Exec(
			"UPDATE _benmore_jobs SET status = 'pending', lease_expires_at = NULL WHERE status = 'running' AND job_type = 'flow' AND flow_name = ? AND "+jobLeaseLapsedSQL+" AND attempts < MAX(max_attempts, ?)",
			flowName, now, legacyCutoff, idempotentFlowCrashClaims,
		); err != nil {
			return nil, err
		}
	}
	// Cron jobs run arbitrary flow steps, so they're only re-run when the cron
	// definition opted into at-least-once retries (max_attempts > 1) AND has
	// retry budget left. An at-most-once cron (max_attempts == 1) falls through
	// to the fail-closed sweep below so a partial side effect isn't duplicated;
	// it will fire again on its next schedule anyway.
	if _, err := tx.Exec(
		"UPDATE _benmore_jobs SET status = 'pending', lease_expires_at = NULL WHERE status = 'running' AND job_type = 'cron' AND max_attempts > 1 AND attempts < max_attempts AND "+jobLeaseLapsedSQL,
		now, legacyCutoff,
	); err != nil {
		return nil, err
	}
	// Everything else: fail closed rather than re-run a non-idempotent body.
	rows, err := tx.Query(
		"UPDATE _benmore_jobs SET status = 'failed', error = 'worker died mid-execution; not re-run to avoid duplicate side effects', completed_at = datetime('now'), lease_expires_at = NULL WHERE status = 'running' AND "+jobLeaseLapsedSQL+" RETURNING job_type",
		now, legacyCutoff,
	)
	if err != nil {
		return nil, err
	}
	types := map[string]int{}
	for rows.Next() {
		var jobType string
		if err := rows.Scan(&jobType); err != nil {
			rows.Close()
			return nil, err
		}
		types[jobType]++
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err := errors.Join(err, closeErr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return types, nil
}

func idempotentFlowJobNames(app *App) []string {
	if app == nil {
		return nil
	}
	app.mu.RLock()
	flows := append([]Flow(nil), app.Flows...)
	app.mu.RUnlock()
	var names []string
	for _, flow := range flows {
		if flow.Idempotent {
			names = append(names, flow.Name)
		}
	}
	return names
}

// processNextJob claims and runs at most one job. Returns true if a job was
// claimed (so the caller can drain a backlog without idling).
func processNextJob(app *App) (worked bool) {
	app.jobsInProcess.Add(1)
	defer app.jobsInProcess.Add(-1)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("JOB WORKER PANIC: %v", r)
		}
	}()

	// Claim the next CLAIMABLE pending job. A job is claimable when it is due
	// (run_at has arrived), it is not itself still in retry backoff (not_before
	// has passed), and no earlier-ordered predecessor IN ITS OWN ordering group
	// is still backing off. A currently running member also holds its group
	// until it reaches a terminal/retry state. ORDER BY run_at ASC picks the
	// head of line among the claimable set.
	var id int64
	var jobType, flowName, payload string
	var attempts, maxAttempts int

	// Ordering gate, SCOPED to the ordering group. Strict retry ordering is
	// only required WITHIN a single ordered chain, never across the whole
	// shared `_benmore_jobs` queue. An ordered chain is stamped with its
	// project_id in the payload (the flows enqueue it via
	// `json_object('project_id', …)`), so the ordering GROUP is that
	// project_id, extracted from the payload JSON.
	//
	// A NULL project_id means "not part of any ordered chain", and such a job
	// can NEITHER gate NOR be gated:
	//   - `k.project_id IS NOT NULL` in the predecessor filter means a
	//     group-less job (hook, an async flow, webhook_subscription
	//     delivery, cron) NEVER forms an ordering gate, so a backing-off one of
	//     those can't freeze hook/notification/email delivery sharing the NULL
	//     bucket. An async flow without a project_id and a
	//     webhook_subscription delivery (backs off on a dead 5xx subscriber)
	//     both sit in the NULL bucket with hooks.
	//   - `j.project_id IS NOT NULL` inside the NOT EXISTS short-circuits the
	//     whole gate for a group-less CANDIDATE, so it is always claimable
	//     (subject only to its own not_before) and never blocked by anyone.
	// The two together mean the gate applies ONLY among jobs sharing the SAME
	// NON-NULL project_id. Groups are matched with SQLite's `IS` (not `=`) so a
	// robustly-typed compare of two identical project_ids holds regardless of
	// json_extract's storage class.
	//
	// Effect: a backing-off job gates ONLY the later-ordered jobs of its OWN
	// project. A hook, a webhook job, a DIFFERENT project's chain, or any
	// group-less flow stays claimable instead of stalling behind a failing
	// job for the whole backoff window. A gate keyed off the GLOBAL
	// head-of-line would let one backing-off job with the smallest run_at
	// freeze hooks, emails, and every other job.
	// The selection and transition are one write statement: an overlapping
	// worker cannot claim another member of the same project from a stale
	// pre-claim view. Even an expired running lease holds the group until the
	// existing orphan-recovery policy transitions that row; expiry alone does
	// not authorize concurrent external effects.
	leaseUntil := time.Now().Add(jobsLeaseTTL()).UTC().Format(sqliteDateTimeLayout)
	if err := app.DB.QueryRow(jobClaimAndStartSQL, leaseUntil).Scan(&id, &jobType, &flowName, &payload, &attempts, &maxAttempts); err != nil {
		return false // no due claimable job, or a transient database refusal
	}

	// Heartbeat the lease while the job body runs so a job that legitimately
	// outruns jobsLeaseTTL is not treated as orphaned and re-run concurrently by
	// a second worker. The heartbeat stops as soon as the body returns.
	defer startJobLeaseHeartbeat(app, id, attempts+1)()

	// Malformed persisted input cannot become an empty, successful job. A
	// retry cannot repair the bytes, so finish it as failed before any handler
	// or effect bookkeeping sees partially decoded values. JSON null remains
	// valid because enqueueTypedJob produces it for a nil payload map.
	var data map[string]any
	var jobErr error
	if err := unmarshalJSONExact([]byte(payload), &data); err != nil {
		jobErr = jobNotRetryable{errors.New("invalid job payload: expected a JSON object or null")}
		data = nil
	}
	if data == nil {
		data = make(map[string]any)
	}

	// A job queued by a connector command carries the grant that committed it:
	// it runs only while that grant and the app's authority are still current.
	if jobErr == nil {
		appMCPRecordEffectAttempt(app, data, attempts > 0)
		jobErr = appMCPEffectGate(app, data)
	}

	// Rows the run's SQL wrote; only a cron or flow job counts them.
	var rowsWritten any
	cronRan := false // runCron reports its own failures
	switch {
	case jobErr != nil:
	case jobType == "hook":
		jobErr = executeHookJob(app, data)
	case jobType == "cron":
		cronRan = true
		rowsWritten, jobErr = runQueuedCron(app, flowName, data)
	case jobType == "webhook_subscription":
		jobErr = executeWebhookSubscriptionJob(data, app)
	case jobType == appMCPTransferJobType:
		jobErr = appMCPDeliverExternalTransfer(app, id, data)
	default: // "flow"
		if run := testJobExecutors[jobType]; run != nil {
			jobErr = run(app, flowName, data)
			break
		}
		rowsWritten, jobErr = runFlowJob(app, flowName, data)
	}

	// Every terminal/transition below clears lease_expires_at so a finished or
	// requeued job is never mistaken for an orphan by jobsRecoverOrphanedJobs.
	// Each is a compare-and-set on this claim (status running, this attempt)
	// written through finishJobRow, which retries a write the database
	// refused: the body has run, so a lost write must not leave the row
	// running until recovery fails a success or re-delivers it.
	const claimed = " WHERE id = ? AND status = 'running' AND attempts = ?"
	var note jobCompletedWithNote
	var deferred jobDeferred
	switch {
	case errors.As(jobErr, &deferred) && finishJobRow(app, id, attempts+1,
		// Nothing was attempted (the endpoint's circuit is open): give the
		// attempt back and wait for the cooldown. A delivery deferred for a
		// day spends its attempts like any other failure instead.
		"UPDATE _benmore_jobs SET status = 'pending', attempts = attempts - 1, error = ?, not_before = ?, lease_expires_at = NULL"+claimed+" AND created_at > datetime('now', '-1 day')",
		// not_before has whole seconds and the circuit opens strictly after
		// until: round up with a margin, or the job is re-claimed while the
		// circuit is still shut and spins the worker.
		jobErrorText(app, errorText(deferred.error)), deferred.until.Truncate(time.Second).Add(2*time.Second).UTC().Format(sqliteDateTimeLayout), id, attempts+1):
		log.Printf("JOB DEFERRED [%s/%s] #%d until %s: %s", jobType, flowName, id, deferred.until.Format("15:04:05"), jobErrorText(app, errorText(deferred.error)))
	case errors.As(jobErr, &note):
		// The action that did not take effect already logged why.
		errText := jobErrorText(app, errorText(note.error))
		if finishJobRow(app, id, attempts+1, "UPDATE _benmore_jobs SET status = 'completed', error = ?, completed_at = datetime('now'), lease_expires_at = NULL"+claimed, errText, id, attempts+1) {
			appMCPRecordEffectTelemetry(app, data, appMCPJobEffectOutcome(nil), 1)
		}
	case jobErr != nil:
		// The error is stored, answered on status_url (to an anonymous async
		// caller too) and logged only in its redacted form (jobErrorText).
		errText := jobErrorText(app, errorText(jobErr))
		var final jobNotRetryable
		// A flow job re-runs the whole flow, so it is retried only when its
		// flow opts in and the failure is one a later run can change.
		budget := maxAttempts
		if jobType == "flow" {
			budget = flowJobAttemptBudget(app, flowName, maxAttempts, jobErr)
		}
		if attempts+1 >= budget || errors.As(jobErr, &final) {
			if finishJobRow(app, id, attempts+1, "UPDATE _benmore_jobs SET status = 'failed', error = ?, completed_at = datetime('now'), lease_expires_at = NULL"+claimed, errText, id, attempts+1) {
				appMCPRecordEffectTelemetry(app, data, appMCPJobEffectOutcome(jobErr), 1)
				// A cron run reports its own failure with the job and step
				// (runCron); a second job_failed report would report
				// every failed run twice.
				if !cronRan {
					reportError(app, errorEvent{Source: "server", Kind: "job", Level: "error", Type: "job_failed", Message: errText, Culprit: jobCulprit(jobType, flowName, jobErr), Handled: true, Tags: map[string]string{"job_type": jobType, "flow": flowName, "attempts": fmt.Sprint(attempts + 1)}})
				}
			}
			log.Printf("JOB FAILED [%s/%s] #%d: %s (no more retries)", jobType, flowName, id, errText)
		} else {
			// Cap the backoff shift so a high attempt count can't overflow
			// the shift (1<<attempts wraps negative around attempt 58 -> a
			// negative/zero duration -> hot retry loop). Cap at 2^16 * 30s (~22d).
			shift := uint(attempts)
			if shift > 16 {
				shift = 16
			}
			backoff := time.Duration(1<<shift) * 30 * time.Second
			// Preserve run_at: strictly ordered job chains order jobs by
			// run_at on the single serial worker, so re-stamping run_at to
			// a future time would let this
			// retry land AFTER the whole chain. Keep the original run_at and
			// gate the re-claim with not_before instead - the head-of-line
			// check in the claim query keeps the retry in its original slot.
			notBefore := time.Now().Add(backoff)
			finishJobRow(app, id, attempts+1, "UPDATE _benmore_jobs SET status = 'pending', error = ?, not_before = ?, lease_expires_at = NULL"+claimed,
				errText, notBefore.UTC().Format(sqliteDateTimeLayout), id, attempts+1)
			log.Printf("JOB RETRY [%s/%s] #%d: %s (attempt %d, not_before %s)", jobType, flowName, id, errText, attempts+1, notBefore.Format("15:04:05"))
		}
	default:
		if finishJobRow(app, id, attempts+1, "UPDATE _benmore_jobs SET status = 'completed', rows_written = ?, completed_at = datetime('now'), lease_expires_at = NULL"+claimed, rowsWritten, id, attempts+1) {
			appMCPRecordEffectTelemetry(app, data, appMCPJobEffectOutcome(nil), 1)
		}
	}
	return true
}

// finishJobRow runs a claimed job's closing compare-and-set (query, guarded
// on status running and attempt) and reports whether it changed the row. A
// write refused because the database is busy is retried with backoff for up
// to one lease window while the caller's lease heartbeat keeps running: the
// body already ran, and a row left running would later be failed by
// recovery although it succeeded, or re-delivered. It stops once the row has
// moved on (recovery or an admin got there first) or the app stops. Any
// other error (storage ceiling, a trigger, a closed pool) would not change
// on retry and would hold the single worker, so it is logged loudly at once
// and the row left to lease recovery.
func finishJobRow(app *App, id int64, attempt int, query string, args ...any) bool {
	stop := app.workerStopGeneration()
	deadline := time.Now().Add(jobsLeaseTTL())
	wait := 100 * time.Millisecond
	for try := 1; ; try++ {
		res, err := app.DB.Exec(query, args...)
		if err == nil {
			n, _ := res.RowsAffected()
			return n == 1
		}
		if !isDatabaseBusyError(err) {
			log.Printf("JOB STATUS WRITE LOST #%d: %v; the row stays running until lease recovery settles it", id, err)
			return false
		}
		var status string
		var got int
		if app.DB.QueryRow("SELECT status, attempts FROM _benmore_jobs WHERE id = ?", id).Scan(&status, &got) == nil && (status != jobStatusRunning || got != attempt) {
			log.Printf("JOB STATUS WRITE #%d refused (%v); the row has since moved to %s (attempt %d), left as is", id, err, status, got)
			return false
		}
		if time.Now().Add(wait).After(deadline) {
			log.Printf("JOB STATUS WRITE LOST #%d after %d tries: %v; the row stays running until lease recovery settles it", id, try, err)
			return false
		}
		log.Printf("JOB STATUS WRITE #%d refused (try %d): %v; retrying", id, try, err)
		select {
		case <-stop:
			log.Printf("JOB STATUS WRITE LOST #%d: the app stopped while the database was busy; the row stays running until lease recovery settles it", id)
			return false
		case <-time.After(wait):
		}
		if wait < 2*time.Second {
			wait *= 2
		}
	}
}

// jobDeferred is a job error meaning nothing was attempted: the job waits
// until `until` without spending an attempt (a webhook delivery whose
// endpoint's circuit breaker is open).
type jobDeferred struct {
	error
	until time.Time
}

func (e jobDeferred) Unwrap() error { return e.error }

// jobCompletedWithNote finishes a job as completed while keeping, in its
// error column, why part of it did not take effect (a hook action that was
// skipped or failed). /api/_jobs and describe_jobs show it next to status
// completed; nothing is retried.
type jobCompletedWithNote struct{ error }

func (e jobCompletedWithNote) Unwrap() error { return e.error }

// flowJobActorLive re-checks, when the job runs, the account an async flow
// was queued for. The request's gates (auth, role, permissions, tenant) ran
// at enqueue, but the job can run much later (a backlog, retries with
// backoff, crash requeue): an account deactivated, forced to replace its
// password (a reset after a compromise) or deleted in the meantime must not
// have work done under its identity, a role- or permission-gated flow needs
// the role or permission to still be held, and the tenant the job was queued
// in (user_group_id) holds for a non-admin only while the account's
// membership is live - the rule a request applies to a session's tenant.
// jobNotRetryable marks a job error that a retry can't change (the job
// fails at once instead of backing off max_attempts times).
type jobNotRetryable struct{ error }

func (e jobNotRetryable) Unwrap() error { return e.error }

// jobActorUndecided marks a re-check whose reads failed: whether the account
// may still have the job run was not decided, so the job is retried with
// its backoff instead of being failed for good as if the account had lost
// its standing.
type jobActorUndecided struct{ error }

func (e jobActorUndecided) Unwrap() error { return e.error }

func flowJobActorLive(app *App, flow *Flow, saved *flowJobActorSnapshot, data map[string]any) (*Session, error) {
	actor, err := flowJobActorCheck(app, flow, saved, data)
	if err != nil {
		var undecided jobActorUndecided
		if errors.As(err, &undecided) {
			return nil, err
		}
		return nil, jobNotRetryable{err}
	}
	return actor, nil
}

func flowJobActorCheck(app *App, flow *Flow, saved *flowJobActorSnapshot, data map[string]any) (*Session, error) {
	userID := saved.UserID
	actor := &Session{UserID: userID}
	var deactivated sql.NullString
	var verified, grandfathered int
	err := app.DB.QueryRow("SELECT COALESCE(email,''), COALESCE(role,'user'), deactivated_at, COALESCE(verified,0), COALESCE(email_grandfathered,0) FROM _benmore_users WHERE id=? AND COALESCE(password_change_required,0)=0", userID).
		Scan(&actor.Email, &actor.Role, &deactivated, &verified, &grandfathered)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// A read that failed says nothing about the account.
		return nil, jobActorUndecided{fmt.Errorf("the account this job was queued for could not be read: %w", err)}
	}
	if err != nil {
		return nil, fmt.Errorf("the account this job was queued for is missing or must replace its password; not run")
	}
	if accountDeactivated(deactivated) {
		return nil, fmt.Errorf("the account this job was queued for is deactivated; not run")
	}
	if design := app.designConfig(); design != nil && design.Auth["require_verified"] == "true" && verified != 1 {
		return nil, fmt.Errorf("the account this job was queued for is not verified; not run")
	}
	actor.Verified, actor.EmailGrandfathered = verified == 1, grandfathered == 1
	if gid, ok := data["user_group_id"].(string); ok {
		actor.GroupID = gid
	}
	granted, err := userHasGlobalAdminGrantWith(app.DB, userID)
	if err != nil && !isNoSuchTable(err) {
		return nil, jobActorUndecided{fmt.Errorf("the roles of the account this job was queued for could not be read: %w", err)}
	}
	actor.GlobalAdmin = actor.Role == "admin" || granted
	if saved.Version != 0 {
		actor.GroupID, actor.ActingAsGroup = saved.GroupID, saved.ActingAsGroup
		actor.Scopes, actor.CredentialScopes = saved.Scopes, saved.CredentialScopes
		actor.connectorGrant = saved.ConnectorGrant
		actor.ImpersonatorUserID, actor.ImpersonatorEmail = saved.ImpersonatorUserID, saved.ImpersonatorEmail
		// A promotion after enqueue must not make the queued credential an
		// administrator. Current grants may only narrow the saved authority.
		actor.GlobalAdmin = actor.GlobalAdmin && saved.GlobalAdmin
		if actor.Role == "admin" && !saved.GlobalAdmin {
			actor.Role = ""
		}
		if saved.ActingAsGroup != "" && !actor.IsAdmin() {
			return nil, fmt.Errorf("the account this job was queued for can no longer act as its tenant; not run")
		}
	} else {
		// Legacy payloads cannot prove they were direct, unscoped sign-ins.
		actor.connectorGrant = true
	}
	// A non-admin keeps the job's tenant only if a request by the account
	// would still be in it: getSession keeps a cached tenant while its
	// membership is live and otherwise re-resolves one by email. An admin
	// keeps the tenant it worked in.
	// "No longer a member" is a read that completed and found no row: a
	// read that failed leaves the job to its retries (jobActorUndecided).
	if g := app.groupConfig(); actor.GroupID != "" && g != nil && g.Table != "" && g.UserField != "" && !actor.IsAdmin() {
		live, err := groupMembershipLive(app.DB, g, actor, actor.GroupID)
		if err == nil && !live {
			var resolved string
			resolved, err = resolveGroupIDByEmail(app.DB, g, actor.Email)
			live = resolved == actor.GroupID
		}
		if err != nil {
			return nil, jobActorUndecided{fmt.Errorf("the tenant membership of the account this job was queued for could not be read: %w", err)}
		}
		if !live {
			return nil, fmt.Errorf("the account this job was queued for is no longer a member of the job's tenant; not run")
		}
	}
	actor.Roles, err = loadSessionRolesWith(app.DB, userID, actor.Role, actor.EffectiveGroupID())
	if err != nil && !isNoSuchTable(err) {
		return nil, jobActorUndecided{fmt.Errorf("the roles of the account this job was queued for could not be read: %w", err)}
	}
	actor, err = applySessionRoleScopesWith(app, app.DB, actor, "")
	if err != nil {
		return nil, fmt.Errorf("reload queued flow actor roles: %w", err)
	}
	if saved.Version != 0 {
		kept := make([]string, 0, len(actor.Roles))
		for _, live := range actor.Roles {
			for _, original := range saved.Roles {
				if live == original {
					kept = append(kept, live)
					break
				}
			}
		}
		actor.Roles = kept
		if !slices.Contains(kept, actor.Role) {
			actor.Role = ""
		}
		if roles := app.rolesConfig(); roles != nil {
			actor.accessTables = roles.accessTables
			if roleScopes := roles.sessionRoleScopes(actor, kept); roleScopes != "" {
				actor.Scopes = intersectScopes(actor.Scopes, roleScopes)
			} else {
				actor.Scopes = "_none_:read"
			}
			actor.Permissions = strings.Fields(actor.Scopes)
		}
	}
	if flow.Role != "" && !flowRoleAllowed(actor, flow.Role) {
		return nil, fmt.Errorf("the account this job was queued for no longer holds a role the flow requires (%s); not run", flow.Role)
	}
	if len(flow.Permissions) > 0 && !scopesWithin(actor.Scopes, strings.Join(flow.Permissions, " ")) {
		return nil, fmt.Errorf("the account this job was queued for no longer holds the flow's permissions; not run")
	}
	return actor, nil
}

// A delayed heartbeat may belong to an earlier worker whose lease
// expired. Match the same claim as the terminal status write.
func extendJobLease(db *sql.DB, id int64, attempt int) (bool, error) {
	next := time.Now().Add(jobsLeaseTTL()).UTC().Format(sqliteDateTimeLayout)
	result, err := db.Exec("UPDATE _benmore_jobs SET lease_expires_at = ? WHERE id = ? AND status = 'running' AND attempts = ?", next, id, attempt)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// startJobLeaseHeartbeat extends a claimed job's lease until the returned
// stop function is called (when the job body returns). It deliberately does
// not listen on app.Stop: a hot reload closes that channel while the old
// worker is still running this job to completion, and a heartbeat that quit
// there would let the lease lapse under a live job, so the new generation's
// recovery sweep would fail it - or requeue it (webhook deliveries,
// idempotent flows, retrying crons) and run it a second time concurrently.
func startJobLeaseHeartbeat(app *App, id int64, attempt int) func() {
	done := make(chan struct{})
	safeGo(fmt.Sprintf("jobs.heartbeat:%d", id), func() {
		ticker := time.NewTicker(jobsHeartbeatInterval())
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if current, err := extendJobLease(app.DB, id, attempt); err != nil {
					log.Printf("JOB LEASE #%d not extended: %v (recovery may take a live job for an orphan)", id, err)
				} else if !current {
					return
				}
			}
		}
	})
	return func() { close(done) }
}

// testJobExecutors lets tests run a job body they control (a job that blocks
// until released) through the real claim/heartbeat/finish path. Empty in
// production; job types never reach it from a payload.
var testJobExecutors = map[string]func(app *App, flowName string, data map[string]any) error{}

// runFlowJob runs a queued flow and returns how many rows its SQL wrote
// (flowWriteLog.rowsWritten).
func runFlowJob(app *App, flowName string, data map[string]any) (int64, error) {
	var targetFlow *Flow
	// Snapshot app.Flows under the lock: reloadAppConfig reassigns it on hot
	// reload, and this is the busiest reader (every flow job + the scheduler
	// sweeper). Reading the field while it's reassigned is a data race.
	app.mu.RLock()
	flows := app.Flows
	app.mu.RUnlock()
	for _, flow := range flows {
		if flow.Name == flowName {
			f := flow
			targetFlow = &f
			break
		}
	}
	if targetFlow == nil {
		return 0, fmt.Errorf("flow not found: %s", flowName)
	}
	if targetFlow.Command != nil || targetFlow.Trigger.Type == "command" {
		return 0, fmt.Errorf("command declarations cannot execute as ordinary jobs")
	}
	if targetFlow.asksStepUp() {
		return 0, jobNotRetryable{errFlowStepUpUnattended}
	}

	// An async HTTP flow's payload is request input; restore its taint set so
	// the sql_dynamic guard sees what the synchronous path would have.
	requestKeys := takeFlowRequestKeys(data)
	secretKeys := takeFlowSecretKeys(data)
	sqlTextKeys := takeFlowSQLTextKeys(data)
	// Only the async HTTP entry point queues a request body; other payloads
	// (enqueue steps, event rows) lose a same-named key without it applying.
	queuedBody := takeFlowQueuedBody(data)
	if targetFlow.Trigger.Type != "http" || !targetFlow.Async {
		queuedBody = nil
	}
	computedKeys := takeFlowComputedKeys(data)
	actor, err := takeFlowJobActor(data)
	if err != nil {
		return 0, jobNotRetryable{err}
	}
	var session *Session
	if actor != nil {
		session, err = flowJobActorLive(app, targetFlow, actor, data)
		if err != nil {
			return 0, err
		}
	}
	ctx := &FlowContext{
		App:           app,
		Data:          data,
		Params:        make(map[string]string),
		RequestKeys:   requestKeys,
		SecretKeys:    secretKeys,
		SQLTextKeys:   sqlTextKeys,
		Session:       session,
		Writes:        newFlowWriteLog(),
		queuedBody:    queuedBody,
		computedKeys:  computedKeys,
		backgroundRun: true,
		runLog:        &flowRunLog{flow: flowName},
	}
	// An async HTTP flow's request fields named like a step id, set key or
	// loop variable were put in the shadow store before queuing;
	// `params.<name>` reads only that store, here as inline. A payload key
	// at the top level under such a name that the store lacks (an enqueue
	// step's `with:`) is not a shadowed request field, so it stays
	// readable under its own name.
	if targetFlow.Trigger.Type == "http" {
		names := flowRequestOnlyParamNames(targetFlow.Steps)
		shadowed, _ := data[flowStepNamedParamsKey].(map[string]any)
		for name := range names {
			if _, queued := data[name]; queued {
				if _, inStore := shadowed[name]; !inStore {
					delete(names, name)
				}
			}
		}
		ctx.requestOnlyParams = names
	}
	// Mirror scalar Data values into Params so `:name` placeholders +
	// any code path that reads from ctx.Params (interpolateCtxSafe's
	// first pass, role checks, etc.) sees the same values the HTTP
	// handler would have populated. Complex values (slice/map) are
	// JSON-encoded - mirrors the JSON-body path in executeFlowHTTP.
	for k, v := range data {
		switch val := v.(type) {
		case string:
			ctx.Params[k] = val
		case bool, float64, int, int64:
			ctx.Params[k] = valueText(val)
		default:
			if b, err := json.Marshal(v); err == nil {
				ctx.Params[k] = string(b)
			}
		}
	}
	if err := bindQueueFlowInputs(ctx, targetFlow, data); err != nil {
		return 0, err
	}
	// guard guarantees the *sql.Tx is finalized exactly once on every path -
	// success (commit), step failure (rollback), AND a panic inside
	// executeSteps. See the txCommitGuard doc comment above for the full
	// rationale; registered immediately after Begin(), before executeSteps,
	// so it fires during panic unwinding before the panic reaches
	// processNextJob's top-level recover().
	var guard *txCommitGuard
	if targetFlow.Transaction {
		tx, err := app.DB.BeginTx(withWriteTxLabel(context.Background(), "job:"+flowName), nil)
		if err != nil {
			return 0, fmt.Errorf("begin transaction: %w", err)
		}
		ctx.Tx = tx
		guard = &txCommitGuard{tx: tx}
		defer guard.rollbackUnlessHandled()
	}

	executeSteps(ctx, targetFlow.Steps)
	sealFlowTxReadAudit(ctx)
	if ctx.Tx != nil {
		if ctx.Error != nil {
			rbErr := ctx.Tx.Rollback()
			guard.MarkHandled()
			if rbErr != nil && rbErr != sql.ErrTxDone {
				log.Printf("job flow %s: tx rollback error: %s", flowName, rbErr)
			}
			announceFlowWrites(ctx, false)
			return 0, flowRunFailure(ctx, ctx.Error)
		}
		commitErr := ctx.Tx.Commit()
		// Whether Commit succeeded or failed, the tx is done from
		// database/sql's perspective - mark handled either way so the
		// deferred guard never double-calls Rollback/Commit.
		guard.MarkHandled()
		announceFlowWrites(ctx, commitErr == nil)
		if commitErr != nil {
			return 0, fmt.Errorf("commit transaction: %w", commitErr)
		}
		return ctx.Writes.rowsWritten(), nil
	}
	announceFlowWrites(ctx, false)
	// The step error leaves the run redacted against its own env and
	// secret-derived values, as the synchronous path logs it.
	return ctx.Writes.rowsWritten(), flowRunFailure(ctx, ctx.Error)
}

// restoreJobRowIntegers turns a queued row's whole numbers back into the
// integers they were. The payload crosses the queue as JSON, which decodes
// every number as a float64, and a float binds in hook SQL as REAL: an
// on_insert hook would store the new row's id 4 as "4.0" in a TEXT column
// and render 'Invoice #{{id}}' as "Invoice #4.0", where the same SQL run in
// the write transaction gives "4". A column with REAL affinity keeps its float
// (`old_<col>` follows its column), as a row read from the database has it.
func restoreJobRowIntegers(app *App, table string, row map[string]any) {
	var columns []Column
	for _, t := range app.tableList() {
		if strings.EqualFold(t.Name, table) {
			columns = t.Columns
			break
		}
	}
	realColumn := func(key string) bool {
		key = strings.TrimPrefix(key, "old_")
		for _, c := range columns {
			if strings.EqualFold(c.Name, key) {
				return sqliteAffinity(c.Type) == "REAL"
			}
		}
		return false
	}
	for key, value := range row {
		f, ok := value.(float64)
		if !ok || f != math.Trunc(f) || math.Abs(f) > maxExactFloatInteger || realColumn(key) {
			continue
		}
		row[key] = int64(f)
	}
}

func executeHookJob(app *App, data map[string]any) error {
	hookData, _ := data["_hook"].(map[string]any)
	if hookData == nil {
		return fmt.Errorf("missing _hook in payload")
	}
	table, _ := hookData["table"].(string)
	rowData, err := openJobPayloadRow(app, data, table)
	if err != nil {
		return err
	}
	if rowData == nil {
		rowData = make(map[string]any)
	}
	restoreJobRowIntegers(app, table, rowData)

	hook := hookFromJobPayload(hookData)
	_, commandEffect := data[appMCPEffectKey]

	// Refuse ambiguous tenant routing before running any hook effect.
	groupConfig := app.groupConfig()
	if hook.WS != nil && groupConfig != nil && groupConfig.Key != "" {
		group := rowData[groupConfig.Key]
		if group == nil || valueText(group) == "" || valueText(group) == "0" {
			return fmt.Errorf("ws hook requires the row's tenant key %q", groupConfig.Key)
		}
	}
	hookErr := executeHookResult(app, hook, table, rowData)
	if hookErr != nil && commandEffect {
		// A connector-command effect is never reported delivered without evidence,
		// and a partial run is never retried (that could send twice).
		return webhookDeliveryError(hookErr, true)
	}
	// Use the same schema-aware SQL target recognition as transactional
	// hooks. A prefix-only extractor would miss auto-membership SQL because
	// it starts with a marker comment and quotes its destination table.
	// The job has no session, so each refresh takes its audience from the
	// triggering row, as a data-event flow's writes do: its tenant key and
	// user_id (the writer's id, or the stored owner of a sessionless
	// write), never a request value. A tenant table hears it only in that
	// tenant (no tenant: admins only), never every tenant as a generic
	// refresh. The dispatcher still checks each reader's live credential
	// and read scope.
	if hook.SQL != "" {
		type hookRefresh struct {
			table, groupID string
			userID         int64
			public         bool
		}
		// No app.mu here: each helper reads the published configuration
		// under the lock itself, and a second read lock taken inside this one
		// would deadlock behind a reload waiting to publish.
		targets := canonicalHookRefreshTargets(app, hook.SQL, "")
		tenant := ""
		if groupConfig != nil && groupConfig.Key != "" {
			tenant = hookRowText(rowData, groupConfig.Key)
		}
		owner := hookRowText(rowData, "user_id")
		refreshes := make([]hookRefresh, 0, len(targets))
		for _, target := range targets {
			if target == sessionStateTable {
				announceSessionState(app, 0)
				continue
			}
			groupID, userID, public := triggeredWriteScope(app, target, tenant, owner)
			refreshes = append(refreshes, hookRefresh{table: target, groupID: groupID, userID: userID, public: public})
		}
		for _, r := range refreshes {
			if r.public {
				BroadcastUnscoped(app, r.table, "refresh")
				continue
			}
			BroadcastScopedDirect(app, r.table, "refresh", r.groupID, r.userID)
		}
	}
	if hookErr != nil {
		// An ordinary hook stays best effort and is never retried (a retry
		// could send twice), but the job keeps why an action did not take
		// effect: otherwise a notify: to a user id no account has would
		// complete with no trace beyond one log line.
		return jobCompletedWithNote{hookErr}
	}
	return nil
}

// hookRowText returns a hook row's column value as text, matching the column
// name as SQLite does (case-insensitively), or "" when the row has none.
func hookRowText(row map[string]any, column string) string {
	value, ok := row[column]
	if !ok {
		for k, v := range row {
			if sqliteIdentifierFold(k) == sqliteIdentifierFold(column) {
				value, ok = v, true
				break
			}
		}
	}
	if !ok || value == nil {
		return ""
	}
	return valueText(value)
}

// hookFromJobPayload reconstructs a Hook from the serialized `_hook` map a hook
// job carries. Keep in lockstep with hookJobPayload: every action serialized
// there MUST be rebuilt here, or the worker silently drops it (without the
// `sms`/`ws` branches those hooks would fire and send nothing).
func hookFromJobPayload(hookData map[string]any) Hook {
	hook := Hook{
		SQL:         hookPayloadStr(hookData["sql"]),
		reportEvent: hookPayloadStr(hookData["event"]),
		Webhook:     hookPayloadStr(hookData["webhook"]),
		Body:        hookPayloadStr(hookData["body"]),
	}

	if to, ok := hookData["email_to"]; ok && to != nil {
		hook.Email = &EmailHook{
			To:       valueText(to),
			Subject:  valueText(hookData["email_subject"]),
			Template: valueText(hookData["email_template"]),
			Body:     hookPayloadStr(hookData["email_body"]),
		}
	}

	if notifyRaw, ok := hookData["notify"]; ok && notifyRaw != nil {
		if notifyMap, ok := notifyRaw.(map[string]any); ok {
			hook.Notify = unmarshalNotifyHook(notifyMap)
		}
	}

	if smsRaw, ok := hookData["sms"]; ok && smsRaw != nil {
		if m, ok := smsRaw.(map[string]any); ok {
			hook.SMS = &SMSHook{
				To:   hookPayloadStr(m["to"]),
				Body: hookPayloadStr(m["body"]),
			}
		}
	}

	if wsRaw, ok := hookData["ws"]; ok && wsRaw != nil {
		if m, ok := wsRaw.(map[string]any); ok {
			hook.WS = &WSHook{
				Room:    hookPayloadStr(m["room"]),
				Payload: hookPayloadStr(m["payload"]),
			}
		}
	}

	return hook
}

// hookPayloadStr coerces a JSON-decoded payload value to a string, mapping both
// a missing key and an explicit null to "" (not Go's "<nil>", which would leak
// into interpolated SQL / message bodies).
func hookPayloadStr(v any) string {
	if v == nil {
		return ""
	}
	return valueText(v)
}

// FlushJobs processes all pending jobs synchronously. Used in tests to
// drain the job queue before assertions on async hook side effects.
//
// DELIBERATE TEST-ONLY DIVERGENCE FROM THE PRODUCTION CLAIM PATH: `flush:
// "jobs"` means "run everything that is DUE NOW". The production worker
// (processNextJob) honours the ordering gate - it refuses to claim a job
// while an earlier-ordered predecessor in the SAME ordering group
// (project_id) is still in its retry backoff (not_before in the future) - and
// WAITS for not_before to elapse. A synchronous test cannot wait (backoff
// starts at 30s and grows), so once processNextJob can claim NOTHING (every due
// job is gated by its own group) we FAST-FORWARD the earliest gated job's
// not_before to now and re-drain instead of stopping. This keeps the drain
// deterministic: an unrelated job that failed once and is sitting in backoff
// (e.g. an async job whose external tool is absent in CI) cannot wedge the
// queue and silently swallow a later test's hook side effects.
//
// Ordering is still preserved WITHIN a drain. We fast-forward ONLY the earliest
// gated due job (smallest run_at among the due, gated rows) - never the whole
// set - and processNextJob's claim query always picks the smallest run_at first
// within a group, so a gated head still executes BEFORE any later-run_at job in
// its group once it is unblocked (the strict-chain guarantee
// TestRetryDoesNotReorderStrictChain pins). The worker's production claim path
// is untouched.
func FlushJobs(app *App) {
	jobsRecoverOrphanedJobs(app) // the sweep a worker runs when it starts
	// A row fast-forwarded once that is back in backoff with the same attempt
	// count was deferred (an open circuit gives the attempt back), not
	// retried: fast-forwarding it again would spin until the circuit closes,
	// so it is left for the worker and the flush finishes.
	forwarded := map[int64]int{}
	workerDeadline := time.Now().Add(flushWorkerWait)
	for {
		if processNextJob(app) {
			continue
		}
		// processNextJob claimed nothing: every due job is gated by an
		// earlier-ordered same-group predecessor in retry backoff, or none is
		// due. Fast-forward the single earliest-run_at gated job so `flush`
		// can proceed. Targeting the earliest gated row (ORDER BY run_at ASC)
		// - not every gated row - is what keeps strict-chain ordering intact
		// across the drain.
		rows, err := app.DB.Query(`
			SELECT id, attempts FROM _benmore_jobs
			WHERE status = 'pending' AND run_at <= datetime('now')
			  AND not_before IS NOT NULL AND not_before > datetime('now')
			ORDER BY run_at ASC`)
		if err != nil {
			return
		}
		var pick int64
		for rows.Next() {
			var id int64
			var attempts int
			if rows.Scan(&id, &attempts) != nil {
				continue
			}
			if prev, seen := forwarded[id]; seen && prev == attempts {
				continue
			}
			pick, forwarded[id] = id, attempts
			break
		}
		rows.Close()
		// Nothing left to fast-forward: the queue is drained (or only
		// deferred deliveries remain).
		if pick == 0 {
			// Unless the app's own worker claimed a job before this flush
			// could and is still running it: wait for that, then drain
			// again, since the job may have queued more.
			if flushWaitForWorker(app, workerDeadline) {
				continue
			}
			return
		}
		if _, err := app.DB.Exec("UPDATE _benmore_jobs SET not_before = NULL WHERE id = ?", pick); err != nil {
			return
		}
	}
}

// flushWorkerWait bounds how long one flush waits, in all, for jobs the
// worker is running. A flush that reaches it returns, and the test that asked
// for it reports what it then sees.
var flushWorkerWait = 30 * time.Second

// flushWaitForWorker waits while another goroutine (the app's job worker) is
// inside processNextJob. It reports true when it had to wait and the worker
// then came out, so the caller drains again (the job may have queued more);
// false when nothing was running or the deadline passed. An idle worker is
// inside processNextJob for a moment each time it polls: that is a short wait
// and one more pass over an empty queue.
func flushWaitForWorker(app *App, deadline time.Time) bool {
	waited := false
	for app.jobsInProcess.Load() > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		waited = true
		time.Sleep(2 * time.Millisecond)
	}
	return waited
}

// CleanOldJobs prunes old jobs hourly (pruneOldJobs). Exits on app.Stop
// so it isn't re-spawned-without-end on every hot reload.
func CleanOldJobs(app *App) {
	app.startLoop("jobs.cleanup", func(stop <-chan struct{}) {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				pruneOldJobs(app.DB)
			}
		}
	})
}

// pruneOldJobs removes completed jobs after 7 days and failed jobs after 30
// (a payload holds the whole written row or the flow's enqueue values). A
// failed connector-command effect is kept: its row is the evidence the
// operation's effect status reads (a missing row reads as unknown, not
// failed or blocked), and push reconciliation reads failed transfer jobs.
func pruneOldJobs(db *sql.DB) {
	db.Exec("DELETE FROM _benmore_jobs WHERE status = 'completed' AND completed_at < datetime('now', '-7 days')")
	db.Exec("DELETE FROM _benmore_jobs WHERE status = 'failed' AND COALESCE(completed_at, created_at) < datetime('now', '-30 days') AND NOT "+jobProtectedEffectSQL, appMCPTransferJobType)
}

// jobPayloadRedacted replaces a protected value in a job payload read back.
const jobPayloadRedacted = "[redacted]"

// redactJobPayloadForRead returns a job's payload for an admin or agent to
// read (GET /api/_jobs/{id}, describe_jobs). The stored payload is what
// delivery uses and is never changed, so hooks, webhooks and flows get the
// row they were queued with; but that copy can hold values no other read
// surface returns to an admin: hidden credential columns and encrypted
// fields of the written row, and enqueue values derived from env. Every
// map in the payload (the `_row` of a hook or webhook job, the
// top level of a flow job, nested objects) loses the values of keys named
// like a hidden column (appSecretColumn, `old_` deltas and dotted paths
// included), encrypted-field columns of any table and blind-index siblings,
// and a flow job loses the values its __benmore_secret_keys marks. The table
// a row came from is not recorded, so a name hidden in any table is redacted
// everywhere. A payload that is not a JSON object is withheld whole.
func redactJobPayloadForRead(app *App, payload any) any {
	if payload == nil {
		return nil
	}
	text, ok := payload.(string)
	if !ok || text == "" {
		return jobPayloadRedacted
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil || doc == nil {
		return jobPayloadRedacted
	}
	marked := map[string]bool{}
	if list, ok := doc[flowSecretKeysPayloadField].([]any); ok {
		for _, k := range list {
			if s, ok := k.(string); ok {
				marked[s] = true
			}
		}
	}
	var redact func(m map[string]any, top bool)
	redact = func(m map[string]any, top bool) {
		for k, v := range m {
			if (top && marked[k]) || jobPayloadHiddenKey(app, k) {
				m[k] = jobPayloadRedacted
				continue
			}
			switch child := v.(type) {
			case map[string]any:
				redact(child, false)
			case []any:
				for _, item := range child {
					if im, ok := item.(map[string]any); ok {
						redact(im, false)
					}
				}
			}
		}
	}
	redact(doc, true)
	out, err := json.Marshal(doc)
	if err != nil {
		return jobPayloadRedacted
	}
	return string(out)
}

// jobPayloadHiddenKey reports whether a payload key names a column whose
// value no read surface returns: hidden by name, encrypted in any table, or
// a blind-index sibling.
func jobPayloadHiddenKey(app *App, key string) bool {
	if i := strings.LastIndexByte(key, '.'); i >= 0 {
		key = key[i+1:]
	}
	key = strings.TrimPrefix(key, "old_")
	if appSecretColumn(nil, "", key) || strings.HasSuffix(key, blindColSuffix) {
		return true
	}
	if encrypted := app.encryptedConfig(); encrypted != nil {
		for _, defs := range encrypted.Fields {
			for _, def := range defs {
				if strings.EqualFold(def.Column, key) {
					return true
				}
			}
		}
	}
	return false
}

// Transfer reconciliation also needs rows whose payload has lost its
// stamp. Keep manual retry, deletion and automatic retention in sync.
// Bind appMCPTransferJobType to the first placeholder in this predicate.
const jobProtectedEffectSQL = "(job_type = ? OR CASE WHEN json_valid(payload) = 1 THEN json_type(payload, '$._mcp_effect') IS NOT NULL ELSE 0 END)"

// Audit actions of the admin job routes: a retry repeats a job's effects and a
// delete drops them, with the only record of the failure.
const (
	auditJobRetried = "job_retried"
	auditJobDeleted = "job_deleted"
)

// changeJobAudited runs one guarded UPDATE or DELETE of a single job together
// with its audit row. False means the guard matched no job. The row names the
// job and leaves out its payload and error, which can hold an app's data.
func changeJobAudited(app *App, session *Session, action, guardedSQL string, args ...any) (bool, error) {
	tx, err := app.DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id int64
	var jobType, flowName string
	err = tx.QueryRow(guardedSQL+" RETURNING id, COALESCE(job_type,''), COALESCE(flow_name,'')", args...).Scan(&id, &jobType, &flowName)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := LogAuditTx(tx, app, action, "_benmore_jobs", strconv.FormatInt(id, 10), session,
		map[string]any{"job_type": jobType, "flow_name": flowName}, nil); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RegisterJobsAPI sets up job visibility and management endpoints.
func RegisterJobsAPI(mux appRouteRegistrar, app *App) {
	// GET /api/_jobs - list jobs (admin only)
	mux.HandleFunc("GET /api/_jobs", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}

		status := r.URL.Query().Get("status") // optional filter: pending, running, completed, failed
		limit := min(max(queryInt(r, "limit", 50), 1), 500)

		query := "SELECT id, job_type, flow_name, status, attempts, max_attempts, rows_written, error, run_at, started_at, completed_at, created_at FROM _benmore_jobs"
		var args []any
		if status != "" {
			query += " WHERE status = ?"
			args = append(args, status)
		}
		query += " ORDER BY created_at DESC LIMIT ?"
		args = append(args, limit)

		rows, err := queryMetadataRows(app.DB, query, args...)
		if err != nil {
			serverErrorJSON(w, r, app, "_jobs", err, "query failed")
			return
		}
		for _, row := range rows {
			redactJobErrorColumn(app, row)
		}

		if rows == nil {
			rows = []map[string]any{}
		}
		stats, err := JobStats(app.DB)
		if err != nil {
			serverErrorJSON(w, r, app, "_jobs stats", err, "query failed")
			return
		}
		httpJSON(w, http.StatusOK, map[string]any{"jobs": rows, "stats": stats})
	})

	// GET /api/_jobs/{id}/status - poll for an async-flow submitter. Returns
	// {id, flow_name, status, error, timestamps}. AUTHORIZATION: a serial job
	// id is guessable, and status/error can leak SQL text / upstream bodies /
	// cross-tenant flow detail, so this is NOT open to "any session". Caller
	// must present EITHER the capability token from the status_url (the only
	// thing that also works for anonymous async flows) OR an admin session.
	// A bad/absent token returns 404 (same as a missing id) so it isn't an
	// enumeration oracle.
	mux.HandleFunc("GET /api/_jobs/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var (
			jobID                                    int64
			attempts, maxAttempts                    int
			flowName, status, errMsg, storedToken    string
			startedAt, completedAt, runAt, createdAt sql.NullString
		)
		err := app.DB.QueryRow(
			"SELECT id, flow_name, status, COALESCE(error,''), COALESCE(status_token,''), started_at, completed_at, run_at, created_at, COALESCE(attempts,0), COALESCE(max_attempts,1) FROM _benmore_jobs WHERE id = ?",
			id,
		).Scan(&jobID, &flowName, &status, &errMsg, &storedToken, &startedAt, &completedAt, &runAt, &createdAt, &attempts, &maxAttempts)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				httpJSON(w, http.StatusNotFound, map[string]any{"error": "job not found"})
				return
			}
			serverErrorJSON(w, r, app, "_jobs status", err, "query failed")
			return
		}
		// Authorize: admin session, or a constant-time match on the capability
		// token. Anything else is indistinguishable from "not found".
		token := r.URL.Query().Get("token")
		sess := getSession(app, r)
		if !(sess != nil && sess.IsAdminConsole()) {
			if storedToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(storedToken)) != 1 {
				httpJSON(w, http.StatusNotFound, map[string]any{"error": "job not found"})
				return
			}
		}
		// attempts/max_attempts tell a poller that a pending job with an
		// error is waiting for a retry (flows_job_attempts.go).
		resp := map[string]any{
			"job_id":       jobID,
			"flow_name":    flowName,
			"status":       status,
			"attempts":     attempts,
			"max_attempts": maxAttempts,
		}
		if errMsg != "" {
			resp["error"] = jobErrorText(app, errMsg)
		}
		if startedAt.Valid {
			resp["started_at"] = startedAt.String
		}
		if completedAt.Valid {
			resp["completed_at"] = completedAt.String
		}
		if runAt.Valid {
			resp["run_at"] = runAt.String
		}
		if createdAt.Valid {
			resp["created_at"] = createdAt.String
		}
		httpJSON(w, http.StatusOK, resp)
	})

	// GET /api/_jobs/{id} - get specific job
	mux.HandleFunc("GET /api/_jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}

		id := r.PathValue("id")
		rows, err := queryMetadataRows(app.DB, "SELECT * FROM _benmore_jobs WHERE id = ?", id)
		if err != nil {
			serverErrorJSON(w, r, app, "_jobs get", err, "query failed")
			return
		}
		if len(rows) == 0 {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "job not found"})
			return
		}
		rows[0]["payload"] = redactJobPayloadForRead(app, rows[0]["payload"])
		redactJobErrorColumn(app, rows[0])

		httpJSON(w, http.StatusOK, rows[0])
	})

	// POST /api/_jobs/{id}/retry - retry a failed job
	mux.HandleFunc("POST /api/_jobs/{id}/retry", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		// Admin cookie sessions need CSRF like every other mutation; a
		// bodyless cross-site POST could otherwise re-run a failed job.
		if !requireCSRF(w, r) {
			return
		}

		id := r.PathValue("id")
		// A connector-command effect that failed (blocked, or an unknown
		// delivery outcome) is never re-run: a replay could deliver twice
		// (appMCPEffectGate). The UPDATE repeats the guard.
		var effect int
		if err := app.DB.QueryRow("SELECT "+jobProtectedEffectSQL+" FROM _benmore_jobs WHERE id = ? AND status = 'failed'", appMCPTransferJobType, id).Scan(&effect); err != nil && !errors.Is(err, sql.ErrNoRows) {
			serverErrorJSON(w, r, app, "_jobs retry", err, "retry failed")
			return
		}
		if effect == 1 {
			httpJSON(w, http.StatusConflict, map[string]any{"error": "a connector command effect is never re-run; it was not retried"})
			return
		}
		changed, err := changeJobAudited(app, session, auditJobRetried,
			// Clear not_before so an admin-triggered retry runs immediately
			// rather than inheriting a stale backoff gate.
			"UPDATE _benmore_jobs SET status = 'pending', run_at = datetime('now'), not_before = NULL, error = NULL, started_at = NULL, completed_at = NULL, lease_expires_at = NULL WHERE id = ? AND status = 'failed' AND NOT "+jobProtectedEffectSQL,
			id, appMCPTransferJobType,
		)
		if isUniqueJobConstraintErr(err) {
			// Another queued or running job holds this job's unique key.
			httpJSON(w, http.StatusConflict, map[string]any{"error": "another active job holds this job's unique key; it was not retried"})
			return
		}
		if err != nil {
			serverErrorJSON(w, r, app, "_jobs retry", err, "retry failed")
			return
		}
		if !changed {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "job not found or not in failed state"})
			return
		}

		httpJSON(w, http.StatusOK, map[string]any{"status": "retrying"})
	})

	// DELETE /api/_jobs/{id} - delete a job
	mux.HandleFunc("DELETE /api/_jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		if !requireCSRF(w, r) {
			return
		}

		id := r.PathValue("id")
		// Enforce this in the DELETE itself so a concurrent claim cannot
		// lose its ordering group or unique key. Pending and failed effects
		// also carry delivery state used by the original command.
		changed, err := changeJobAudited(app, session, auditJobDeleted, "DELETE FROM _benmore_jobs WHERE id = ? AND (status = 'completed' OR (status IN ('pending','failed') AND NOT "+jobProtectedEffectSQL+"))", id, appMCPTransferJobType)
		if err != nil {
			serverErrorJSON(w, r, app, "_jobs delete", err, "delete failed")
			return
		}
		if !changed {
			var exists bool
			if err := app.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM _benmore_jobs WHERE id=?)", id).Scan(&exists); err != nil {
				serverErrorJSON(w, r, app, "_jobs delete", err, "delete failed")
			} else if exists {
				httpJSON(w, http.StatusConflict, map[string]any{"error": "job is running or required for reconciliation"})
			} else {
				httpJSON(w, http.StatusNotFound, map[string]any{"error": "job not found"})
			}
			return
		}

		httpJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
}

func emptyJobStats() map[string]int64 {
	stats := make(map[string]int64, len(jobStatuses))
	for _, status := range jobStatuses {
		stats[status] = 0
	}
	return stats
}

// JobStats counts all states in one snapshot. Never return a partial
// summary when the database could not finish the read.
func JobStats(db *sql.DB) (map[string]int64, error) {
	rows, err := db.Query("SELECT status, COUNT(*) FROM _benmore_jobs GROUP BY status")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stats := emptyJobStats()
	for rows.Next() {
		var status string
		var count int64
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		stats[status] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return stats, nil
}
