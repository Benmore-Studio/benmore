//go:build !cli

package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"
)

const lockTTL = 30 * time.Second

// EnsureLocksTable creates the _benmore_locks table if it doesn't exist.
func EnsureLocksTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_locks (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		table_name TEXT NOT NULL,
		row_id TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		user_email TEXT NOT NULL,
		locked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME NOT NULL,
		UNIQUE(table_name, row_id)
	)`)
}

// RegisterLockRoutes registers lock acquire/release/status endpoints for all tables.
func RegisterLockRoutes(mux appRouteRegistrar, app *App) {
	tables, err := GetTableNames(app.DB)
	if err != nil {
		return
	}

	registerLockTables(mux, app, tables)
}

func registerLockTables(mux appRouteRegistrar, app *App, tables []string) {
	stop := app.Stop
	lockLimiter := sync.OnceValue(func() *RateLimiter { return NewRateLimiterStoppable(30, time.Minute, stop) })

	for _, table := range tables {
		t := table // capture for closure

		// POST /api/{table}/{id}/lock - acquire lock
		mux.HandleFunc(fmt.Sprintf("POST /api/%s/{id}/lock", t), func(w http.ResponseWriter, r *http.Request) {
			if requireAPIAuth(w, r, app, t) {
				return
			}
			// Rate limit lock acquisition
			key := clientRateBucket(rateLimitClientHost(r))
			if session := getSession(app, r); session != nil {
				key = fmt.Sprintf("user:%d", session.UserID)
			}
			if !lockLimiter().Allow(key) {
				httpRefusal(w, "rate limit exceeded", http.StatusTooManyRequests, refusalLockRateLimit)
				return
			}
			handleLockAcquire(w, r, app, t)
		})

		// DELETE /api/{table}/{id}/lock - release lock
		mux.HandleFunc(fmt.Sprintf("DELETE /api/%s/{id}/lock", t), func(w http.ResponseWriter, r *http.Request) {
			if requireAPIAuth(w, r, app, t) {
				return
			}
			handleLockRelease(w, r, app, t)
		})

		// GET /api/{table}/{id}/lock - check lock status
		mux.HandleFunc(fmt.Sprintf("GET /api/%s/{id}/lock", t), func(w http.ResponseWriter, r *http.Request) {
			if requireAPIAuth(w, r, app, t) {
				return
			}
			handleLockStatus(w, r, app, t)
		})
	}
}

// extractLockID extracts the row ID from the request using Go 1.22 path values.
func extractLockID(r *http.Request) string {
	return r.PathValue("id")
}

// handleLockAcquire acquires a lock on a record. Idempotent for the same user.
func handleLockAcquire(w http.ResponseWriter, r *http.Request, app *App, table string) {
	id := extractLockID(r)
	if id == "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "missing record ID"})
		return
	}

	if tableOpOff(app, table, OpRead) {
		writeUnmatchedAPINotFound(w)
		return
	}

	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}

	// Table read gate before CSRF and scope checks so an unreadable table
	// answers the unmatched-route 404 rather than confirming table existence
	// with 403 invalid CSRF token or 403 insufficient_scope (security.md 14f).
	if !tableReadGateFor(app, table, session) {
		writeUnmatchedAPINotFound(w)
		return
	}

	// CSRF check (skip for Bearer auth)
	if !isBearerAuth(r) && !validateCSRF(r) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid CSRF token"})
		return
	}

	// Scope check: user must have write access to this table
	if err := checkScope(session, table, "write"); err != nil {
		httpJSON(w, http.StatusForbidden, scopeDeniedBody(err))
		return
	}

	// Verify the caller can actually access this row before locking it.
	// Canonical rowScopeClause via canAccessRow - act-as aware, group OR
	// owner OR ACL, admin (not stepped-in) bypass. Pre-consolidation this was
	// user_id-ONLY, so a group-scoped table without user_id let any authed
	// caller lock any row across tenants (contention/DoS + existence oracle).
	// A lock blocks everyone else's edits, so acquiring one needs EDIT
	// rights: the table's update mode and the row's edit scope. View access
	// alone let a read-only collaborator (or a view-only ACL grantee) lock
	// the owner out of their own record.
	// A row the caller cannot READ answers 404 exactly like a missing one, so
	// the lock endpoints are no oracle for which ids exist in other tenants.
	if !lockRowReadable(w, app, table, id, session) {
		return
	}
	if !SessionCanAccessTable(app, table, OpUpdate, session) || !canAccessRowScoped(app, table, id, session, "edit") || membershipRowControlDenied(app, table, id, session) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "access denied"})
		return
	}

	// Stored as SQLite UTC text (the expiry sweeps compare it with
	// datetime('now')); answered as RFC3339, the form the status endpoint and
	// the 409 already give for the same column, so a client parses one shape.
	expires := time.Now().Add(lockTTL).UTC().Truncate(time.Second)
	expiresAt := expires.Format("2006-01-02 15:04:05")
	expiresAtRFC3339 := expires.Format(time.RFC3339)

	// Try to acquire the lock. If already locked by someone else and not expired, reject.
	// First, delete any expired lock on this row.
	app.DB.Exec(`DELETE FROM _benmore_locks WHERE table_name = ? AND row_id = ? AND datetime(expires_at) < datetime('now')`,
		table, id)

	// Check if there's an active lock by another user
	var existingUserID int64
	var existingEmail string
	var existingExpires string
	err := app.DB.QueryRow(
		`SELECT user_id, user_email, expires_at FROM _benmore_locks WHERE table_name = ? AND row_id = ?`,
		table, id,
	).Scan(&existingUserID, &existingEmail, &existingExpires)

	if err == nil {
		// Lock exists
		if existingUserID == session.UserID {
			// Same user - extend the lock only if this user still owns it
			// (guards against expiry + concurrent takeover between SELECT and UPDATE).
			res, uerr := app.DB.Exec(
				`UPDATE _benmore_locks SET expires_at = ?, locked_at = CURRENT_TIMESTAMP WHERE table_name = ? AND row_id = ? AND user_id = ?`,
				expiresAt, table, id, session.UserID,
			)
			if uerr != nil {
				serverErrorJSON(w, r, app, table+" lock", uerr, "failed to extend lock")
				return
			}
			if n, _ := res.RowsAffected(); n == 0 {
				httpJSON(w, http.StatusConflict, withRefusalDocs(map[string]any{"error": "record is locked by another user"}, refusalRecordLocked))
				return
			}
			httpJSON(w, http.StatusOK, map[string]any{
				"status":     "locked",
				"locked_by":  session.Email,
				"expires_at": expiresAtRFC3339,
			})
			return
		}
		// Different user holds the lock
		httpJSON(w, http.StatusConflict, withRefusalDocs(map[string]any{
			"error":      "record is locked by another user",
			"locked_by":  existingEmail,
			"expires_at": existingExpires,
		}, refusalRecordLocked))
		return
	}

	// No active lock - acquire it
	_, err = app.DB.Exec(
		`INSERT INTO _benmore_locks (table_name, row_id, user_id, user_email, expires_at) VALUES (?, ?, ?, ?, ?)`,
		table, id, session.UserID, session.Email, expiresAt,
	)
	if err != nil {
		// Race condition: another user inserted the lock between our SELECT and
		// this INSERT, so the UNIQUE(table_name,row_id) constraint fired.
		// LOWER: detect this structurally via the driver's typed error code
		// (sqlite3.ErrConstraint / extended ErrConstraintUnique) instead of
		// string-matching "UNIQUE constraint" - the message text is fragile
		// (driver/version/locale dependent) and a wording change would silently
		// turn a benign lock-race into a 500. Fall back to the substring match
		// only if the error isn't a typed *sqlite3.Error (e.g. wrapped).
		var sqliteErr sqlite3.Error
		isUnique := errors.As(err, &sqliteErr) &&
			sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique
		if isUnique || strings.Contains(err.Error(), "UNIQUE constraint") {
			httpJSON(w, http.StatusConflict, withRefusalDocs(map[string]any{"error": "record is locked by another user"}, refusalRecordLocked))
			return
		}
		serverErrorJSON(w, r, app, table+" lock", err, "failed to acquire lock")
		return
	}

	httpJSON(w, http.StatusOK, map[string]any{
		"status":     "locked",
		"locked_by":  session.Email,
		"expires_at": expiresAtRFC3339,
	})
}

// handleLockRelease releases a lock on a record. Only the lock owner or an admin can release.
func handleLockRelease(w http.ResponseWriter, r *http.Request, app *App, table string) {
	id := extractLockID(r)
	if id == "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "missing record ID"})
		return
	}

	if tableOpOff(app, table, OpRead) {
		writeUnmatchedAPINotFound(w)
		return
	}

	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}

	// Table read gate before CSRF so an unreadable table answers the
	// unmatched-route 404 rather than 403 invalid CSRF token (security.md 14f).
	if !tableReadGateFor(app, table, session) {
		writeUnmatchedAPINotFound(w)
		return
	}

	// CSRF check (skip for Bearer auth)
	if !isBearerAuth(r) && !validateCSRF(r) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid CSRF token"})
		return
	}

	// Release used to answer 404 (no lock) vs 403 (someone else's lock) on
	// ANY row id - telling a caller in another tenant which of its rows are
	// being edited right now. The row's read gate runs first, and a row the
	// caller cannot read gets the same 404 whether or not it is locked.
	if !lockRowReadable(w, app, table, id, session) {
		return
	}
	// Releasing a lock mutates edit state for this table, so a read-only
	// scoped credential cannot unlock a record even if the same user holds it.
	if err := checkScope(session, table, "write"); err != nil {
		httpJSON(w, http.StatusForbidden, scopeDeniedBody(err))
		return
	}

	// Check if an active (non-expired) lock exists
	var lockUserID int64
	err := app.DB.QueryRow(
		`SELECT user_id FROM _benmore_locks WHERE table_name = ? AND row_id = ? AND datetime(expires_at) >= datetime('now')`,
		table, id,
	).Scan(&lockUserID)

	if errors.Is(err, sql.ErrNoRows) {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "no active lock on this record"})
		return
	}
	if err != nil {
		serverErrorJSON(w, r, app, table+" lock", err, "failed to read lock")
		return
	}

	// Only the lock owner or admin can release. Releasing someone else's
	// lock is an admin-management action, so it needs the admin's unscoped
	// credential (IsAdminConsole), not a scoped token an admin minted for an
	// integration.
	if lockUserID != session.UserID && !session.IsAdminConsole() {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "only the lock owner can release this lock"})
		return
	}

	var delErr error
	if session.IsAdminConsole() {
		_, delErr = app.DB.Exec(`DELETE FROM _benmore_locks WHERE table_name = ? AND row_id = ?`, table, id)
	} else {
		_, delErr = app.DB.Exec(`DELETE FROM _benmore_locks WHERE table_name = ? AND row_id = ? AND user_id = ?`, table, id, session.UserID)
	}
	if delErr != nil {
		serverErrorJSON(w, r, app, table+" lock", delErr, "failed to release lock")
		return
	}

	httpJSON(w, http.StatusOK, map[string]any{"status": "unlocked"})
}

// handleLockStatus checks whether a record is currently locked.
func handleLockStatus(w http.ResponseWriter, r *http.Request, app *App, table string) {
	id := extractLockID(r)
	if id == "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "missing record ID"})
		return
	}

	// Lock status names the editor holding the lock, so it follows the row's
	// own read gate: the table's read mode + token scope, then the canonical
	// row scope. Without this any signed-in caller could learn, for any row in
	// any tenant (or on an admin-only table), that it is being edited and by
	// whom. 404 on denial so the row's existence doesn't leak either.
	//
	// It also needs a session: on a `read: anon` table the read gate admits
	// everyone, and the status answered locked_by (an editor's email) to any
	// anonymous visitor, while the CRUD 409 hides the holder outside dev mode
	// (lockErrorResponse). Only a caller who may edit the row itself - the
	// one who needs to know whom to ask - is told who holds it.
	if tableOpOff(app, table, OpRead) {
		writeUnmatchedAPINotFound(w)
		return
	}
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if !lockRowReadable(w, app, table, id, session) {
		return
	}

	// Expired rows are filtered here instead of deleted: a status read must
	// not take the database write lock (cleanupExpiredLocks sweeps them).
	var userEmail string
	var lockedAt, expiresAt string
	err := app.DB.QueryRow(
		`SELECT user_email, locked_at, expires_at FROM _benmore_locks WHERE table_name = ? AND row_id = ? AND datetime(expires_at) >= datetime('now')`,
		table, id,
	).Scan(&userEmail, &lockedAt, &expiresAt)

	if errors.Is(err, sql.ErrNoRows) {
		httpJSON(w, http.StatusOK, map[string]any{"locked": false})
		return
	}
	if err != nil {
		serverErrorJSON(w, r, app, table+" lock", err, "failed to read lock")
		return
	}

	resp := map[string]any{
		"locked":     true,
		"locked_at":  lockedAt,
		"expires_at": expiresAt,
	}
	if SessionCanAccessTable(app, table, OpUpdate, session) && canAccessRowScoped(app, table, id, session, "edit") && !membershipRowControlDenied(app, table, id, session) {
		resp["locked_by"] = userEmail
	}
	httpJSON(w, http.StatusOK, resp)
}

// lockRowReadable is the read gate every lock endpoint applies first: the
// table's read mode + token scope, then the canonical row scope
// (rowScopeClause via canAccessRowScoped). It writes the refusal itself: a
// table the caller may not read answers exactly like an unmatched /api path
// (security.md 14f), so the lock routes are no oracle for which tables exist;
// an unreadable row on a readable table answers 404 like a missing row.
func lockRowReadable(w http.ResponseWriter, app *App, table, id string, session *Session) bool {
	if !SessionCanAccessTable(app, table, OpRead, session) {
		writeUnmatchedAPINotFound(w)
		return false
	}
	if !canAccessRowScoped(app, table, id, session, "view") {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return false
	}
	return true
}

// CheckLock checks if a record is locked by another user.
// Returns (true, lockedByEmail) if locked by someone else, (false, "") otherwise.
//
// It only reads. It used to DELETE the row's expired lock first, a separate
// autocommit write that took SQLite's write lock on every PATCH, DELETE,
// batch id and transaction op, ignored its error, and - when that DELETE was
// refused as busy - left the SELECT (which did not check expiry) to answer a
// stale 409. Expiry is now part of the SELECT; expired rows are swept by
// cleanupExpiredLocks and replaced on acquire.
func CheckLock(db *sql.DB, table, rowID string, userID int64) (bool, string) {
	var lockUserID int64
	var lockEmail string
	err := db.QueryRow(
		`SELECT user_id, user_email FROM _benmore_locks WHERE table_name = ? AND row_id = ? AND datetime(expires_at) >= datetime('now')`,
		table, rowID,
	).Scan(&lockUserID, &lockEmail)

	if err != nil {
		return false, "" // no lock
	}

	if lockUserID == userID {
		return false, "" // locked by the same user - allow
	}

	return true, lockEmail
}

// StartLockCleanupWorker runs a background goroutine that deletes expired locks every 10 seconds.
// Exits cleanly when app.Stop is closed (e.g. during hot reload), so the goroutine
// doesn't leak and spam errors against a closed DB handle.
func StartLockCleanupWorker(app *App) {
	stop := app.workerStopGeneration()
	safeGo("locks.cleanup", func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				// Re-check Stop in case it was closed while we were blocked on the tick
				select {
				case <-stop:
					return
				default:
				}
				cleanupExpiredLocks(app.DB)
			}
		}
	})
}

// cleanupExpiredLocks deletes expired locks. The DELETE takes SQLite's write
// lock (and, with _txlock=immediate semantics on the pool, queues behind any
// writer) even when it matches nothing, and this runs every 10 seconds in
// every app, so it first asks with a read - which WAL serves without the
// write lock - whether anything has expired. Same datetime() comparison in
// both statements, so the two agree on what "expired" means.
func cleanupExpiredLocks(db *sql.DB) {
	var expired int
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM _benmore_locks WHERE datetime(expires_at) < datetime('now'))`).Scan(&expired); err != nil {
		log.Printf("[locks] cleanup check error: %v", err)
		return
	}
	if expired == 0 {
		return
	}
	if _, err := db.Exec(`DELETE FROM _benmore_locks WHERE datetime(expires_at) < datetime('now')`); err != nil {
		log.Printf("[locks] cleanup error: %v", err)
	}
}

// lockErrorResponse returns the appropriate error response for a lock conflict.
// In dev mode, includes the lock holder email. In production, hides it.
func lockErrorResponse(devMode bool, lockedBy string) map[string]any {
	resp := map[string]any{
		"error": "record is locked by another user",
	}
	if devMode {
		resp["locked_by"] = lockedBy
	}
	return withRefusalDocs(resp, refusalRecordLocked)
}
