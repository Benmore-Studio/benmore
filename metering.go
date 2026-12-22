//go:build !cli

package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Usage metering: a generic counter system. The runtime provides the
// storage and increment primitive. The developer defines what to count
// via metering.yaml - or the runtime auto-counts requests and mutations
// when metering is enabled. No enforcement, no opinions about billing.

// EnsureUsageTable creates the usage counter table.
func EnsureUsageTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_usage (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scope TEXT NOT NULL,
		metric TEXT NOT NULL,
		count INTEGER DEFAULT 0,
		period TEXT NOT NULL,
		UNIQUE(scope, metric, period)
	)`)
	db.Exec("CREATE INDEX IF NOT EXISTS idx_usage_lookup ON _benmore_usage(scope, period)")
}

type usageKey struct {
	scope  string
	metric string
	period string
}

// usageBuffer batches increments in memory and flushes to DB periodically.
type usageBuffer struct {
	mu      sync.Mutex
	pending map[usageKey]int64
	db      *sql.DB
}

// InitMetering starts the usage counter system.
func InitMetering(app *App) {
	EnsureUsageTable(app.DB)
	app.mu.Lock()
	if app.usage == nil {
		app.usage = &usageBuffer{pending: make(map[usageKey]int64), db: app.DB}
	}
	buffer := app.usage
	app.mu.Unlock()
	app.startLoop("metering.flush", func(stop <-chan struct{}) {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		defer buffer.flush()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				buffer.flush()
			}
		}
	})
	log.Printf("  metering: usage counter active")
}

func appUsage(app *App) *usageBuffer {
	if app == nil {
		return nil
	}
	app.mu.RLock()
	defer app.mu.RUnlock()
	return app.usage
}

// Increment adds 1 to a counter. Scope is whatever the developer wants:
// a user ID, a group ID, an org name, "global" - the runtime doesn't care.
// Metric is the name of the thing being counted. Period is auto-set to
// current month (YYYY-MM) unless the caller provides a custom one.
func Increment(app *App, scope, metric string) {
	IncrementN(app, scope, metric, 1)
}

// IncrementN adds N to a counter.
func IncrementN(app *App, scope, metric string, n int64) {
	buffer := appUsage(app)
	if buffer == nil || n == 0 {
		return
	}
	period := time.Now().UTC().Format("2006-01")
	key := usageKey{scope: scope, metric: metric, period: period}
	buffer.mu.Lock()
	buffer.pending[key] += n
	buffer.mu.Unlock()
}

func (ub *usageBuffer) flush() {
	ub.mu.Lock()
	pending := ub.pending
	ub.pending = make(map[usageKey]int64)
	ub.mu.Unlock()

	for key, count := range pending {
		_, err := ub.db.Exec(`
			INSERT INTO _benmore_usage (scope, metric, count, period)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(scope, metric, period) DO UPDATE SET count = count + ?`,
			key.scope, key.metric, count, key.period, count)
		if err != nil {
			// Counted again by the next flush.
			log.Printf("METERING flush error: %s", err)
			ub.mu.Lock()
			ub.pending[key] += count
			ub.mu.Unlock()
		}
	}
}

// FlushUsage forces immediate write of pending counters. Used in tests.
func FlushUsage(app *App) {
	if buffer := appUsage(app); buffer != nil {
		buffer.flush()
	}
}

// meterScope returns the scope key for a session: effective group ID if available, else user ID.
func meterScope(session *Session) string {
	if session.EffectiveHasGroup() {
		return fmt.Sprintf("group:%s", session.EffectiveGroupID())
	}
	return fmt.Sprintf("user:%d", session.UserID)
}

// RegisterUsageAPI sets up the usage metrics endpoint.
func RegisterUsageAPI(mux appRouteRegistrar, app *App) {
	// GET /api/_usage - current period metrics for the authenticated scope
	mux.HandleFunc("GET /api/_usage", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		// The counters are the account's (or its tenant's), across every
		// table: no scope a narrowed credential holds names them.
		if !requireAccountManagement(w, session) {
			return
		}

		FlushUsage(app) // ensure current data for this app only
		scope := meterScope(session)
		period := time.Now().UTC().Format("2006-01")

		rows, err := app.DB.Query(
			"SELECT metric, count FROM _benmore_usage WHERE scope = ? AND period = ?",
			scope, period)
		if err != nil {
			serverErrorJSON(w, r, app, "_usage", err, "query failed")
			return
		}
		defer rows.Close()

		metrics := make(map[string]int64)
		for rows.Next() {
			var metric string
			var count int64
			rows.Scan(&metric, &count)
			metrics[metric] = count
		}
		if err := rows.Err(); err != nil {
			serverErrorJSON(w, r, app, "_usage", err, "query failed")
			return
		}

		// App-wide gauges: every row of every table, whoever owns it, and the
		// database size. They describe all users and tenants (polled, they
		// show when anyone else writes), so only the admin console gets them.
		if session.IsAdminConsole() {
			var totalRows int64
			for _, table := range app.Tables {
				if strings.HasPrefix(table.Name, "_benmore_") {
					continue
				}
				var c int64
				app.DB.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(table.Name)).Scan(&c)
				totalRows += c
			}
			metrics["total_rows"] = totalRows
			if fi, err := os.Stat(app.Dir + "/data.db"); err == nil {
				metrics["storage_bytes"] = fi.Size()
			}
		}

		httpJSON(w, http.StatusOK, map[string]any{
			"scope":   scope,
			"period":  period,
			"metrics": metrics,
		})
	})

	// GET /api/_usage/history - all periods for a scope (admin)
	mux.HandleFunc("GET /api/_usage/history", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}

		scope := r.URL.Query().Get("scope")
		if scope == "" {
			scope = meterScope(session)
		}

		rows, err := queryMetadataRows(app.DB,
			"SELECT metric, count, period FROM _benmore_usage WHERE scope = ? ORDER BY period DESC, metric",
			scope)
		if err != nil {
			serverErrorJSON(w, r, app, "_usage", err, "query failed")
			return
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		httpJSON(w, http.StatusOK, rows)
	})
}
