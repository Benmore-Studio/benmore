//go:build !cli

package main

// Three small endpoints every "real" SaaS needs:
//
//   /api/_my-data          DSAR: dump every row owned by the authed
//                          user. GDPR Article 15 / CCPA equivalent.
//                          One round-trip, no per-app glue.
//   /_status               public-facing status page rendered from
//                          _benmore_request_log: uptime, recent error
//                          rate, last response time bucket.
//   /api/_errors           POST endpoint bm.js submits uncaught
//                          errors to. Inserted into _benmore_client_errors;
//                          forwarded to Sentry/Slack when those envs
//                          are set on the app.
//
// All three are unconditional registrations - apps don't opt in
// because every app benefits from these and the cost is trivial.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// ===== DSAR =====
// RegisterDSARRoute mounts GET /api/_my-data. Requires an authed
// session; returns a JSON blob with all user-scoped rows across every
// table that has a `user_id` column. Audit log rows where actor =
// current user are also included. Designed to satisfy Right of
// Access requests without writing per-app glue.
func RegisterDSARRoute(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("GET /api/_my-data", func(w http.ResponseWriter, r *http.Request) {
		if !app.FeatureEnabled("exports") {
			http.NotFound(w, r)
			return
		}
		session := getSession(app, r)
		if session == nil {
			httpError(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if !credentialManagementSession(app, session) {
			httpError(w, "data export requires an ordinary login session", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		out := map[string]any{
			"exported_at": time.Now().UTC().Format(time.RFC3339),
			"user_id":     session.UserID,
			"email":       session.Email,
			"tables":      map[string]any{},
		}
		tables := out["tables"].(map[string]any)
		var readAudited []string
		for _, t := range app.Tables {
			hasUserID := false
			for _, c := range t.Columns {
				if c.Name == "user_id" {
					hasUserID = true
					break
				}
			}
			if !hasUserID || !safeIdent(t.Name) || strings.HasPrefix(t.Name, "_benmore_") ||
				!SessionCanAccessTable(app, t.Name, OpRead, session) || checkScope(session, t.Name, "read") != nil {
				continue
			}
			query := "SELECT * FROM " + t.Name + " WHERE user_id = ?"
			args := []any{session.UserID}
			if pred, scopeArgs, bypass := rowScopeClause(app, t.Name, session, "view"); !bypass && pred != "" {
				query += " AND (" + pred + ")"
				args = append(args, scopeArgs...)
			}
			records, err := queryNativeRowsWith(app.DB, app, t.Name, query, args...)
			if err != nil {
				serverError(w, r, app, "data export "+t.Name, err, "data export failed")
				return
			}
			sanitizeResponseRows(app, t.Name, records, session)
			tables[t.Name] = records
			if IsReadAudited(app, t.Name) {
				readAudited = append(readAudited, t.Name)
			}
		}
		// The export reads every row the caller owns, so a read-audited
		// table gets a read event like a list read: one per table, no row id.
		// Logged once every table is read, since a failed export sends none.
		for _, table := range readAudited {
			if err := LogReadAccess(app, r, table, "", "my_data", session); err != nil {
				readAuditRefused(w, r, app, table, err)
				return
			}
		}
		// Profile from _benmore_users.
		profile, err := exportedRows(app.DB, "SELECT * FROM _benmore_users WHERE id = ?", session.UserID)
		if err != nil {
			serverError(w, r, app, "data export profile", err, "data export failed")
			return
		}
		if len(profile) > 0 {
			// Redact secrets even on DSAR (the user can already see
			// their own data, but secrets aren't personal data - and
			// a developer column like `payment_token` shouldn't ride
			// out in a JSON export the user could share unsafely).
			for col := range profile[0] {
				if isSensitiveUserColumn(col) {
					delete(profile[0], col)
				}
			}
			out["profile"] = profile[0]
		}
		// Audit log entries for the user.
		// Export event metadata, never historical snapshots of rows whose
		// permissions may have changed since the event was recorded.
		audit, err := exportedRows(app.DB, "SELECT id, table_name, row_id, action, created_at FROM _benmore_audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 1000", session.UserID)
		if err != nil {
			serverError(w, r, app, "data export audit log", err, "data export failed")
			return
		}
		if audit != nil {
			visible := make([]map[string]any, 0, len(audit))
			for _, rec := range audit {
				table, _ := rec["table_name"].(string)
				if SessionCanAccessTable(app, table, OpRead, session) && checkScope(session, table, "read") == nil {
					visible = append(visible, rec)
				}
			}
			out["audit_log"] = visible
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="my-data-%d-%s.json"`,
			session.UserID, time.Now().UTC().Format("20060102")))
		json.NewEncoder(w).Encode(out)
	})
}

// exportedRows reads the rows of a framework table for the data export: all of
// them or an error, and nil when the app has no such table.
func exportedRows(db *sql.DB, query string, args ...any) ([]map[string]any, error) {
	rows, err := db.Query(query, args...)
	if isNoSuchTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := map[string]any{}
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			row[c] = v
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ===== Status page =====
// GET /_status renders a minimal HTML page (no auth) with uptime
// summary + error rate. Pulls from _benmore_request_log; cheap query
// because the table is indexed on created_at.
func RegisterStatusRoute(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("GET /_status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=30")

		now := time.Now()
		stats := statusSnapshot(app, now)

		var sb strings.Builder
		sb.WriteString(`<!doctype html><html><head><meta charset="utf-8"><title>Status</title>`)
		sb.WriteString(`<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:680px;margin:60px auto;padding:0 24px;background:#0a0a0a;color:#e4e4e7}h1{font-size:24px;margin:0 0 4px;letter-spacing:-0.02em}.sub{color:#71717a;margin:0 0 32px;font-size:13px}.card{background:#111;border:1px solid #27272a;border-radius:10px;padding:18px 20px;margin-bottom:12px;display:flex;align-items:center;gap:14px}.dot{width:10px;height:10px;border-radius:50%}.ok{background:#22c55e}.warn{background:#f59e0b}.bad{background:#ef4444}.name{flex:1;font-weight:600;font-size:14px}.val{color:#a1a1aa;font-size:13px;font-family:ui-monospace,monospace}</style></head><body>`)
		fmt.Fprintf(&sb, `<h1>%s - Status</h1>`, html.EscapeString(stats.SiteName))
		sb.WriteString(`<p class="sub">Live data from the last 24 hours · Updated `)
		sb.WriteString(now.UTC().Format(time.RFC3339))
		sb.WriteString(`</p>`)
		writeStatusRow(&sb, "Service availability", stats.Up, fmt.Sprintf("%d / %d requests succeeded", stats.OkCount, stats.TotalCount))
		writeStatusRow(&sb, "Error rate (24h)", stats.ErrorOK, fmt.Sprintf("%.2f%%", stats.ErrorRate*100))
		writeStatusRow(&sb, "Median response time", stats.LatencyOK, fmt.Sprintf("%d ms", stats.MedianMS))
		writeStatusRow(&sb, "P95 response time", stats.LatencyOK, fmt.Sprintf("%d ms", stats.P95MS))
		sb.WriteString(`</body></html>`)
		w.Write([]byte(sb.String()))
	})
}

type statusStats struct {
	SiteName   string
	OkCount    int64
	TotalCount int64
	ErrorRate  float64
	MedianMS   int64
	P95MS      int64
	Up         bool
	ErrorOK    bool
	LatencyOK  bool
}

func statusSnapshot(app *App, now time.Time) statusStats {
	s := statusStats{Up: true, ErrorOK: true, LatencyOK: true}
	if app != nil && app.Design != nil && app.Design.SEO != nil {
		s.SiteName = app.Design.SEO["site_name"]
	}
	if s.SiteName == "" {
		s.SiteName = "App"
	}
	since := now.Add(-24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	if err := app.DB.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN status < 400 THEN 1 ELSE 0 END), 0) FROM _benmore_request_log WHERE created_at >= ?`, since).Scan(&s.TotalCount, &s.OkCount); err != nil {
		// A database that cannot be read is not "available".
		log.Printf("status: read the request log: %v", err)
		s.Up, s.ErrorOK, s.LatencyOK = false, false, false
		return s
	}
	if s.TotalCount > 0 {
		s.ErrorRate = float64(s.TotalCount-s.OkCount) / float64(s.TotalCount)
	}
	if s.ErrorRate > 0.05 {
		s.ErrorOK = false
		s.Up = false
	}
	// Median + P95 via NTILE - approximate but good enough for status page.
	var durations []int64
	if rows, err := app.DB.Query(`SELECT duration_ms FROM _benmore_request_log WHERE created_at >= ? ORDER BY duration_ms`, since); err == nil {
		for rows.Next() {
			var d int64
			rows.Scan(&d)
			durations = append(durations, d)
		}
		rows.Close()
	}
	if n := len(durations); n > 0 {
		s.MedianMS = durations[n/2]
		s.P95MS = durations[(n*95)/100]
		if s.P95MS > 2000 {
			s.LatencyOK = false
		}
	}
	return s
}

func writeStatusRow(sb *strings.Builder, name string, ok bool, val string) {
	dotClass := "ok"
	if !ok {
		dotClass = "bad"
	}
	fmt.Fprintf(sb, `<div class="card"><span class="dot %s"></span><span class="name">%s</span><span class="val">%s</span></div>`,
		dotClass, html.EscapeString(name), html.EscapeString(val))
}

// ===== Client-side error capture =====
// bm.js POSTs uncaught errors to /api/_errors. We insert into
// _benmore_client_errors (auto-created) and forward to Sentry/Slack
// when those envs are configured on the app.
func RegisterErrorCaptureRoute(mux appRouteRegistrar, app *App) {
	app.DB.Exec(`CREATE TABLE IF NOT EXISTS _benmore_client_errors (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind TEXT, message TEXT, stack TEXT, source TEXT,
		line INTEGER, col INTEGER, status INTEGER, url TEXT,
		ua TEXT, user_id INTEGER, ip TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	app.DB.Exec(`CREATE INDEX IF NOT EXISTS idx_client_err_created ON _benmore_client_errors(created_at)`)
	app.DB.Exec(`ALTER TABLE _benmore_client_errors ADD COLUMN stack_raw TEXT DEFAULT ''`)

	registerErrorCaptureRoute(mux, app)
}

func registerErrorCaptureRoute(mux appRouteRegistrar, app *App) {
	var inserts atomic.Int64
	// The endpoint is anonymous by design (window.onerror runs before login),
	// so what it forwards to Sentry/Slack is rate limited per app.

	mux.HandleFunc("POST /api/_errors", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 64<<10 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		// Anyone can post here; each report parses and maps a stack and
		// writes two rows, so one client gets a small budget per app.
		if !clientErrorBeaconLimiter.Allow(appLimiterKey(app, "errors", clientRateBucket(clientIP(r)))) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if refuseForeignBeacon(w, r) {
			return
		}
		var body clientErrorBody
		var sent json.RawMessage
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if dec.Decode(&sent) != nil || json.Unmarshal(sent, &body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.Message == "" {
			// A report under other names (`error`, `msg`) is told so; an
			// empty one has nothing to keep.
			var fields map[string]json.RawMessage
			if json.Unmarshal(sent, &fields) == nil && len(fields) > 0 {
				httpJSON(w, http.StatusBadRequest, map[string]string{"error": "message is required"})
				return
			}
			w.WriteHeader(204)
			return
		}
		boundClientErrorBody(&body)
		body.host = r.Host
		exportBody := body
		body.Kind = truncateRunes(body.Kind, 40)
		body.Message = truncateRunes(body.Message, clientErrorMessageMax)
		body.Source = truncateRunes(clientErrorLocation(body.Source), 500)
		body.URL = truncateRunes(clientErrorLocation(body.URL), 500)
		// A report is filed under the account only for a full sign-in: a
		// credential narrowed to some tables is recorded as a signed-out
		// visitor is (scoped_credential_routes.go).
		userID := int64(0)
		if s := getSession(app, r); s != nil && !scopedCredential(s) {
			userID = s.UserID
			body.UserEmail = s.Email
		}
		ip := clientIP(r)
		ua := r.UserAgent()
		if len(ua) > 240 {
			ua = ua[:240]
		}
		exportBody.UserID, exportBody.UserEmail, exportBody.UA = userID, body.UserEmail, errorUserAgent(r.UserAgent())
		// The stack is stored as sent; the reporter worker maps it through the
		// bundle's sourcemap and rewrites the row's stack (symbolication reads
		// the bundle cache and parses maps, which an anonymous request must not
		// pay for).
		res, err := app.DB.Exec(`INSERT INTO _benmore_client_errors (kind, message, stack, stack_raw, source, line, col, status, url, ua, user_id, ip)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			body.Kind, body.Message, body.Stack, body.Stack, body.Source, body.Line, body.Col, body.Status, body.URL, ua, userID, ip)
		if err == nil {
			exportBody.rowID, _ = res.LastInsertId()
		}
		// Keep the newest rows only: anyone can POST here, so an unpruned
		// table is an unbounded write.
		if inserts.Add(1)%200 == 0 {
			app.DB.Exec(`DELETE FROM _benmore_client_errors WHERE id NOT IN (SELECT id FROM _benmore_client_errors ORDER BY id DESC LIMIT ?)`, clientErrorRowCap)
		}
		// Keep the bounded input until the worker scrubs it. A full queue drops
		// the report without expensive export work on this request.
		reportError(app, errorEvent{clientBody: &exportBody})
		w.WriteHeader(204)
	})
}

// refuseForeignBeacon answers a page report (a visit, a script error) that
// another site sent with a visitor's session cookie, and reports whether it
// did. A same-site page (an app on a sibling subdomain) can make a signed-in
// visitor's browser do that, and the report would be filed under the visitor.
// The app's own pages post from its own origin, so only forgeries are refused.
func refuseForeignBeacon(w http.ResponseWriter, r *http.Request) bool {
	if _, err := requestSessionCookie(r); err != nil {
		return false
	}
	if _, ok := csrfOriginReason(r); ok {
		return false
	}
	w.WriteHeader(http.StatusForbidden)
	return true
}

// clientErrorLocation reduces a reported page or script URL to origin and
// path. The browser sends location.href, and on a password-reset, email
// verification or magic-link page the query string or fragment is a live
// credential; the stored row is read by collaborators (get_client_errors)
// and forwarded to Sentry/Slack.
func clientErrorLocation(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			return raw[:i]
		}
		return raw
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment, u.User = "", false, "", "", nil
	return u.String()
}

// clientErrorBeaconLimiter admits error beacons per app and client address
// (an IPv6 client by its /64). bm.js sends at most 25 reports in ten minutes
// per page, so a real visitor stays well inside it.
var clientErrorBeaconLimiter = NewRateLimiter(30, time.Minute)

// Caps on what the anonymous error beacon stores.
const (
	clientErrorMessageMax = 1000
	clientErrorStackMax   = 8000
	clientErrorRowCap     = 5000
)

func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// slackFieldSafe neutralizes visitor-supplied text for Slack mrkdwn: & < >
// are entity-escaped (so <!channel>, <@user> and <url|label> stay literal) and
// backticks are dropped (so the text cannot close its code fence and add
// formatted content of its own).
func slackFieldSafe(s string, max int) string {
	s = truncateRunes(s, max)
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'").Replace(s)
}

func slackErrorText(subdomain, kind, message, source string, line, col int, ip string) string {
	return fmt.Sprintf("*[%s] %s error*\n```%s```\nat %s:%d:%d\nIP %s",
		slackFieldSafe(subdomain, 80), slackFieldSafe(kind, 40), slackFieldSafe(message, 500),
		slackFieldSafe(source, 200), line, col, slackFieldSafe(ip, 64))
}
