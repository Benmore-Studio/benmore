//go:build !cli

package main

// Per-app analytics - privacy-preserving, first-party.
//
// Every app automatically gets analytics. A lightweight JS beacon (~600
// bytes) fires on each page load, sending path, referrer, screen size,
// and visitor cookie to POST /api/_analytics. The framework stores
// events in _benmore_analytics (per-app SQLite) and tracks visitors
// via a _bm_vid first-party cookie (1-year, HttpOnly, SameSite=Lax).
//
// Sessions: 30-minute inactivity window. Same visitor cookie within
// 30 minutes = same session. After 30 minutes of no activity, the
// next pageview starts a new session.
//
// Privacy:
//   - First-party only - no cross-site tracking, no third-party data sharing
//   - IP addresses are never stored - only used for country detection at write time
//   - Data lives in the app's own SQLite DB, never leaves the server
//   - Cookie consent: apps should disclose analytics cookies in their privacy policy
//   - Can be disabled via features.analytics: false in app.yaml
//
// Ring buffer: auto-prune to last 50,000 events per app.

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
)

const analyticsEventCap = 50000

// analyticsPruneEvery is how many recorded pageviews pass between prunes.
const analyticsPruneEvery = 500

// analyticsVisitorCap bounds _benmore_visitors. Every new visitor adds a row
// and the beacon is public, so without a bound any caller can grow the
// table one request at a time until the app's database is full. The least
// recently seen visitors go first. A variable so tests can lower it.
var analyticsVisitorCap = 100000

// EnsureAnalyticsTables creates the per-app analytics tables.
func EnsureAnalyticsTables(db *sql.DB) {
	if db == nil {
		return
	}
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_analytics (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		visitor_id TEXT NOT NULL,
		session_id TEXT NOT NULL,
		path TEXT NOT NULL,
		referrer TEXT DEFAULT '',
		referrer_domain TEXT DEFAULT '',
		utm_source TEXT DEFAULT '',
		utm_medium TEXT DEFAULT '',
		utm_campaign TEXT DEFAULT '',
		screen_w INTEGER DEFAULT 0,
		screen_h INTEGER DEFAULT 0,
		device_type TEXT DEFAULT 'desktop',
		browser TEXT DEFAULT '',
		os TEXT DEFAULT '',
		country TEXT DEFAULT '',
		duration_ms INTEGER DEFAULT 0,
		is_bounce INTEGER DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_analytics_time ON _benmore_analytics(created_at DESC)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_analytics_visitor ON _benmore_analytics(visitor_id)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_analytics_session ON _benmore_analytics(session_id)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_analytics_path ON _benmore_analytics(path)`)

	// Entry/exit page tracking per session
	db.Exec(`ALTER TABLE _benmore_analytics ADD COLUMN is_entry INTEGER DEFAULT 0`)
	db.Exec(`ALTER TABLE _benmore_analytics ADD COLUMN is_exit INTEGER DEFAULT 0`)

	// Funnels - user-defined conversion paths
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_funnels (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		steps TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)

	// Visitor table - maps cookie IDs to first/last seen + user_id backfill
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_visitors (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		visitor_id TEXT UNIQUE NOT NULL,
		user_id INTEGER DEFAULT 0,
		first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		session_count INTEGER DEFAULT 1,
		pageview_count INTEGER DEFAULT 0
	)`)
	// pruneAnalyticsVisitors removes the least recently seen visitors.
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_visitors_last_seen ON _benmore_visitors(last_seen, pageview_count)`)
}

// pruneAnalyticsVisitors keeps at most keep rows of _benmore_visitors,
// dropping the least recently seen first (and, among those seen in the same
// second, the ones with the fewest pageviews).
func pruneAnalyticsVisitors(db *sql.DB, keep int) {
	_, _ = db.Exec(`DELETE FROM _benmore_visitors WHERE id IN (
		SELECT id FROM _benmore_visitors ORDER BY last_seen ASC, pageview_count ASC, id ASC
		LIMIT MAX((SELECT COUNT(*) FROM _benmore_visitors) - ?, 0))`, keep)
}

// analyticsVisitorIDOK reports whether v has the shape generateVisitorID
// mints (16 lowercase hex digits). The cookie comes back from the browser, so
// anything else is a value somebody chose: it is replaced, never stored.
func analyticsVisitorIDOK(v string) bool {
	if len(v) != 16 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// analyticsCountry keeps a two-letter country code and drops everything else
// (Cloudflare's XX/T1 placeholders, or whatever a direct caller put in the
// header).
func analyticsCountry(v string) string {
	if len(v) != 2 || v == "XX" || v == "T1" {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 'A' || v[i] > 'Z' {
			return ""
		}
	}
	return v
}

// RegisterAnalyticsRoutes adds the beacon endpoint.
func RegisterAnalyticsRoutes(mux appRouteRegistrar, app *App) {
	if app == nil || app.DB == nil || !app.FeatureEnabled("analytics") {
		return
	}
	EnsureAnalyticsTables(app.DB)
	registerAnalyticsRoutes(mux, app)
}

func registerAnalyticsRoutes(mux appRouteRegistrar, app *App) {
	if app == nil || app.DB == nil || !app.FeatureEnabled("analytics") {
		return
	}
	var insertCount atomic.Int64

	mux.HandleFunc("POST /api/_analytics", func(w http.ResponseWriter, r *http.Request) {
		// Consent gate: do not set the _bm_vid cookie or write a row
		// to the analytics tables when the visitor has not explicitly
		// opted in via the cookie banner. Beacon still returns 204 so
		// the client JS doesn't retry - we silently skip on the
		// server side instead.
		if !cookieConsentGiven(r) {
			w.WriteHeader(204)
			return
		}
		if refuseForeignBeacon(w, r) {
			return
		}

		// Parse beacon payload
		var ev *struct {
			Path     string `json:"p"`
			Referrer string `json:"r"`
			ScreenW  int    `json:"sw"`
			ScreenH  int    `json:"sh"`
			Duration int    `json:"d"`
			Final    int    `json:"fin"` // 1 = unload beacon (update duration); 0 = initial visit (insert row)
			UTMSrc   string `json:"us"`
			UTMMed   string `json:"um"`
			UTMCamp  string `json:"uc"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		if decoder.Decode(&ev) != nil || ev == nil || decoder.Decode(new(any)) != io.EOF {
			w.WriteHeader(204)
			return
		}

		// Get or create visitor cookie
		vid := ""
		if cookie, err := r.Cookie("_bm_vid"); err == nil && analyticsVisitorIDOK(cookie.Value) {
			vid = cookie.Value
		}
		if vid == "" {
			vid = generateVisitorID()
			// protoOf for proxy-correct Secure flag.
			http.SetCookie(w, &http.Cookie{
				Name:     "_bm_vid",
				Value:    vid,
				Path:     "/",
				MaxAge:   365 * 24 * 3600, // 1 year
				HttpOnly: true,
				Secure:   protoOf(r) == "https",
				SameSite: http.SameSiteLaxMode,
			})
		}

		if ev.Duration < 0 {
			ev.Duration = 0
		} else if ev.Duration > 86400000 {
			ev.Duration = 86400000
		}

		// Both beacons must identify the same page, including when a
		// multibyte character straddles the stored path's byte limit.
		path := requestLogTruncate(ev.Path, 500)
		if path == "" {
			path = "/"
		}

		// Final beacon: update the duration of the most recent matching row
		// and bail. Does NOT insert a new row (that would double-count the
		// pageview). Does NOT bump visitor pageview_count or re-run
		// entry/exit logic - that was already done by the initial beacon.
		if ev.Final == 1 {
			_, err := app.DB.ExecContext(r.Context(),
				`UPDATE _benmore_analytics SET duration_ms = ?
				 WHERE id = (SELECT MAX(id) FROM _benmore_analytics
				             WHERE session_id = (SELECT session_id FROM _benmore_analytics
				                 WHERE visitor_id = ? AND created_at > datetime('now', '-30 minutes')
				                 ORDER BY id DESC LIMIT 1)
				             AND path = ? AND duration_ms = 0)`,
				ev.Duration, vid, path,
			)
			if err != nil {
				serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics", err, "analytics storage unavailable")
				return
			}
			w.WriteHeader(204)
			return
		}

		// Parse referrer domain
		refDomain := ""
		if ev.Referrer != "" {
			if u, err := url.Parse(ev.Referrer); err == nil {
				refDomain = u.Hostname()
				// Strip self-referrals (same host as the request)
				reqHost := r.Host
				if h, _, err := net.SplitHostPort(reqHost); err == nil {
					reqHost = h
				}
				if strings.EqualFold(refDomain, reqHost) {
					refDomain = ""
					ev.Referrer = ""
				}
			}
		}

		// Device type from screen width
		deviceType := "desktop"
		if ev.ScreenW > 0 && ev.ScreenW <= 768 {
			deviceType = "mobile"
		} else if ev.ScreenW > 768 && ev.ScreenW <= 1024 {
			deviceType = "tablet"
		}

		// Browser + OS from UA
		ua := r.UserAgent()
		browser := parseBrowser(ua)
		os := parseOS(ua)

		// Country from the Cloudflare header, which Cloudflare adds on every
		// request it proxies: no lookup, zero latency. Falls back to empty.
		// XX = unknown, T1 = Tor.
		country := analyticsCountry(r.Header.Get("CF-IPCountry"))

		// Resolve auth before holding a database transaction: session lookup can
		// need another connection, including when the pool has a single slot.
		// The visitor is tied to the account only for a full sign-in: a
		// credential narrowed to some tables counts as a signed-out visitor
		// (scoped_credential_routes.go).
		var userID int64
		if sess := getSession(app, r); sess != nil && !scopedCredential(sess) {
			userID = sess.UserID
		}
		err := func() error {
			tx, err := app.DB.BeginTx(r.Context(), nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			// Acquire the writer before reading session state, including on DBs
			// opened without _txlock=immediate. Concurrent first visits must use
			// one session; visitor counters and event rows commit together.
			visitor, err := tx.Exec(`INSERT INTO _benmore_visitors (visitor_id, user_id, last_seen, session_count, pageview_count)
				VALUES (?, ?, datetime('now'), 0, 1)
				ON CONFLICT(visitor_id) DO UPDATE SET last_seen = datetime('now'),
				pageview_count = pageview_count + 1,
				user_id = CASE WHEN user_id = 0 THEN excluded.user_id ELSE user_id END`, vid, userID)
			if err != nil {
				return err
			}
			if n, err := visitor.RowsAffected(); err != nil {
				return err
			} else if n != 1 {
				return fmt.Errorf("visitor upsert wrote %d rows", n)
			}
			sid, newSession, err := resolveAnalyticsSession(tx, vid)
			if err != nil {
				return err
			}
			if newSession {
				if _, err := tx.Exec("UPDATE _benmore_visitors SET session_count = session_count + 1 WHERE visitor_id = ?", vid); err != nil {
					return err
				}
			}
			// Insert event.
			result, err := tx.Exec(
				`INSERT INTO _benmore_analytics (visitor_id, session_id, path, referrer, referrer_domain, utm_source, utm_medium, utm_campaign, screen_w, screen_h, device_type, browser, os, country, duration_ms, is_entry, is_bounce, is_exit) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
				vid, sid, path, ev.Referrer, refDomain, ev.UTMSrc, ev.UTMMed, ev.UTMCamp,
				ev.ScreenW, ev.ScreenH, deviceType, browser, os, country, ev.Duration, newSession, newSession,
			)
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil {
				return err
			} else if n != 1 {
				return fmt.Errorf("analytics insert wrote %d rows", n)
			}
			id, err := result.LastInsertId()
			if err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE _benmore_analytics SET is_bounce = 0, is_exit = 0 WHERE session_id = ? AND id != ?", sid, id); err != nil {
				return err
			}
			return tx.Commit()
		}()
		if err != nil {
			serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics", err, "analytics storage unavailable")
			return
		}

		// Lazy prune: a range delete below the boundary id (request_log.go
		// pruneRingTable), not a NOT IN over a 50,000-row subquery.
		if insertCount.Add(1)%analyticsPruneEvery == 0 {
			pruneRingTable(app.DB, "_benmore_analytics", analyticsEventCap)
			pruneAnalyticsVisitors(app.DB, analyticsVisitorCap)
		}

		w.WriteHeader(204)
	})

	// GET /api/_analytics/summary - aggregated stats for the dashboard
	mux.HandleFunc("GET /api/_analytics/summary", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		// Only the parsed integer reaches the SQL text.
		days := min(queryInt(r, "days", 7), 365)
		since := fmt.Sprintf("datetime('now', '-%d days')", days)

		summary := map[string]any{}

		totals, err := readAnalyticsTotals(r.Context(), app.DB, days)
		if err != nil {
			serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics summary", err, "analytics query failed")
			return
		}
		summary["pageviews"] = totals.views
		summary["unique_visitors"] = totals.visitors
		summary["sessions"] = totals.sessions
		summary["bounce_rate"] = totals.bounceRate()

		var avgDur float64
		if err := app.DB.QueryRowContext(r.Context(), "SELECT COALESCE(AVG(d),0) FROM (SELECT session_id, MAX(duration_ms) as d FROM _benmore_analytics WHERE created_at >= "+since+" GROUP BY session_id)").Scan(&avgDur); err != nil {
			serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics summary", err, "analytics query failed")
			return
		}
		summary["avg_duration_ms"] = avgDur

		// Breakdowns. QueryRows returns the rows read before a failure (a
		// timed-out statement) along with the error, so a failed breakdown
		// fails the summary instead of showing as a shorter list.
		var readErr error
		breakdown := func(key, query string) {
			rows, err := queryMetadataRowsContext(r.Context(), app.DB, query)
			if err != nil && readErr == nil {
				readErr = err
			}
			summary[key] = rows
		}

		// Top pages
		breakdown("top_pages", "SELECT path, COUNT(*) as views, COUNT(DISTINCT visitor_id) as uniques FROM _benmore_analytics WHERE created_at >= "+since+" GROUP BY path ORDER BY views DESC LIMIT 10")

		// Top referrers
		breakdown("top_referrers", "SELECT referrer_domain, COUNT(*) as views FROM _benmore_analytics WHERE referrer_domain != '' AND created_at >= "+since+" GROUP BY referrer_domain ORDER BY views DESC LIMIT 10")

		// Device breakdown
		breakdown("devices", "SELECT device_type, COUNT(*) as views FROM _benmore_analytics WHERE created_at >= "+since+" GROUP BY device_type ORDER BY views DESC")

		// Browser breakdown
		breakdown("browsers", "SELECT browser, COUNT(*) as views FROM _benmore_analytics WHERE browser != '' AND created_at >= "+since+" GROUP BY browser ORDER BY views DESC LIMIT 8")

		// Daily pageviews (for sparkline)
		breakdown("daily", "SELECT DATE(created_at) as day, COUNT(*) as views, COUNT(DISTINCT visitor_id) as uniques FROM _benmore_analytics WHERE created_at >= "+since+" GROUP BY day ORDER BY day")
		if readErr != nil {
			serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics summary", readErr, "analytics query failed")
			return
		}

		// New vs returning visitors
		newV, retV, err := analyticsVisitorCounts(r.Context(), app.DB, days)
		if err != nil {
			serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics summary", err, "analytics query failed")
			return
		}
		summary["new_visitors"] = newV
		summary["returning_visitors"] = retV

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(summary)
	})

	// POST /api/_analytics/funnel - create a funnel definition
	mux.HandleFunc("POST /api/_analytics/funnel", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		if !requireCSRF(w, r) {
			return
		}
		var req struct {
			Name  string   `json:"name"`
			Steps []string `json:"steps"` // ["/", "/pricing", "/signup"]
		}
		decoder := json.NewDecoder(r.Body)
		if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || req.Name == "" || len(req.Steps) < 2 {
			httpError(w, "name and at least 2 steps required", http.StatusBadRequest)
			return
		}
		stepsJSON, _ := json.Marshal(req.Steps)
		result, err := app.DB.Exec("INSERT INTO _benmore_funnels (name, steps) VALUES (?, ?)", req.Name, string(stepsJSON))
		if err != nil {
			serverError(w, r, app, "_analytics funnel", err, "insert failed")
			return
		}
		n, err := result.RowsAffected()
		if err == nil && n != 1 {
			err = fmt.Errorf("funnel insert wrote %d rows", n)
		}
		if err != nil {
			serverError(w, r, app, "_analytics funnel", err, "insert failed")
			return
		}
		id, err := result.LastInsertId()
		if err != nil {
			serverError(w, r, app, "_analytics funnel", err, "insert failed")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": id})
	})

	// GET /api/_analytics/funnels - list + evaluate all funnels
	mux.HandleFunc("GET /api/_analytics/funnels", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		// Only the parsed integer reaches the SQL text.
		days := min(queryInt(r, "days", 30), 365)

		funnels, err := readAnalyticsFunnels(r.Context(), app.DB, days)
		if err != nil {
			serverErrorStatus(w, r, app, http.StatusServiceUnavailable, "_analytics funnels", err, "analytics query failed")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(funnels)
	})

	// DELETE /api/_analytics/funnel?id=X
	mux.HandleFunc("DELETE /api/_analytics/funnel", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		if !requireCSRF(w, r) {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "id is required"})
			return
		}
		res, err := app.DB.Exec("DELETE FROM _benmore_funnels WHERE id = ?", id)
		if err != nil {
			serverErrorJSON(w, r, app, "_analytics funnel", err, "delete failed")
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "funnel not found"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	log.Printf("  analytics: beacon at /api/_analytics, summary at /api/_analytics/summary, funnels at /api/_analytics/funnels")
}

// resolveAnalyticsSession runs after acquiring the transaction's writer lock.
// Sessions expire after 30 minutes of inactivity; this read has no side effects.
func resolveAnalyticsSession(tx *sql.Tx, visitorID string) (string, bool, error) {
	var lastSID string
	err := tx.QueryRow(
		"SELECT session_id FROM _benmore_analytics WHERE visitor_id = ? AND created_at > datetime('now', '-30 minutes') ORDER BY id DESC LIMIT 1",
		visitorID,
	).Scan(&lastSID)
	if err != nil && err != sql.ErrNoRows {
		return "", false, err
	}

	if lastSID != "" {
		return lastSID, false, nil
	}

	return generateVisitorID(), true, nil
}

func generateVisitorID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Basic UA parsing - good enough for analytics categories, not trying
// to be comprehensive. Returns the browser family name.
func parseBrowser(ua string) string {
	ua = strings.ToLower(ua)
	switch {
	case strings.Contains(ua, "edg/"):
		return "Edge"
	case strings.Contains(ua, "opr/") || strings.Contains(ua, "opera"):
		return "Opera"
	case strings.Contains(ua, "chrome") && !strings.Contains(ua, "edg/"):
		return "Chrome"
	case strings.Contains(ua, "safari") && !strings.Contains(ua, "chrome"):
		return "Safari"
	case strings.Contains(ua, "firefox"):
		return "Firefox"
	case strings.Contains(ua, "bot") || strings.Contains(ua, "crawl") || strings.Contains(ua, "spider"):
		return "Bot"
	}
	return "Other"
}

func parseOS(ua string) string {
	ua = strings.ToLower(ua)
	switch {
	case strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad"):
		return "iOS"
	case strings.Contains(ua, "android"):
		return "Android"
	case strings.Contains(ua, "mac os"):
		return "macOS"
	case strings.Contains(ua, "windows"):
		return "Windows"
	case strings.Contains(ua, "linux"):
		return "Linux"
	case strings.Contains(ua, "bot") || strings.Contains(ua, "crawl"):
		return "Bot"
	}
	return "Other"
}

// AnalyticsBeaconJS returns the lightweight JS beacon that fires on
// every page load. Embedded by layout.go into every page when
// analytics is enabled. ~600 bytes minified.
func AnalyticsBeaconJS() string {
	// Two beacons per pageview:
	//   1. on load - records the visit (d=0, fin=0). Server INSERTs a row.
	//   2. on beforeunload - records the dwell time (d=dur, fin=1).
	//      Server UPDATEs the existing row's duration; does NOT insert.
	// Without the `fin` flag both beacons would insert separate rows
	// and a single visit would be counted twice.
	return `<script>
(function(){
var d=document,w=window,n=navigator;
var p=location.pathname,r=d.referrer||'';
var u=new URLSearchParams(location.search);
var vid='';
try{var c=d.cookie.match(/_bm_vid=([^;]+)/);if(c)vid=c[1];}catch(e){}
var t0=Date.now();
function send(dur,fin){
var b={p:p,r:r,sw:screen.width,sh:screen.height,d:dur||0,fin:fin?1:0,us:u.get('utm_source')||'',um:u.get('utm_medium')||'',uc:u.get('utm_campaign')||''};
if(n.sendBeacon){n.sendBeacon('/api/_analytics',JSON.stringify(b));}
else{var x=new XMLHttpRequest();x.open('POST','/api/_analytics',true);x.setRequestHeader('Content-Type','application/json');x.send(JSON.stringify(b));}
}
send(0,0);
w.addEventListener('beforeunload',function(){send(Date.now()-t0,1);});
})();
</script>`
}

// analyticsConsentPrintStub stands in for AnalyticsCookieNotice in a printed
// document (WrapLayoutForPrint). The banner publishes window.bmCookieConsent
// and window.bmCookieSettings for page script; a page that calls them must
// not stop with a TypeError when it is printed. Nobody has chosen anything in
// the renderer, which is what the banner's own reader answers without a
// consent cookie.
const analyticsConsentPrintStub = `<script>window.bmCookieConsent=function(){return ''};window.bmCookieSettings=function(){};</script>`

// AnalyticsCookieNotice renders the consent banner shown until a visitor
// makes a choice. Two buttons - Accept and Decline - both persist the
// choice as the `bm_cookie_consent` cookie (NOT localStorage) so the
// server-side analytics handler can read it on subsequent requests and
// skip the visitor cookie + DB write when the visitor declined.
//
// A single "OK" button would not do: GDPR / ePrivacy / CCPA all require
// a clear decline path and require that non-essential cookies aren't
// set until consent is given.
//
// The cookie has a 1-year MaxAge so the banner doesn't re-appear on
// every visit. `SameSite=Lax` and `Secure` (over HTTPS) lock it down
// to first-party use. We deliberately don't use localStorage for the
// consent record - only a cookie can be read server-side, and the
// server is the gate that actually prevents tracking when declined.
//
// By default NO link to a privacy policy. Visitor data lands in the
// app's own data.db and never leaves the app's own database, and the
// disclosure is the app's to write, so a "Learn more" link rooted at
// `/privacy` would either 404 (when the app has no such page) or send
// visitors to text that may not accurately describe the framework's
// tracking. An app that has a real disclosure links it with
// seo.privacy_url (analyticsNoticeCopy).
func AnalyticsCookieNotice(app *App) string {
	text, link := analyticsNoticeCopy(app)
	return `<style>@media print{#bm-cookie{display:none!important}}</style>
<div id="bm-cookie" role="region" aria-label="Cookie consent" tabindex="-1" style="display:none;position:fixed;bottom:12px;left:12px;z-index:99990;box-sizing:border-box;max-width:min(320px,calc(100vw - 24px));padding:10px 12px;flex-wrap:wrap;align-items:center;gap:8px;outline:none;border-radius:var(--bm-cookie-radius,10px);background:var(--bm-cookie-bg,#18181b);border:1px solid var(--bm-cookie-border,#27272a);box-shadow:0 8px 24px rgba(0,0,0,0.3);font-family:system-ui,sans-serif;font-size:var(--bm-cookie-font-size,12px);color:var(--bm-cookie-fg,#a1a1aa);line-height:1.5;">
  <div style="flex:1 1 170px;max-height:max(36px,calc(40vh - 62px));overflow:auto;">` + text + link + `</div>
  <div style="display:flex;flex:1 1 140px;gap:8px;">
    <button id="bm-cookie-accept" type="button" style="` + cookieButtonStyle + `">Accept</button>
    <button id="bm-cookie-decline" type="button" style="` + cookieButtonStyle + `">Decline</button>
  </div>
  <button id="bm-cookie-pill" type="button" aria-label="Cookies: accept or decline" style="display:none;min-width:80px;height:28px;padding:0 12px;border:0;border-radius:14px;background:transparent;color:var(--bm-cookie-button-fg,#e4e4e7);font:600 12px/1 system-ui,sans-serif;cursor:pointer;">Cookies</button>
</div>
<script>
(function(){
  // The choice lives in the bm_cookie_consent cookie ("accepted" or
  // "declined"). Page scripts read it with window.bmCookieConsent() and
  // hear changes as a bm:cookie-consent event on document (detail is the
  // choice), so a third-party script can wait for "accepted".
  // window.bmCookieSettings() shows the banner again to change the choice.
  function read(){
    var c = document.cookie.split('; ').find(function(c){ return c.startsWith('bm_cookie_consent='); });
    return c ? c.slice('bm_cookie_consent='.length) : '';
  }
  function tell(v){ try { document.dispatchEvent(new CustomEvent('bm:cookie-consent', { detail: v })); } catch(e) {} }
  function setConsent(v){
    // 1 year, SameSite=Lax. Secure flag set automatically when served over https.
    var maxAge = 365*24*3600;
    var secure = location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = 'bm_cookie_consent=' + v + '; Max-Age=' + maxAge + '; Path=/; SameSite=Lax' + secure;
    off();
    tell(v);
  }
` + overlayPlaceJS + `
  // state, one of:
  //   off       answered, a frame, or an automated browser: nothing drawn
  //   card      the banner, in a place that covers no control
  //   pill      no room for the card: a "Cookies" button that opens it
  //   waiting   no room at all: nothing drawn, tried again on each change
  //   reopened  asked for by the person: stays until answered or closed
  // Unanswered means no visitor cookie and no page row, so waiting is safe.
  var state = 'off';
  var root = document.getElementById('bm-cookie');
  var words = root.children[0], choices = root.children[1], pill = root.children[2];
  var M = 12;             // px from the edges
  var at = null;          // {x, y} while placed; null when the app's CSS places it
  var hover = false;      // the pointer rests on it
  var answer = '';        // the choice when it was drawn
  var from = null;        // focus goes back here when a reopened banner closes
  var stops = [], scrolled = 0, frame = 0, size = null;

  // Automated browsers (navigator.webdriver) get no banner, so it does not
  // cover the page under test, and a frame gets none beside its page's own.
  // Consent stays unset there, which already means no analytics;
  // bmCookieSettings() still shows it on demand.
  function wanted(){ return !read() && !navigator.webdriver && window.self === window.top; }
  function own(el){ return root.contains(el); }
  function pinned(){ return hover || root.contains(document.activeElement); }

  function draw(form){
    root.style.display = form ? 'flex' : 'none';
    words.style.display = form === 'card' ? 'block' : 'none';
    choices.style.display = form === 'card' ? 'flex' : 'none';
    pill.style.display = form === 'pill' ? 'block' : 'none';
    root.style.padding = form === 'pill' ? '0' : '10px 12px';
    if (!form) { hover = false; at = null; }
  }
  function put(x, y){
    var s = root.style;
    s.left = x + 'px'; s.top = y + 'px'; s.right = 'auto'; s.bottom = 'auto';
    at = { x: x, y: y };
  }
  // An app stylesheet that sets the position with !important keeps it: the
  // banner then does not move where it is put, or stretches between edges.
  function heldByPage(){
    put(0, 0);
    var w = root.offsetWidth, h = root.offsetHeight;
    put(10, 10);
    var cs = getComputedStyle(root);
    return cs.position !== 'fixed' || Math.abs(parseFloat(cs.left) - 10) > 1 || Math.abs(parseFloat(cs.top) - 10) > 1 ||
      Math.abs(root.offsetHeight - h) > 1 || (Math.abs(root.offsetWidth - w) > 1 && parseFloat(cs.right) > 1);
  }
  // The page's name and its menu stand at the top: a place there that touches
  // them hides more than a control.
  function heads(){
    var list = document.querySelectorAll('header,nav,h1,[role=banner],[role=navigation]'), boxes = [];
    for (var i = 0; i < list.length; i++) {
      var r = list[i].getBoundingClientRect();
      if (r.width > 1 && r.height > 1 && r.bottom > 0 && (r = bmShown(list[i], r))) boxes.push(r);
    }
    return function(x, y, w, h){
      return boxes.some(function(b){ return b.left < x + w + 8 && b.right > x - 8 && b.top < y + h + 8 && b.bottom > y - 8; });
    };
  }
  // place finds where the form now drawn covers no control: along the bottom
  // edge, corners and centre first, then just above a bar that stands there,
  // then along the top where neither the page's name nor its menu is.
  function place(meets){
    var a = bmArea(), w = root.offsetWidth, h = root.offsetHeight;
    if (w + 2*M > a.w + 1 || h + 2*M > a.h + 1) return false;
    var L = a.x + M, R = Math.max(L, a.x + a.w - w - M), T = a.y + M, B = Math.max(T, a.y + a.h - h - M);
    var spots = [[L, B], [R, B], [a.x + (a.w - w)/2, B]], x, up, i;
    for (x = L + 24; x < R; x += 24) spots.push([x, B]);
    for (up = 24; up <= 96 && B - up > T; up += 24) spots.push([L, B - up], [R, B - up]);
    var low = spots.length, onHead = heads();
    spots.push([R, T], [L, T]);
    for (x = L + 24; x < R; x += 24) spots.push([x, T]);
    for (i = 0; i < spots.length; i++) {
      if (i >= low && onHead(spots[i][0], T, w, h)) continue;
      if (!meets(spots[i][0], spots[i][1], w, h)) { put(spots[i][0], spots[i][1]); return true; }
    }
    return false;
  }
  // Keeps the banner on screen without looking for another place.
  function clamp(){
    if (!at) return;
    var a = bmArea(), w = root.offsetWidth, h = root.offsetHeight;
    put(Math.max(a.x, Math.min(at.x, a.x + a.w - w - M)), Math.max(a.y, Math.min(at.y, a.y + a.h - h - M)));
  }
  function covers(meets){ return !!at && meets(at.x, at.y, root.offsetWidth, root.offsetHeight); }

  function layout(resized){
    if (state === 'off' || !root.isConnected) return;
    // Under the pointer or with focus inside it never moves away or hides,
    // so a press on Accept cannot land elsewhere.
    if (state !== 'waiting' && pinned() && at) { if (resized) clamp(); return publish(); }
    if (state === 'reopened' && at && !resized) return;
    var meets = bmMeets(own);
    if (!resized && state === 'card' && at && !covers(meets)) { root.style.visibility = 'visible'; return publish(); }
    var was = at, form = state;
    draw('card');
    if (heldByPage()) {
      var s = root.style;
      s.left = M + 'px'; s.top = 'auto'; s.right = 'auto'; s.bottom = M + 'px';
      at = null;
      if (state !== 'reopened') state = 'card';
    } else if (state === 'reopened') {
      if (!place(meets)) {
        var a = bmArea();
        at = { x: a.x + (a.w - root.offsetWidth)/2, y: a.y + a.h - root.offsetHeight - M };
        clamp();
      }
    } else if (place(meets)) {
      state = 'card';
    } else {
      draw('pill');
      state = 'pill';
      if (form === 'pill' && was && !resized && !meets(was.x, was.y, root.offsetWidth, root.offsetHeight)) put(was.x, was.y);
      else if (!place(meets)) { draw(''); state = 'waiting'; }
    }
    root.style.visibility = 'visible';
    publish();
  }
  // --bm-cookie-height on <html> is what the page's own content can leave
  // free at the bottom.
  function publish(){
    var r = root.getBoundingClientRect(), a = bmArea(), html = document.documentElement.style, edge = a.y + a.h;
    if (r.height > 0 && edge - r.bottom < 2*M) html.setProperty('--bm-cookie-height', Math.ceil(edge - r.top) + 'px');
    else html.removeProperty('--bm-cookie-height');
  }

  function onFrame(){
    if (!frame) frame = requestAnimationFrame(function(){
      frame = 0;
      if (state === 'off') return;
      if (scrolled) { if ((state === 'card' || state === 'pill') && !pinned() && covers(bmMeets(own))) root.style.visibility = 'hidden'; }
      else layout(false);
    });
  }
  function onScroll(e){
    if (root.contains(e.target)) return;
    clearTimeout(scrolled);
    scrolled = setTimeout(function(){ scrolled = 0; layout(false); }, 150);
    onFrame();
  }
  function onFocus(e){ if (!root.contains(e.target)) onFrame(); }
  function onLeave(){ hover = false; onFrame(); }
  function onEnter(){ hover = true; }
  function onAnswer(){
    var now = read();
    if (document.visibilityState === 'visible' && now && now !== answer) { off(); tell(now); }
  }
  function onKey(e){ if (state === 'reopened' && e.key === 'Escape') close(); }
  function onPress(e){ if (state === 'reopened' && !root.contains(e.target)) close(); }

  function on(target, type, fn, how){
    target.addEventListener(type, fn, how);
    stops.push(function(){ target.removeEventListener(type, fn, how); });
  }
  function start(){
    if (stops.length) return;
    answer = read();
    stops.push(bmWatch(root, layout));
    on(document, 'scroll', onScroll, { capture: true, passive: true });
    on(document, 'focusin', onFocus);
    on(document, 'visibilitychange', onAnswer);
    on(window, 'pageshow', onAnswer);
    on(document, 'keydown', onKey);
    on(document, 'pointerdown', onPress, true);
    on(root, 'pointerenter', onEnter);
    on(root, 'pointerleave', onLeave);
    on(root, 'focusout', onFrame);
    if (window.ResizeObserver) {
      size = new ResizeObserver(function(){ if (state !== 'off') { if (at) clamp(); publish(); } });
      size.observe(root);
      stops.push(function(){ size.disconnect(); });
    }
  }
  function off(){
    state = 'off';
    while (stops.length) stops.pop()();
    clearTimeout(scrolled); cancelAnimationFrame(frame); scrolled = 0; frame = 0;
    var inside = root.contains(document.activeElement);
    draw('');
    publish();
    if (inside && from && from.isConnected) from.focus({ preventScroll: true });
    from = null;
  }
  function open(){
    if (!root.isConnected) document.body.appendChild(root);
    if (state !== 'reopened') from = root.contains(document.activeElement) ? null : document.activeElement;
    start();
    state = 'reopened'; at = null; hover = false;
    if (root.contains(document.activeElement)) document.activeElement.blur();
    layout(true);
    root.focus({ preventScroll: true });
  }
  function close(){
    var lost = root.contains(document.activeElement) && !from;
    off();
    if (wanted()) show();
    if (lost && state === 'pill') pill.focus({ preventScroll: true });
  }
  function show(){ start(); state = 'waiting'; layout(true); }

  window.bmCookieConsent = read;
  window.bmCookieSettings = open;
  pill.onclick = open;
  document.getElementById('bm-cookie-accept').onclick = function(){ setConsent('accepted'); };
  document.getElementById('bm-cookie-decline').onclick = function(){ setConsent('declined'); };
  // A choice stored as localStorage.bm_cookie_ok, which the server can't
  // read, is carried forward as an explicit accept and the key is removed.
  if (wanted()) {
    var stored = false;
    try { stored = localStorage.getItem('bm_cookie_ok') === '1'; if (stored) localStorage.removeItem('bm_cookie_ok'); } catch(e) { /* storage may be blocked */ }
    if (stored) setConsent('accepted');
    else show();
  }
})();
</script>`
}

// cookieButtonStyle is shared by Accept and Decline: neither choice is drawn
// smaller or weaker than the other.
const cookieButtonStyle = `flex:1 1 0;min-width:64px;min-height:30px;padding:4px 12px;border-radius:6px;border:1px solid #52525b;background:var(--bm-cookie-button-bg,#27272a);color:var(--bm-cookie-button-fg,#e4e4e7);font-size:11px;font-weight:600;cursor:pointer;font-family:inherit;`

// analyticsDefaultNotice is what the banner says unless the app sets
// seo.cookie_notice. It describes only the framework's own analytics: a
// visitor cookie and page-view events, recorded after Accept. It does not
// promise anonymity (a signed-in visitor's account id is recorded) or the
// absence of trackers an app adds itself.
const analyticsDefaultNotice = "We use a cookie to measure how this site is used. Nothing is recorded unless you accept."

// analyticsNoticeCopy returns the banner's escaped text and optional privacy
// link from app.yaml seo.cookie_notice and seo.privacy_url. An app that adds
// its own trackers (analytics, ads) must name them in cookie_notice. The link
// accepts a same-origin path or an https URL only.
func analyticsNoticeCopy(app *App) (text, link string) {
	text = html.EscapeString(analyticsDefaultNotice)
	design := app.designConfig()
	if design == nil {
		return text, ""
	}
	if custom := strings.TrimSpace(design.SEO["cookie_notice"]); custom != "" {
		text = html.EscapeString(custom)
	}
	if u := strings.TrimSpace(design.SEO["privacy_url"]); analyticsNoticeLinkOK(u) {
		link = ` <a href="` + html.EscapeString(u) + `" style="color:inherit;text-decoration:underline;">Privacy policy</a>`
	}
	return text, link
}

func analyticsNoticeLinkOK(u string) bool {
	if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") && !strings.ContainsAny(u, "\\ \t\n") {
		return true
	}
	parsed, err := url.Parse(u)
	return err == nil && parsed.Scheme == "https" && parsed.Host != ""
}

// cookieConsentGiven returns true when the visitor has explicitly
// accepted analytics cookies via the banner. Used by the analytics
// beacon handler to decide whether to set the visitor cookie and
// persist a tracking row. Absence of the cookie (first-time visitor
// who hasn't clicked yet) counts as NOT given - track nothing until
// explicit opt-in.
func cookieConsentGiven(r *http.Request) bool {
	c, err := r.Cookie("bm_cookie_consent")
	if err != nil {
		return false
	}
	return c.Value == "accepted"
}
