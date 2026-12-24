//go:build !cli

package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// realtimeMaxVisitors bounds the in-memory visitor map, so a flood of
// distinct keys (one per spoofed credential / source IP) cannot grow it
// without limit and exhaust memory before the 5-minute cleanup runs.
// When the cap is reached we evict a batch of entries, stalest first
// (evictStalestLocked), so the map can never exceed this size. Sized
// generously so legitimate per-IP traffic on a busy single instance
// never trips it.
const realtimeMaxVisitors = 50000

// RateLimiter implements a simple per-IP token bucket rate limiter.
// In single-instance mode, uses in-memory tracking (fast, zero overhead).
// In cluster mode (BENMORE_CLUSTER=true), uses SQLite for cross-instance consistency.
type RateLimiter struct {
	mu       sync.Mutex
	visitors map[string]*visitor
	rate     int           // requests per window
	window   time.Duration // time window
	// Shared mode fields (cluster)
	db *sql.DB // non-nil = shared mode via SQLite
}

type visitor struct {
	tokens    int
	lastReset time.Time
	// denied is set by the first refusal in the current window, so a caller
	// can log a bucket running dry once per window instead of once per request.
	denied bool
}

// NewRateLimiter creates a process-lifetime in-memory rate limiter (the
// cleanup goroutine never exits). Use for package-level limiters that live
// as long as the process. For a limiter re-created on every hot reload
// (inside buildAppMux / wrapMiddleware / a Register* func) use
// NewRateLimiterStoppable(..., app.Stop) so cleanup is reclaimed on reload
// instead of leaking a goroutine + visitor map per push.
func NewRateLimiter(rate int, window time.Duration) *RateLimiter {
	return newRateLimiter(rate, window, nil)
}

// NewRateLimiterStoppable is NewRateLimiter whose cleanup goroutine exits
// when stop is closed. Pass app.Stop for per-app/per-reload limiters.
func NewRateLimiterStoppable(rate int, window time.Duration, stop <-chan struct{}) *RateLimiter {
	return newRateLimiter(rate, window, stop)
}

func newRateLimiter(rate int, window time.Duration, stop <-chan struct{}) *RateLimiter {
	rl := &RateLimiter{
		visitors: make(map[string]*visitor),
		rate:     rate,
		window:   window,
	}
	// Cleanup stale entries every 5 minutes. A nil stop channel blocks
	// forever in the select - exactly the process-lifetime case.
	safeLoop("rateLimit.cleanup", stop, func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				rl.cleanup()
			}
		}
	})
	return rl
}

// NewSharedRateLimiter creates a SQLite-backed rate limiter for cluster mode.
// Uses the _benmore_rate_limits table for cross-instance consistency. `stop`
// (typically app.Stop) reclaims the cleanup goroutine on hot reload - without
// it, a limiter created on each reload would leave one cleanup goroutine
// behind per reload. Pass nil for a process-lifetime limiter.
func NewSharedRateLimiter(db *sql.DB, rate int, window time.Duration, stop <-chan struct{}) *RateLimiter {
	EnsureRateLimitsTable(db)
	rl := &RateLimiter{
		visitors: make(map[string]*visitor),
		rate:     rate,
		window:   window,
		db:       db,
	}
	// Cleanup stale entries every 5 minutes, until stop is closed.
	safeLoop("rateLimit.cleanup2", stop, func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				rl.cleanupShared()
			}
		}
	})
	return rl
}

// EnsureRateLimitsTable creates the shared rate limits table for cluster mode.
func EnsureRateLimitsTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_rate_limits (
		key TEXT PRIMARY KEY,
		count INTEGER NOT NULL DEFAULT 0,
		window_start DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`)
}

// Allow checks if a request from this key should be allowed.
func (rl *RateLimiter) Allow(key string) bool {
	ok, _, _ := rl.Check(key)
	return ok
}

// Check is Allow plus what a refusal needs: how long until this key's window
// resets (for a Retry-After header) and whether this is the first refusal in
// the window (to log a bucket running dry once, not once per request). Both
// are zero values when the request is allowed. Counting is identical to Allow.
func (rl *RateLimiter) Check(key string) (allowed bool, retryAfter time.Duration, firstDenial bool) {
	if rl.db != nil {
		return rl.checkShared(key)
	}
	return rl.checkLocal(key)
}

// checkLocal is the fast in-memory path for single-instance mode.
func (rl *RateLimiter) checkLocal(key string) (bool, time.Duration, bool) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	v, exists := rl.visitors[key]
	if !exists || time.Since(v.lastReset) > rl.window {
		// Bound the visitor map. Before inserting a brand-new key,
		// enforce the size cap by evicting the stalest entry. Invariant:
		// len(rl.visitors) never exceeds realtimeMaxVisitors, so a flood
		// of distinct keys cannot drive unbounded memory growth between
		// cleanup ticks.
		if !exists && len(rl.visitors) >= realtimeMaxVisitors {
			rl.evictStalestLocked()
		}
		rl.visitors[key] = &visitor{tokens: rl.rate - 1, lastReset: time.Now()}
		return true, 0, false
	}

	if v.tokens <= 0 {
		first := !v.denied
		v.denied = true
		return false, rl.window - time.Since(v.lastReset), first
	}

	v.tokens--
	return true, 0, false
}

// checkShared uses SQLite for cross-instance rate limiting.
// Atomic: uses INSERT OR REPLACE with window check in a single transaction.
func (rl *RateLimiter) checkShared(key string) (bool, time.Duration, bool) {
	windowSec := int(rl.window.Seconds())

	// Atomic check-and-increment using SQLite's UPSERT.
	// If the window has expired, reset the counter. Otherwise, increment.
	result, err := rl.db.Exec(`
		INSERT INTO _benmore_rate_limits (key, count, window_start)
		VALUES (?, 1, datetime('now'))
		ON CONFLICT(key) DO UPDATE SET
			count = CASE
				WHEN (julianday('now') - julianday(window_start)) * 86400 > ?
				THEN 1
				ELSE count + 1
			END,
			window_start = CASE
				WHEN (julianday('now') - julianday(window_start)) * 86400 > ?
				THEN datetime('now')
				ELSE window_start
			END
	`, key, windowSec, windowSec)
	if err != nil {
		// A store error allows the request.
		return true, 0, false
	}

	// Check if the request was allowed by reading the current count
	_ = result
	var count int
	var elapsed float64
	err = rl.db.QueryRow(
		"SELECT count, (julianday('now') - julianday(window_start)) * 86400 FROM _benmore_rate_limits WHERE key = ?", key,
	).Scan(&count, &elapsed)
	if err != nil {
		return true, 0, false // a store error allows the request
	}
	if count <= rl.rate {
		return true, 0, false
	}
	// Every request increments the shared counter, so rate+1 is the first
	// refusal of the window.
	return false, rl.window - time.Duration(elapsed*float64(time.Second)), count == rl.rate+1
}

// setRetryAfter writes a Retry-After header in whole seconds, rounded up and
// never below 1, so a client that waits exactly that long lands in a fresh
// window rather than one more refusal.
func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(d)))
}

// retryAfterSeconds is a wait in whole seconds, never 0.
func retryAfterSeconds(d time.Duration) int {
	return max(1, int(math.Ceil(d.Seconds())))
}

// requestLimit names the limiter behind a 429 in its `limit`, so a client can
// tell which budget it ran through.
type requestLimit string

const (
	limitRequests requestLimit = "requests"
	limitSignIn   requestLimit = "sign_in"
	limitFlow     requestLimit = "flow"
	limitIngest   requestLimit = "ingest"
	limitLocks    requestLimit = "locks"
)

// httpRateLimited answers 429 with Retry-After and rateLimitedBody.
func httpRateLimited(w http.ResponseWriter, limit requestLimit, text, what string, retry time.Duration, name string) {
	writeRateLimited(w, retry, rateLimitedBody(limit, text, what, retry, name))
}

// rateLimitedBody is the JSON of every 429: error is the route's own text,
// message says what ran out and for how long, limit and retry_after say the
// same to a program. name is the refusal's entry in refusal_docs.go.
func rateLimitedBody(limit requestLimit, text, what string, retry time.Duration, name string) map[string]any {
	return withRefusalDocs(map[string]any{
		"error":       text,
		"message":     rateLimitSentence(what, retry),
		"limit":       limit,
		"retry_after": retryAfterSeconds(retry),
	}, name)
}

func writeRateLimited(w http.ResponseWriter, retry time.Duration, body map[string]any) {
	setRetryAfter(w, retry)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	httpJSON(w, http.StatusTooManyRequests, body)
}

func rateLimitSentence(what string, retry time.Duration) string {
	secs := retryAfterSeconds(retry)
	unit := "seconds"
	if secs == 1 {
		unit = "second"
	}
	return fmt.Sprintf("Too many %s. Try again in %d %s.", what, secs, unit)
}

// rateLimitedMessage is the refusal text of the request limiters in front of
// an app: the app-wide limiter, the router's front door and NDJSON ingest.
const rateLimitedMessage = "Rate limit exceeded. Try again later."

// refuseRateLimited answers 429 with Retry-After. Under /api/ the body is the
// JSON error envelope (the path test serverErrorStatus and notFoundHandler
// use): as text/plain, a client's res.json() would throw on the one answer
// it most needs to read. Any other path (a page, a form post) gets the text
// a browser shows as it is.
func refuseRateLimited(w http.ResponseWriter, r *http.Request, retry time.Duration) {
	if r != nil && r.URL != nil && strings.HasPrefix(r.URL.Path, "/api/") {
		httpRateLimited(w, limitRequests, rateLimitedMessage, "requests", retry, refusalRateLimit)
		return
	}
	setRetryAfter(w, retry)
	http.Error(w, rateLimitedMessage, http.StatusTooManyRequests)
}

func (rl *RateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := time.Now().Add(-2 * rl.window)
	for ip, v := range rl.visitors {
		if v.lastReset.Before(cutoff) {
			delete(rl.visitors, ip)
		}
	}
}

// evictStalestLocked frees headroom when the visitor map hits
// realtimeMaxVisitors, which a healthy instance never reaches. Caller MUST
// hold rl.mu. It evicts a BATCH (~10%) per call rather than a single stalest
// entry, so it does not run a full O(n) scan on EVERY insert during a
// distinct-key flood - which would turn the memory-DoS defense into a
// CPU/lock-contention DoS (the scan runs under rl.mu, serializing all Allow
// callers). Batching amortizes the scan to ~O(1) per insert: one pass frees
// room for the next ~N/10 inserts.
func (rl *RateLimiter) evictStalestLocked() {
	target := len(rl.visitors)/10 + 1 // free ~10% so the next ~N/10 inserts skip this
	cutoff := time.Now().Add(-rl.window)
	removed := 0
	// First pass: drop genuinely stale entries (expired windows = real garbage).
	for k, v := range rl.visitors {
		if v.lastReset.Before(cutoff) {
			delete(rl.visitors, k)
			removed++
		}
	}
	// If stale entries didn't free enough (e.g. a burst of all-fresh keys),
	// drop arbitrary entries until the target is met. Map iteration order is
	// randomized, so this is an unbiased sample - fine for flood garbage.
	for k := range rl.visitors {
		if removed >= target {
			break
		}
		delete(rl.visitors, k)
		removed++
	}
}

func (rl *RateLimiter) cleanupShared() {
	if rl.db == nil {
		return
	}
	windowSec := int(rl.window.Seconds()) * 2
	rl.db.Exec(
		"DELETE FROM _benmore_rate_limits WHERE (julianday('now') - julianday(window_start)) * 86400 > ?",
		windowSec,
	)
}

// RateLimitMiddleware wraps an HTTP handler with a per-client-address budget.
// For a front door with no single app (benmore host); an app's own chain uses
// appRateLimitMiddleware.
func RateLimitMiddleware(rl *RateLimiter, next http.Handler) http.Handler {
	return appRateLimitMiddleware(nil, rl, nil, next)
}

// appRateLimitMiddleware charges each non-static request to the signed-in
// account when the request presents a credential the app validates, and to
// the client address otherwise. Everyone behind one office NAT shares an
// address, so keying signed-in users on it would cap a whole office at one
// user's budget. The limiter is per app, so the account key needs no app name.
//
// runner, when not nil, is the app's browser-runner limiter
// (ratelimit_runner.go): a request carrying the router's runner token for
// this app is charged to its one shared bucket there instead, and to nothing
// in rl. It is still a budget: past it the runner is refused like anyone.
func appRateLimitMiddleware(app *App, rl, runner *RateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Don't count static asset / internal-library serving against the
		// rate limit. A single page load fires 10-30 of these (the compiled
		// JS bundle, styles.css, /_internal/bm.js, fonts, images, favicon),
		// so counting them would make normal click-through browsing trip
		// the API limit within a few page navigations. isStaticPath covers
		// /static/, /_internal/, /uploads/ + common asset extensions (the
		// same filter the request log uses).
		//
		// A browser error report is not counted either: a page that fails
		// in a loop would spend the visitor's budget for the app itself.
		// Its route has a budget of its own, charged before the body is
		// read (clientErrorBeaconLimiter).
		if isStaticPath(r.URL.Path) || (r.Method == http.MethodPost && r.URL.Path == "/api/_errors") {
			next.ServeHTTP(w, r)
			return
		}
		limiter, key := rl, ""
		if runner != nil && browserRunnerRequest(app, r) {
			limiter, key = runner, browserRunnerBucket
		} else {
			key = appRateLimitKey(app, r)
		}
		if ok, retry, _ := limiter.Check(key); !ok {
			refuseRateLimited(w, r, retry)
			return
		}
		if p := r.URL.Path; p == "/api/_upload" || p == "/api/_files" {
			r = r.WithContext(context.WithValue(r.Context(), requestBudgetKey{}, func() bool {
				ok, _, _ := limiter.Check(key)
				return ok
			}))
		}
		next.ServeHTTP(w, r)
	})
}

type requestBudgetKey struct{}

// chargeRequestBudget charges an upload request's client one more request in
// the bucket appRateLimitMiddleware charged for it, and reports whether the
// budget allowed it: an upload of several files costs what as many requests
// would. With rate limiting off it allows everything.
func chargeRequestBudget(r *http.Request) bool {
	charge, ok := r.Context().Value(requestBudgetKey{}).(func() bool)
	return !ok || charge()
}

// appRateLimitKey is the bucket a request is charged to.
//
// NEVER key on the raw, attacker-supplied bearer/session value: a
// random token per request would mint a fresh bucket each time. Only a
// credential getSession resolves to a live account earns an account bucket
// ("user:<id>"); a forged or expired one costs a session lookup and is
// charged to its address like any anonymous request. getSession answers the
// later gates and the handler from the per-request session cache, so a real
// session is resolved once per request.
//
// The address key is the HOST only, never ip:PORT (a reconnecting client
// would get a fresh bucket per connection), resolved from trusted peers only
// (client_ip.go), never a raw forwarded header.
//
// Nothing is checked before the lookup. A presented credential is resolved
// with one session read (indexed, on the read pool) and, when it names no
// live account, the request is charged to its address. Only the lookup can
// tell a live credential from another value: a session credential is
// whatever string a _benmore_sessions row was stored for (a row with an id
// of another shape is accepted and rekeyed, auth_session_keys.go), so its
// length and alphabet decide nothing. The address budget is not consulted
// first either: a signed-in user is never refused for what others at their
// address did (TestAppRateLimitKeyIsTheAccountOnlyForALiveCredential). A
// value in stored form needs no read and gets none (presentedSessionKey).
func appRateLimitKey(app *App, r *http.Request) string {
	if app != nil && app.DB != nil && requestSessionCredential(r) != "\x00" {
		if s := getSession(app, r); s != nil && s.UserID > 0 {
			return "user:" + strconv.FormatInt(s.UserID, 10)
		}
	}
	return "ip:" + rateLimitClientHost(r)
}

// SharedAuthRateLimiter creates a SQLite-backed auth rate limiter for cluster mode.
// nil stop = process-lifetime cleanup (callers that live for the whole process).
func SharedAuthRateLimiter(db *sql.DB) *RateLimiter {
	return NewSharedRateLimiter(db, 5, time.Minute, nil)
}

// rateLimitClientHost returns the host to key per-client limits on: the
// client address resolved from trusted peers only (client_ip.go). Behind a
// proxy the RemoteAddr is the proxy's, which would otherwise pool every
// visitor of an app into one bucket.
func rateLimitClientHost(r *http.Request) string {
	return clientIP(r)
}
