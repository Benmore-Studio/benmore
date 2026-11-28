//go:build !cli

package main

// Request budget of the platform's browser runner.
//
// Every journey of `benmore verify`, browser_check, browser_batch and
// qa_inventory is loaded by one headless browser on the platform host, so a
// whole QA run arrives at an instance from one address, signed in as one or
// two test users. Charged like any client it spends a person's budget
// (wrapMiddleware: 300 a minute per signed-in user or per address) partway
// through and the rest of the run is refused.
//
// The runner is therefore charged to a bucket of its own: ONE shared bucket
// per app with a fixed larger budget. It is a different bucket, never an
// exemption. A request is the runner's only when it carries a token the
// router minted for THIS instance (browser_runner_cookie.go):
//
//   - HMAC-SHA256 under a purpose key derived from this instance's server
//     secret, so it never verifies as any other token signed with that secret
//     and a token for another instance (another tenant, or the same app's
//     other environment) never verifies here;
//   - audience-bound to app.Dir, which separates the apps of a process that
//     serves several under one secret;
//   - expiry at most browserRunnerTokenTTL ahead;
//   - read from the __Host- cookie alone (browserRunnerCookieName): never a
//     header or a query parameter, which page script could send and which a
//     page's own requests would carry to other origins.
//
// The token changes which bucket a request is charged to and nothing else. It
// is no credential: no session, no CSRF exemption, no scope, and no other
// limiter (sign-in lockout, a flow's rate_limit, NDJSON ingest, the router's
// front door) reads it. A token that does not verify is ignored and the
// request is charged as it would have been without one, with the same
// answer, so presenting tokens tells a caller nothing about them.
//
// What holding a token is worth: it is good at its instance for its five
// minutes wherever it is presented from, and the instance's own process
// receives the cookie and holds the secret that mints one. All it buys there
// is a budget the app's editors can already set with RATE_LIMIT_PER_MIN.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// browserRunnerCookieName carries the token. The __Host- prefix makes a
	// browser keep it host-only, Secure and on Path=/, so it reaches the
	// instance's own HTTPS origin and no sibling subdomain.
	browserRunnerCookieName = "__Host-benmore_runner"

	// browserRunnerTokenTTL bounds a token's life. One browser call lasts at
	// most 90 seconds (the batch budget and the single-run CDP budget); five
	// minutes matches the delegated session a run signs in with.
	browserRunnerTokenTTL = 5 * time.Minute

	// browserRunnerRateLimit is the runner's budget per app per minute: the
	// budget local dev mode gives every client.
	browserRunnerRateLimit = 2000

	// browserRunnerBucket is the one key the runner's limiter is charged on.
	browserRunnerBucket = "browser-runner"

	browserRunnerTokenTag = "runner"

	// browserRunnerTokenMaxLen bounds the work spent on a cookie that is not
	// a token: the payload is a tag, a timestamp and a directory path.
	browserRunnerTokenMaxLen = 8192
)

// browserRunnerBudget is the runner bucket's budget for an app whose general
// budget is configured (RATE_LIMIT_PER_MIN, or the default): the larger of
// the two, so an app that raised its own budget past 2000 never gives the
// runner less than any other client. A configured budget of 0 or less
// switches limiting off for the app and no runner bucket exists.
func browserRunnerBudget(configured int) int {
	if configured > browserRunnerRateLimit {
		return configured
	}
	return browserRunnerRateLimit
}

// browserRunnerTokenKey derives the token's purpose key from a server secret.
func browserRunnerTokenKey(secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("benmore-browser-runner-v1"))
	return mac.Sum(nil)
}

// mintBrowserRunnerToken signs "runner.<exp_unix>.<appDir>" with the target
// instance's server secret. appDir may contain '.', so it is the last field.
// The router is the only hosted caller (browser_runner_cookie.go).
func mintBrowserRunnerToken(appDir string, exp time.Time, secret string) string {
	payload := fmt.Sprintf("%s.%d.%s", browserRunnerTokenTag, exp.Unix(), appDir)
	mac := hmac.New(sha256.New, browserRunnerTokenKey(secret))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyBrowserRunnerToken checks, in order: the MAC (constant time), the
// tag, expiry, the TTL ceiling and the audience, so nothing in the payload is
// read before the payload is proven authentic.
func verifyBrowserRunnerToken(app *App, secret, token string, now time.Time) bool {
	if app == nil || app.Dir == "" || len(secret) < routerSigMinSecret || token == "" || len(token) > browserRunnerTokenMaxLen {
		return false
	}
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return false
	}
	// Strict: one token has one spelling (no stray trailing bits).
	enc := base64.RawURLEncoding.Strict()
	payload, err := enc.DecodeString(parts[0])
	if err != nil {
		return false
	}
	sig, err := enc.DecodeString(parts[1])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, browserRunnerTokenKey(secret))
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}
	fields := strings.SplitN(string(payload), ".", 3)
	if len(fields) != 3 || fields[0] != browserRunnerTokenTag {
		return false
	}
	unix, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return false
	}
	exp := time.Unix(unix, 0)
	if !now.Before(exp) || exp.Sub(now) > browserRunnerTokenTTL {
		return false
	}
	return fields[2] == app.Dir
}

// browserRunnerRequest reports whether r is a request of the platform's
// browser runner for this app: it carries a valid token in the runner cookie.
// Only the first cookie of that name is read, so a request cannot buy many
// MAC checks with one header.
func browserRunnerRequest(app *App, r *http.Request) bool {
	if app == nil {
		return false
	}
	c, err := r.Cookie(browserRunnerCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return verifyBrowserRunnerToken(app, serverSecret, c.Value, time.Now())
}
