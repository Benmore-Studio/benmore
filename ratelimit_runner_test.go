//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The platform's browser runner loads an instance like any visitor, so a QA
// run of a couple of dozen journeys spent a person's request budget (300 a
// minute per signed-in user or per address) and the rest of the run was
// refused. A request that carries the router's runner token for THIS app is
// charged to one shared runner bucket instead. These tests send real requests
// through the chain a served app runs (wrapMiddleware).

const runnerTestAddr = "198.51.100.9:1111"

// runnerReq describes one request of a test.
type runnerReq struct {
	path   string // default /api/ping
	method string // default GET
	addr   string // default runnerTestAddr
	cookie string // value of the runner cookie
	bearer string // session token
	header [2]string
	other  *http.Cookie // any other cookie
}

func runnerTestApp(t *testing.T, perMin string) (*App, http.Handler) {
	t.Helper()
	app := newGateApp(t)
	if perMin != "" {
		SetAppEnv(app.Dir, "RATE_LIMIT_PER_MIN", perMin)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, r *http.Request) { httpJSON(w, http.StatusOK, map[string]any{"ok": true}) })
	mux.HandleFunc("GET /api/whoami", func(w http.ResponseWriter, r *http.Request) {
		s := getSession(app, r)
		if s == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		httpJSON(w, http.StatusOK, map[string]any{"user_id": s.UserID})
	})
	mux.HandleFunc("POST /api/change", func(w http.ResponseWriter, r *http.Request) {
		if !validateCSRF(r) {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "csrf"})
			return
		}
		httpJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /static/app.js", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("//")) })
	return app, wrapMiddleware(mux, app, false)
}

func runnerSend(h http.Handler, q runnerReq) *httptest.ResponseRecorder {
	if q.path == "" {
		q.path = "/api/ping"
	}
	if q.method == "" {
		q.method = "GET"
	}
	if q.addr == "" {
		q.addr = runnerTestAddr
	}
	req := httptest.NewRequest(q.method, "https://app.example.com"+q.path, nil)
	req.RemoteAddr = q.addr
	if q.cookie != "" {
		req.AddCookie(&http.Cookie{Name: browserRunnerCookieName, Value: q.cookie})
	}
	if q.other != nil {
		req.AddCookie(q.other)
	}
	if q.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+q.bearer)
	}
	if q.header[0] != "" {
		req.Header.Set(q.header[0], q.header[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// runnerServed sends n identical requests and returns how many were served
// (200) before the first refusal, failing on any other status.
func runnerServed(t *testing.T, h http.Handler, q runnerReq, n int) int {
	t.Helper()
	for i := 0; i < n; i++ {
		switch c := runnerSend(h, q).Code; c {
		case http.StatusOK:
		case http.StatusTooManyRequests:
			return i
		default:
			t.Fatalf("request %d: status %d, want 200 or 429", i+1, c)
		}
	}
	return n
}

func validRunnerToken(app *App) string {
	return mintBrowserRunnerToken(app.Dir, time.Now().Add(browserRunnerTokenTTL), serverSecret)
}

// otherRunnerSecret is a server secret this process does not hold, joined at
// run time.
func otherRunnerSecret() string { return strings.Repeat("ab", 16) + generateToken(16) }

func TestRunnerBudget_WithoutTheTokenAnAddressHasTheDefaultBudget(t *testing.T) {
	_, h := runnerTestApp(t, "")
	if got := runnerServed(t, h, runnerReq{}, 320); got != 300 {
		t.Fatalf("an address without the runner token was served %d requests, want 300", got)
	}
}

func TestRunnerBudget_ValidTokenIsChargedToTheRunnerBucket(t *testing.T) {
	app, h := runnerTestApp(t, "")
	tok := validRunnerToken(app)
	if got := runnerServed(t, h, runnerReq{cookie: tok}, browserRunnerRateLimit); got != browserRunnerRateLimit {
		t.Fatalf("the runner was served %d requests, want %d", got, browserRunnerRateLimit)
	}
	// It is a budget, not an exemption: request 2001 is refused like anyone's.
	rec := runnerSend(h, runnerReq{cookie: tok})
	wantJSONRefusal(t, "runner request past its budget", rec, http.StatusTooManyRequests, rateLimitedText)
	wantRetryAfter(t, "runner request past its budget", rec, 60)
	// The bucket is shared by every runner request to the app: another
	// address, another fresh token and a signed-in journey all draw on it.
	_, alice := gateUser(t, app, "alice@example.com")
	for name, q := range map[string]runnerReq{
		"another address": {cookie: tok, addr: "203.0.113.50:2222"},
		"a second token":  {cookie: mintBrowserRunnerToken(app.Dir, time.Now().Add(time.Minute), serverSecret)},
		"signed in":       {cookie: tok, bearer: alice},
	} {
		if c := runnerSend(h, q).Code; c != http.StatusTooManyRequests {
			t.Errorf("%s after the runner bucket ran dry: %d, want 429", name, c)
		}
	}
	// Static assets never count, for the runner as for anyone.
	if c := runnerSend(h, runnerReq{cookie: tok, path: "/static/app.js"}).Code; c != http.StatusOK {
		t.Errorf("static asset after the runner bucket ran dry: %d, want 200", c)
	}
}

// The runner's traffic spends nothing of the address or account budgets, and
// theirs spends nothing of the runner's.
func TestRunnerBudget_BucketsAreSeparate(t *testing.T) {
	app, h := runnerTestApp(t, "2")
	tok := validRunnerToken(app)
	_, alice := gateUser(t, app, "alice@example.com")

	// The runner sends far more than the address budget of 2.
	if got := runnerServed(t, h, runnerReq{cookie: tok}, 50); got != 50 {
		t.Fatalf("runner requests served: %d of 50", got)
	}
	// Signed-in runner requests are the runner's too, not the account's.
	if got := runnerServed(t, h, runnerReq{cookie: tok, bearer: alice}, 50); got != 50 {
		t.Fatalf("signed-in runner requests served: %d of 50", got)
	}
	// The address and the account still have their whole budget of 2 ...
	if got := runnerServed(t, h, runnerReq{}, 5); got != 2 {
		t.Fatalf("the address was served %d requests after runner traffic, want its whole budget of 2", got)
	}
	if got := runnerServed(t, h, runnerReq{bearer: alice}, 5); got != 2 {
		t.Fatalf("the account was served %d requests after runner traffic, want its whole budget of 2", got)
	}
	// ... and running them dry does not refuse the runner.
	if c := runnerSend(h, runnerReq{cookie: tok}).Code; c != http.StatusOK {
		t.Fatalf("runner request after the address and account ran dry: %d, want 200", c)
	}
	if c := runnerSend(h, runnerReq{cookie: tok, bearer: alice}).Code; c != http.StatusOK {
		t.Fatalf("signed-in runner request after the account ran dry: %d, want 200", c)
	}
}

// A token that does not verify here is ignored: the request is charged to its
// address exactly as without one. So is a valid token presented anywhere but
// the runner cookie.
func TestRunnerBudget_OtherTokensGetTheNormalBudget(t *testing.T) {
	app, _ := runnerTestApp(t, "2")
	now := time.Now()
	valid := validRunnerToken(app)
	payload, sig, _ := strings.Cut(valid, ".")
	// flip changes the first character, which always changes decoded bits
	// (the last character of unpadded base64 also carries unused ones).
	flip := func(s string) string {
		repl := byte('A')
		if s[0] == 'A' {
			repl = 'B'
		}
		return string(repl) + s[1:]
	}
	typesToken := mintTypesTokenWithSecret(app.Dir, now.Add(time.Minute), serverSecret)
	cases := map[string]runnerReq{
		"another app's secret":         {cookie: mintBrowserRunnerToken(app.Dir, now.Add(time.Minute), otherRunnerSecret())},
		"another app's directory":      {cookie: mintBrowserRunnerToken(app.Dir+"-dev", now.Add(time.Minute), serverSecret)},
		"a parent directory":           {cookie: mintBrowserRunnerToken(filepath.Dir(app.Dir), now.Add(time.Minute), serverSecret)},
		"expired":                      {cookie: mintBrowserRunnerToken(app.Dir, now.Add(-time.Second), serverSecret)},
		"expiry beyond the ceiling":    {cookie: mintBrowserRunnerToken(app.Dir, now.Add(browserRunnerTokenTTL+time.Minute), serverSecret)},
		"tampered payload":             {cookie: flip(payload) + "." + sig},
		"tampered signature":           {cookie: payload + "." + flip(sig)},
		"payload without a signature":  {cookie: payload},
		"empty signature":              {cookie: payload + "."},
		"not a token":                  {cookie: "1"},
		"oversized":                    {cookie: strings.Repeat("A", browserRunnerTokenMaxLen+1)},
		"a types token of this app":    {cookie: typesToken},
		"valid, as a header":           {header: [2]string{"X-Benmore-Runner", valid}},
		"valid, as the cookie header":  {header: [2]string{browserRunnerCookieName, valid}},
		"valid, as a bearer token":     {bearer: valid},
		"valid, as a query parameter":  {path: "/api/ping?" + browserRunnerCookieName + "=" + valid},
		"valid, unprefixed cookie":     {other: &http.Cookie{Name: "benmore_runner", Value: valid}},
		"valid, in the session cookie": {other: &http.Cookie{Name: sessionCookieName, Value: valid}},
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			// The same app for every case; only the chain is new, with
			// fresh buckets.
			h := wrapMiddlewareForRunnerTest(t, app)
			if got := runnerServed(t, h, q, 5); got != 2 {
				t.Fatalf("served %d requests, want the address budget of 2", got)
			}
			// It spent the address budget: a plain request from the same
			// address is refused too.
			if c := runnerSend(h, runnerReq{}).Code; c != http.StatusTooManyRequests {
				t.Fatalf("plain request from the same address afterwards: %d, want 429", c)
			}
		})
	}
}

// wrapMiddlewareForRunnerTest is a fresh served chain (fresh buckets) over an
// existing app.
func wrapMiddlewareForRunnerTest(t *testing.T, app *App) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, r *http.Request) { httpJSON(w, http.StatusOK, map[string]any{"ok": true}) })
	return wrapMiddleware(mux, app, false)
}

// Presenting tokens tells a caller nothing about them: a request with a token
// that does not verify is answered exactly like the same request with none,
// both while the address has budget and after it ran dry.
func TestRunnerBudget_InvalidTokenIsNoOracle(t *testing.T) {
	app, _ := runnerTestApp(t, "1")
	bad := mintBrowserRunnerToken(app.Dir, time.Now().Add(time.Minute), otherRunnerSecret())
	answer := func(q runnerReq) (first, second *httptest.ResponseRecorder) {
		h := wrapMiddlewareForRunnerTest(t, app)
		return runnerSend(h, q), runnerSend(h, q)
	}
	plainOK, plainRefused := answer(runnerReq{})
	badOK, badRefused := answer(runnerReq{cookie: bad})
	same := func(name string, a, b *httptest.ResponseRecorder) {
		t.Helper()
		if a.Code != b.Code || a.Body.String() != b.Body.String() {
			t.Fatalf("%s: %d %q without a token, %d %q with one that does not verify", name, a.Code, a.Body.String(), b.Code, b.Body.String())
		}
		ah, bh := a.Header().Clone(), b.Header().Clone()
		for _, drop := range []string{"X-Request-Id", "Date", "Content-Security-Policy"} {
			ah.Del(drop)
			bh.Del(drop)
		}
		if len(ah) != len(bh) {
			t.Fatalf("%s: headers differ: %v vs %v", name, ah, bh)
		}
		for k := range ah {
			if strings.Join(ah.Values(k), "\x00") != strings.Join(bh.Values(k), "\x00") {
				t.Fatalf("%s: header %s differs: %q vs %q", name, k, ah.Values(k), bh.Values(k))
			}
		}
	}
	if plainOK.Code != http.StatusOK || plainRefused.Code != http.StatusTooManyRequests {
		t.Fatalf("budget of 1: got %d then %d, want 200 then 429", plainOK.Code, plainRefused.Code)
	}
	same("served", plainOK, badOK)
	same("refused", plainRefused, badRefused)
}

// RATE_LIMIT_PER_MIN and the runner bucket: the runner's budget is the larger
// of 2000 and the app's own; 0 or less switches limiting off for everyone.
func TestRunnerBudget_RateLimitPerMin(t *testing.T) {
	t.Run("below 2000 leaves the runner 2000", func(t *testing.T) {
		app, h := runnerTestApp(t, "5")
		tok := validRunnerToken(app)
		if got := runnerServed(t, h, runnerReq{cookie: tok}, browserRunnerRateLimit+20); got != browserRunnerRateLimit {
			t.Fatalf("runner served %d with RATE_LIMIT_PER_MIN=5, want %d", got, browserRunnerRateLimit)
		}
		if got := runnerServed(t, h, runnerReq{}, 20); got != 5 {
			t.Fatalf("address served %d with RATE_LIMIT_PER_MIN=5, want 5", got)
		}
	})
	t.Run("above 2000 gives the runner the same", func(t *testing.T) {
		app, h := runnerTestApp(t, "2300")
		tok := validRunnerToken(app)
		if got := runnerServed(t, h, runnerReq{cookie: tok}, 2320); got != 2300 {
			t.Fatalf("runner served %d with RATE_LIMIT_PER_MIN=2300, want 2300", got)
		}
		if got := runnerServed(t, h, runnerReq{}, 2320); got != 2300 {
			t.Fatalf("address served %d with RATE_LIMIT_PER_MIN=2300, want 2300", got)
		}
	})
	for _, off := range []string{"0", "-1"} {
		t.Run("off with "+off, func(t *testing.T) {
			app, h := runnerTestApp(t, off)
			tok := validRunnerToken(app)
			if got := runnerServed(t, h, runnerReq{cookie: tok}, browserRunnerRateLimit+50); got != browserRunnerRateLimit+50 {
				t.Fatalf("runner refused after %d requests with limiting off", got)
			}
			if got := runnerServed(t, h, runnerReq{}, 350); got != 350 {
				t.Fatalf("address refused after %d requests with limiting off", got)
			}
		})
	}
	if browserRunnerBudget(300) != 2000 || browserRunnerBudget(2000) != 2000 || browserRunnerBudget(2001) != 2001 {
		t.Fatalf("browserRunnerBudget: %d %d %d", browserRunnerBudget(300), browserRunnerBudget(2000), browserRunnerBudget(2001))
	}
}

// The token is a budget and nothing else: it signs nobody in and it exempts
// no request from the CSRF check.
func TestRunnerBudget_TokenGrantsNothingElse(t *testing.T) {
	app, h := runnerTestApp(t, "")
	tok := validRunnerToken(app)
	if c := runnerSend(h, runnerReq{cookie: tok, path: "/api/whoami"}).Code; c != http.StatusUnauthorized {
		t.Fatalf("runner token alone on a signed-in route: %d, want 401", c)
	}
	if c := runnerSend(h, runnerReq{cookie: tok, bearer: tok, path: "/api/whoami"}).Code; c != http.StatusUnauthorized {
		t.Fatalf("runner token as the session credential: %d, want 401", c)
	}
	uid, alice := gateUser(t, app, "alice@example.com")
	rec := runnerSend(h, runnerReq{cookie: tok, other: &http.Cookie{Name: sessionCookieName, Value: alice}, path: "/api/whoami"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"user_id":`) {
		t.Fatalf("a signed-in runner request: %d %s, want the session's own answer for user %d", rec.Code, rec.Body.String(), uid)
	}
	// A cookie-session POST without a CSRF token is refused with the runner
	// token as it is without.
	for name, q := range map[string]runnerReq{
		"without the runner token": {method: "POST", path: "/api/change", other: &http.Cookie{Name: sessionCookieName, Value: alice}},
		"with the runner token":    {method: "POST", path: "/api/change", other: &http.Cookie{Name: sessionCookieName, Value: alice}, cookie: tok},
	} {
		if c := runnerSend(h, q).Code; c != http.StatusForbidden {
			t.Errorf("POST with no CSRF token, %s: %d, want 403", name, c)
		}
	}
}

// The front door of a process serving many apps (benmore host) has no app
// and no runner bucket: a token changes nothing there.
func TestRunnerBudget_NoAppNoRunnerBucket(t *testing.T) {
	app := newGateApp(t)
	tok := validRunnerToken(app)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := RateLimitMiddleware(NewRateLimiter(2, time.Minute), ok)
	if got := runnerServed(t, h, runnerReq{cookie: tok}, 5); got != 2 {
		t.Fatalf("front door served %d requests carrying a runner token, want its budget of 2", got)
	}
}
