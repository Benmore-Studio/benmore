//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestRateLimitMiddleware_SkipsStatic checks that browsing does not spend
// the request budget: static asset / internal-lib requests must NOT count
// against it, while real API requests do.
func TestRateLimitMiddleware_SkipsStatic(t *testing.T) {
	t.Parallel()
	// Budget of 3 per window so the test is fast + deterministic.
	rl := NewRateLimiter(3, time.Minute)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := RateLimitMiddleware(rl, ok)

	hit := func(path string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "1.2.3.4:5555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 50 static-asset requests: none should ever 429.
	for i := 0; i < 50; i++ {
		for _, p := range []string{"/static/app.js", "/_internal/bm.js", "/static/styles.css", "/favicon.ico"} {
			if code := hit(p); code == http.StatusTooManyRequests {
				t.Fatalf("static path %s was rate-limited (429) - must be exempt", p)
			}
		}
	}

	// API requests DO count: 3 allowed, 4th blocked (budget = 3).
	for i := 0; i < 3; i++ {
		if code := hit("/api/orders"); code != 200 {
			t.Fatalf("API request %d should be allowed, got %d", i+1, code)
		}
	}
	if code := hit("/api/orders"); code != http.StatusTooManyRequests {
		t.Fatalf("4th API request should be 429, got %d", code)
	}
}

// Browser error reports never spend the visitor's request budget, and stay
// bounded by the budget of their own route.
func TestErrorReportsHaveTheirOwnBudget(t *testing.T) {
	app := errorGroupsFixture(t)
	t.Cleanup(func() { stopReportingTest(app) })
	mux := http.NewServeMux()
	RegisterErrorCaptureRoute(mux, app)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := appRateLimitMiddleware(app, NewRateLimiter(3, time.Minute), nil, mux)
	hit := func(method, path string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"message":"boom"}`))
		r.RemoteAddr = "192.0.2.77:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	refused := 0
	for range 40 {
		if hit("POST", "/api/_errors") == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused != 10 {
		t.Errorf("%d of 40 reports were refused, want the route's own 30 a minute", refused)
	}
	codes := []int{hit("GET", "/api/orders"), hit("GET", "/api/_errors"), hit("POST", "/api/_errors/x"), hit("GET", "/api/orders")}
	if codes[0] != 200 || codes[3] != http.StatusTooManyRequests {
		t.Errorf("after the reports, three requests and a fourth answer %v", codes)
	}
}
