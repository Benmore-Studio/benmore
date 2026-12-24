//go:build !cli

package main

import (
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A flow's declared `rate_limit: "N/window per ip"` (and the IP fallback of
// the user/email/group scopes for anonymous callers) is the abuse cap on a
// public endpoint: sign-up helpers, invite redemption, code mailers. It keys
// an IPv6 client by its /64: keyed on the full address, such a client -
// routinely handed a whole /64 - would take a fresh address per request and
// never be limited.
func TestFlowRateLimitCountsIPv6ByPrefix(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	app := &App{Dir: dir, DB: db}

	flow := &Flow{
		Name:      "send-code-ipv6-prefix",
		Trigger:   FlowTrigger{Type: "http", Method: "POST", Path: "/api/send-code"},
		RateLimit: &FlowRateLimit{Rate: 2, Window: time.Hour, Scope: "ip", Raw: "2/hour per ip"},
		Steps: []FlowStep{{
			Type:    "respond",
			Respond: &FlowRespond{Status: 200, JSON: map[string]any{"ok": true}},
		}},
	}
	call := func(ip string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/send-code", nil)
		req.RemoteAddr = net.JoinHostPort(ip, "5555")
		rr := httptest.NewRecorder()
		executeFlowHTTP(app, flow, rr, req)
		return rr.Code
	}
	for _, ip := range []string{"2001:db8:aa:bb::1", "2001:db8:aa:bb::2"} {
		if code := call(ip); code != http.StatusOK {
			t.Fatalf("request from %s within the limit: %d", ip, code)
		}
	}
	if code := call("2001:db8:aa:bb::3"); code != http.StatusTooManyRequests {
		t.Fatalf("a third address in the same /64 was not limited: %d", code)
	}
	if code := call("2001:db8:aa:cc::1"); code != http.StatusOK {
		t.Fatalf("another /64 has its own budget: %d", code)
	}
	if code := call("192.0.2.7"); code != http.StatusOK {
		t.Fatalf("IPv4 client: %d", code)
	}
}

// A limit named by an environment variable reads it on each request; a value
// that is no limit leaves the written one in force. The refusal says when a
// limit per person counted by address.
func TestFlowRateLimitFromTheEnvironment(t *testing.T) {
	app := expectRowsApp(t)
	source := "on:\n  request:\n    method: POST\n    path: /api/probe\n    auth: none\n    rate_limit: \"${{ env.PROBE_LIMIT || '1/hour per user' }}\"\njobs:\n  j:\n    steps:\n      - run: respond\n        with: { body: { ok: true } }\n"
	if msg := validateFlowsYAML(source); msg != "" {
		t.Fatalf("refused: %s", msg)
	}
	flow := parseExpectRowsFlow(t, app, source)
	served := func() (n int, last *httptest.ResponseRecorder) {
		for n = 0; n < 9; n++ {
			last = httptest.NewRecorder()
			executeFlowHTTP(app, &flow, last, httptest.NewRequest("POST", "/api/probe", strings.NewReader("{}")))
			if last.Code == http.StatusTooManyRequests {
				return n, last
			}
		}
		return n, last
	}
	if n, last := served(); n != 1 || !strings.Contains(last.Body.String(), `"counted_by":"address"`) {
		t.Errorf("written limit served %d, then %s", n, last.Body.String())
	}
	SetAppEnv(app.Dir, "PROBE_LIMIT", "lots")
	if n, _ := served(); n != 0 {
		t.Errorf("an unreadable value served %d more", n)
	}
	SetAppEnv(app.Dir, "PROBE_LIMIT", "4/hour per ip")
	if n, last := served(); n != 4 || strings.Contains(last.Body.String(), "counted_by") {
		t.Errorf("4/hour per ip served %d, then %s", n, last.Body.String())
	}
	for _, bad := range []string{"${{ env.PROBE_LIMIT }}", "${{ env.PROBE_LIMIT || 'lots' }}", "${{ params.limit || '1/hour' }}"} {
		if parseRateLimit(bad) != nil {
			t.Errorf("%s read as a limit", bad)
		}
	}
	if w := ghaRateLimitWarnings(source); len(w) != 1 || !strings.Contains(w[0], "counts by address") {
		t.Errorf("warnings %q", w)
	}
	if w := ghaRateLimitWarnings(strings.Replace(source, "auth: none", "auth: required", 1)); len(w) != 0 {
		t.Errorf("signed-in route: %q", w)
	}
}
