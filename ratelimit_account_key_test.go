//go:build !cli

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Which bucket a request is charged to (appRateLimitKey): the account only
// for a credential the app resolves to a live account, the client address
// for everything else, and never the raw credential.
//
// The last part of the test is the reason no check runs before the session
// lookup: an address whose budget is spent must still serve a signed-in
// account at that address, and only the lookup can tell that account's
// credential from a forged one.
func TestAppRateLimitKeyIsTheAccountOnlyForALiveCredential(t *testing.T) {
	app, sid := readPoolTestApp(t)
	app.Design = &DesignConfig{Auth: map[string]string{}, SEO: map[string]string{}}
	var uid int64
	if err := app.DB.QueryRow("SELECT id FROM _benmore_users WHERE email = 'r@example.com'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("user:%d", uid)
	const apiToken = "bmr_ratelimitaccountkeytesttoken000"
	if ok, err := insertAPITokenWithinCap(app.DB, uid, "probe", hashToken(apiToken), "", nil); err != nil || !ok {
		t.Fatalf("api token: %v %v", ok, err)
	}
	cookie := func(v string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: v})
		return r
	}
	bearer := func(v string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		r.Header.Set("Authorization", "Bearer "+v)
		return r
	}
	for name, r := range map[string]*http.Request{"cookie": cookie(sid), "bearer session": bearer(sid), "api token": bearer(apiToken)} {
		if got := appRateLimitKey(app, r); got != want {
			t.Errorf("%s: key %q, want %q", name, got, want)
		}
	}
	key, _ := presentedSessionKey(sid)
	ipKey := appRateLimitKey(app, httptest.NewRequest(http.MethodGet, "/api/notes", nil))
	if !strings.HasPrefix(ipKey, "ip:") {
		t.Fatalf("anonymous key %q", ipKey)
	}
	refused := map[string]*http.Request{
		"forged cookie":            cookie("not-a-session-" + strings.Repeat("a", 40)),
		"stored key as credential": cookie(key),
		"random bearer":            bearer(strings.Repeat("b", 64)),
		"forged api token":         bearer("bmr_" + strings.Repeat("c", 40)),
		"basic auth":               func() *http.Request { r := cookie(""); r.Header.Set("Authorization", "Basic dXNlcjp4"); return r }(),
	}
	for name, r := range refused {
		if got := appRateLimitKey(app, r); got != ipKey {
			t.Errorf("%s: key %q, want the address key %q", name, got, ipKey)
		}
	}
	for name, change := range map[string]string{
		"expired":                 "UPDATE _benmore_sessions SET expires_at = datetime('now', '-1 second')",
		"deactivated":             "UPDATE _benmore_users SET deactivated_at = CURRENT_TIMESTAMP",
		"temporary password held": "UPDATE _benmore_users SET password_change_required = 1",
		"revoked":                 "DELETE FROM _benmore_sessions",
	} {
		tok := CreateSession(app.DB, uid, "r@example.com", "", time.Hour)
		mustExec(t, app.DB, change)
		if got := appRateLimitKey(app, cookie(tok)); got != ipKey {
			t.Errorf("%s session: key %q, want the address key", name, got)
		}
		mustExec(t, app.DB, "UPDATE _benmore_users SET deactivated_at = NULL, password_change_required = 0")
	}

	// A forged credential per request mints no bucket and stays within the
	// address budget.
	stop := make(chan struct{})
	defer close(stop)
	rl := NewRateLimiterStoppable(5, time.Minute, stop)
	h := appRateLimitMiddleware(app, rl, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	allowed := 0
	for i := 0; i < 60; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, bearer(fmt.Sprintf("%064d", i)))
		if rec.Code == http.StatusOK {
			allowed++
		}
	}
	rl.mu.Lock()
	buckets := len(rl.visitors)
	rl.mu.Unlock()
	if allowed != 5 || buckets != 1 {
		t.Errorf("60 requests with 60 forged credentials from one address: %d allowed (want 5), %d buckets (want 1)", allowed, buckets)
	}

	// The address budget is spent. A signed-in account at the same address
	// has a budget of its own and is still served, whatever its credential
	// looks like: a session row written with an id of another shape (an
	// import, an operator) is a credential too.
	tok := CreateSession(app.DB, uid, "r@example.com", "", time.Hour)
	const oddShaped = "imported-session/with:another.shape"
	mustExecArgs(t, app.DB, "INSERT INTO _benmore_sessions (id, user_id, email, group_id, scopes, expires_at) VALUES (?, ?, 'r@example.com', '', '', datetime('now', '+1 hour'))", oddShaped, uid)
	for name, r := range map[string]*http.Request{"a generated session token": cookie(tok), "a session id of another shape": cookie(oddShaped)} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Errorf("%s from an address whose budget is spent answered %d: a signed-in account was refused for what others at its address did", name, rec.Code)
		}
	}
}
