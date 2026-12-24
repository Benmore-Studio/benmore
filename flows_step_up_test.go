//go:build !cli

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// stepUpFlow answers with everything a flow can see of its request.
func stepUpFlow(name, rule, more string) string {
	return `on:
  request:
    method: POST
    path: /api/` + name + `
    auth: required
    ` + rule + `
` + more + `jobs:
  run:
    steps:
      - id: body
        run: parse
        with: { source: body }
      - id: write
        query: "INSERT INTO notes (org_id, title) VALUES ('acme', :title)"
      - run: respond
        with: { status: 200, json: { title: "${{ params.title }}", seen: "${{ params.current_password || 'nothing' }}", code: "${{ params.totp_code || 'nothing' }}", body: "${{ steps.body.outputs }}" } }
`
}

func TestFlowRecentSignInAdmitsOnlyTheBrowserThatJustSignedIn(t *testing.T) {
	f := newServedTenants(t, "", map[string]string{"payout": stepUpFlow("payout", "recent_sign_in: 10m", "")})
	const body = `{"title":"paid"}`
	fresh, stale := f.session("lead", "acme", 9*time.Minute), f.session("lead", "acme", 11*time.Minute)
	uid := f.users["lead"]
	token := "bmr_" + generateToken(32)
	f.exec("INSERT INTO _benmore_api_tokens (user_id, name, token_hash, scopes) VALUES (?, 'x', ?, '*')", uid, hashToken(token))
	exchange := CreateSession(f.app.DB, uid, "lead@example.com", "acme", time.Hour)
	f.exec("UPDATE _benmore_sessions SET login_at = ? WHERE id = ?", loginAtTokenExchange, sessionStorageKey(exchange))
	probe := createDelegatedSession(f.app.DB, uid, "lead@example.com", "acme", time.Hour)
	actAs := f.session("root", "", 0)
	f.exec("UPDATE _benmore_sessions SET acting_as_group = 'acme' WHERE id = ?", sessionStorageKey(actAs))
	scoped := f.session("lead", "acme", 0)
	f.exec("UPDATE _benmore_sessions SET scopes = 'notes:read' WHERE id = ?", sessionStorageKey(scoped))

	refused := map[string]*httptest.ResponseRecorder{
		"an old sign-in":                 f.send(stale, "POST", "/api/payout", body),
		"an API token":                   f.send("", "POST", "/api/payout", body, "Authorization", "Bearer "+token),
		"a token-exchange session":       f.send("", "POST", "/api/payout", body, "Authorization", "Bearer "+exchange),
		"that session as a cookie":       f.send(exchange, "POST", "/api/payout", body),
		"a browser session as a Bearer":  f.send("", "POST", "/api/payout", body, "Authorization", "Bearer "+fresh),
		"a session tooling minted":       f.send(probe, "POST", "/api/payout", body),
		"an admin stepped into a tenant": f.send(actAs, "POST", "/api/payout", body),
		"a scoped session":               f.send(scoped, "POST", "/api/payout", body),
	}
	for who, w := range refused {
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"recent_sign_in_required"`) || !strings.Contains(w.Body.String(), `"sign_in":"/login"`) {
			t.Errorf("%s: %d %s", who, w.Code, w.Body.String())
		}
	}
	if w := f.send("", "POST", "/api/payout", body); w.Code != http.StatusUnauthorized {
		t.Errorf("signed out: %d %s", w.Code, w.Body.String())
	}
	if n := f.text("SELECT COUNT(*) FROM notes"); n != "0" {
		t.Fatalf("%s refused requests ran a step", n)
	}
	f.want(f.send(fresh, "POST", "/api/payout", body), 200, "a recent sign-in")
}

func TestFlowConfirmPasswordChecksItAndKeepsItFromTheFlow(t *testing.T) {
	f := newServedTenants(t, "", map[string]string{
		"payout": stepUpFlow("payout", "confirm_password: true", "    inputs:\n      title: { type: text, required: true }\n"),
		"strict": stepUpFlow("strict", "confirm_password: true", "    strict_json: true\n"),
	})
	sid := f.session("lead", "acme", 5*time.Hour)
	uid := f.users["lead"]
	body := func(fields string) string { return `{"title":"paid"` + fields + `}` }
	right := body(`,"current_password":"` + fixturePassword + `"`)
	attempts := func() string {
		return f.text("SELECT COUNT(*) FROM _benmore_login_attempts WHERE email = ? AND success = 0", passwordProofKey(uid))
	}

	for _, path := range []string{"/api/payout", "/api/strict"} {
		answer := f.want(f.send(sid, "POST", path, right), 200, path+" with the password")
		if fmt.Sprint(answer["title"], answer["seen"], answer["code"]) != "paidnothingnothing" || strings.Contains(fmt.Sprint(answer), fixturePassword) {
			t.Errorf("%s: the flow saw %v", path, answer)
		}
	}
	form := httptest.NewRequest("POST", "https://"+testRP+"/api/payout", strings.NewReader(url.Values{"title": {"form"}, "current_password": {fixturePassword}, "_csrf": {authMintCSRFToken(sid)}}.Encode()))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: sid})
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, form)
	if w.Code != 200 || strings.Contains(w.Body.String(), fixturePassword) {
		t.Errorf("a form post: %d %s", w.Code, w.Body.String())
	}

	// Attempts are kept by the second, and only failures after the last
	// success count.
	f.exec("UPDATE _benmore_login_attempts SET attempted_at = datetime('now', '-1 minute')")
	wrote := f.text("SELECT COUNT(*) FROM notes")
	for _, c := range []struct {
		what, body, path string
		status           int
		code             string
	}{
		{"nothing sent", body(""), "", 403, "confirm_password_required"},
		{"not a text value", body(`,"current_password":["x"]`), "", 403, "confirm_password_required"},
		{"a wrong password", body(`,"current_password":"wrong"`), "", 403, "confirm_password_refused"},
		{"a code without a factor", body(`,"totp_code":"123456"`), "", 403, "confirm_password_refused"},
		{"a bad input", `{"title":5,"current_password":"wrong"}`, "", 422, ""},
		{"in the address", body(""), "?current_password=" + url.QueryEscape(fixturePassword), 400, ""},
	} {
		w := f.send(sid, "POST", "/api/payout"+c.path, c.body)
		if w.Code != c.status || c.code != "" && !strings.Contains(w.Body.String(), `"`+c.code+`"`) || strings.Contains(w.Body.String(), fixturePassword) {
			t.Errorf("%s: %d %s, want %d %s", c.what, w.Code, w.Body.String(), c.status, c.code)
		}
	}
	if n := attempts(); n != "1" {
		t.Errorf("%s attempts counted, want only the one wrong password", n)
	}
	// Somebody else's credential cannot test passwords.
	probe := createDelegatedSession(f.app.DB, uid, "lead@example.com", "acme", time.Hour)
	if w := f.send(probe, "POST", "/api/payout", right); w.Code != 403 || !strings.Contains(w.Body.String(), `"recent_sign_in_required"`) || attempts() != "1" {
		t.Errorf("a delegated session: %d %s, %s attempts", w.Code, w.Body.String(), attempts())
	}
	for i := 0; i < 4; i++ {
		f.send(sid, "POST", "/api/payout", body(`,"current_password":"wrong"`))
	}
	if w := f.send(sid, "POST", "/api/payout", right); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"confirm_password_locked"`) {
		t.Errorf("after five wrong passwords: %d %s", w.Code, w.Body.String())
	}
	if now := f.text("SELECT COUNT(*) FROM notes"); now != wrote {
		t.Errorf("refused requests ran a step: %s rows, had %s", now, wrote)
	}

	// The authenticator code is the other proof, good for one request.
	const secret = "JBSWY3DPEHPK3PXP"
	f.exec("UPDATE _benmore_users SET totp_secret = ? WHERE id = ?", secret, uid)
	code := body(`,"totp_code":"` + GenerateTOTP(secret) + `"`)
	f.want(f.send(sid, "POST", "/api/payout", code), 200, "with the code")
	if w := f.send(sid, "POST", "/api/payout", code); w.Code != 403 {
		t.Errorf("the same code again: %d %s", w.Code, w.Body.String())
	}
}

// Nothing but the person's own request runs such a flow.
func TestStepUpFlowNeverRunsUnattended(t *testing.T) {
	f := newServedTenants(t, "", map[string]string{"payout": stepUpFlow("payout", "recent_sign_in: 10m", "")})
	if _, err := runFlowJob(f.app, "payout", map[string]any{"title": "queued"}); err == nil {
		t.Error("a queued job ran it")
	}
	if _, err := schedulableFlow(f.app, "payout", &Session{UserID: f.users["root"], Role: "admin", GlobalAdmin: true}); err == nil {
		t.Error("it can be scheduled")
	}
	if err := appMCPReadFlowPolicy(&f.app.Flows[0]); err == nil {
		t.Error("a connector tool may call it")
	}
	if n := f.text("SELECT COUNT(*) FROM notes"); n != "0" {
		t.Errorf("%s rows written", n)
	}
}

func TestStepUpRulesRefusedWhenWritten(t *testing.T) {
	t.Parallel()
	flow := func(request string) string {
		return "on:\n  request: { path: /api/x, " + request + " }\njobs:\n  x:\n    steps:\n      - run: respond\n        with: { json: { ok: true } }\n"
	}
	for request, want := range map[string]string{
		"method: POST, auth: required, recent_sign_in: 10m":                                                 "",
		"method: GET, auth: required, recent_sign_in: 24h":                                                  "",
		"method: POST, role: finance, recent_sign_in: 5m, confirm_password: true":                           "",
		"method: POST, auth: required, confirm_password: false":                                             "",
		"method: POST, auth: required, recent_sign_in: soon":                                                "must be a duration",
		"method: POST, auth: required, recent_sign_in: 25h":                                                 "must be a duration",
		"method: POST, auth: required, confirm_password: 'yes'":                                             "must be a YAML boolean",
		"method: POST, auth: none, recent_sign_in: 10m":                                                     "needs `auth: required`",
		"method: POST, confirm_password: true":                                                              "needs `auth: required`",
		"method: POST, auth: optional, confirm_password: true":                                              "needs `auth: required`",
		"method: POST, auth: required, mode: async, confirm_password: true":                                 "mode: async",
		"method: DELETE, auth: required, confirm_password: true":                                            "needs method POST",
		"method: POST, auth: required, confirm_password: true, inputs: { current_password: { type: text }}": "cannot be a declared input",
	} {
		got := validateFlowsYAML(flow(request))
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", request, got, want)
		}
	}
	// A deployed file with a rule nobody can read is not served without it.
	if flows, err := parseGHAFlowFile("x.yaml", []byte(flow("method: POST, recent_sign_in: soon"))); err == nil {
		t.Errorf("loaded %d flows", len(flows))
	}
	flows, err := parseGHAFlowFile("x.yaml", []byte(flow("method: POST, recent_sign_in: 10m")))
	if err != nil || flows[0].Auth != "required" {
		t.Errorf("a deployed file without auth: %v %v", flows, err)
	}
	for _, trigger := range []string{"schedule: { cron: '@daily', recent_sign_in: 10m }", "event: { table: notes, op: insert, confirm_password: true }", "queue: { recent_sign_in: 10m }"} {
		if msg := validateFlowsYAML("on:\n  " + trigger + "\njobs:\n  x:\n    steps:\n      - query: SELECT 1\n"); msg == "" {
			t.Errorf("accepted on %s", trigger)
		}
	}
}
