//go:build !cli

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const cookieFlowYAML = `on:
  request:
    method: POST
    path: /api/finish-login
jobs:
  login:
    steps:
      - id: sign_in
        run: api
        with:
          method: POST
          url: https://8.8.8.8/sign-in
      - run: respond
        with: { session_from: sign_in }
`

func TestFlowSessionResponse(t *testing.T) {
	if problem := validateFlowsYAML(cookieFlowYAML); problem != "" {
		t.Fatal(problem)
	}
	for _, m := range [][2]string{{"method: POST", "method: GET"}, {"session_from: sign_in", "session_from: params"}, {"session_from: sign_in", "session_from: sign_in, json: {ok: true}"}, {"session_from: sign_in", "session_from: null"}, {"path: /api/finish-login", "path: /api/finish-login\n    auth: required"}} {
		invalid := strings.Replace(cookieFlowYAML, m[0], m[1], 1)
		if _, err := parseGHAFlowFile("invalid.yaml", []byte(invalid)); err == nil {
			t.Errorf("loader accepted %q", m[1])
		}
		if msg := validateFlowsYAML(invalid); !strings.Contains(msg, "session_from") {
			t.Errorf("bad option %q: %q", m[1], msg)
		}
	}
	flows, err := parseGHAFlowFile("login.yaml", []byte(cookieFlowYAML))
	if err != nil || len(flows) != 1 {
		t.Fatalf("load: %v", err)
	}
	app := authzApp(t)
	email := "login@example.test"
	id := authzUser(t, app, email, "user")
	token := createTokenExchangeSession(app.DB, id, email, "", time.Hour, "")
	calls := 0
	client := &http.Client{Transport: apiStatusRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"token":%q}`, token)))}, nil
	})}
	post := func(origin, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "https://app.example.test/api/finish-login?sign_in.token=bogus", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		e := executeFlowHTTPAsWithAPIClient(app, &flows[0], w, req, nil, client)
		if e != nil && w.Code != 403 {
			t.Fatalf("flow: %v", e)
		}
		return w
	}
	const origin = "https://app.example.test"
	csrf := generateCSRFToken()
	for _, bad := range [][2]string{{"https://other.example.test", csrf}, {origin, ""}, {"", csrf}, {"http://app.example.test", csrf}} {
		if w := post(bad[0], bad[1]); w.Code != 403 || calls != 0 || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("rejected request ran %d steps, status %d", calls, w.Code)
		}
	}
	w := post(origin, csrf)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("handoff: %d, %d response bytes", w.Code, w.Body.Len())
	}
	var live *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.MaxAge > 0 {
			live = c
		}
	}
	if live == nil || live.Name != "__Host-benmore_session" || !live.HttpOnly || !live.Secure || live.SameSite != http.SameSiteLaxMode || live.Path != "/" || live.Domain != "" || live.MaxAge > 3600 || live.Value == token {
		t.Fatal("cookie security flags or lifetime incorrect")
	}
	if s := GetSessionFromDB(app.DB, live.Value); s == nil || s.UserID != id || GetSessionFromDB(app.DB, token) != nil {
		t.Fatal("rotation lost account or kept old credential")
	}
	if replay := post(origin, csrf); replay.Code != 401 || replay.Header().Get("Set-Cookie") != "" {
		t.Fatalf("replay status %d", replay.Code)
	}
	var login int64
	if err := app.DB.QueryRow("SELECT login_at FROM _benmore_sessions WHERE id=?", sessionStorageKey(live.Value)).Scan(&login); err != nil || login != loginAtTokenExchange {
		t.Fatal("changed authentication provenance")
	}
}

func TestFlowSessionRefusals(t *testing.T) {
	for _, scenario := range []string{"expired", "old", "delegated", "scoped", "acting", "deactivated", "password", "revoked", "verification", "mfa", "switched off", "database failure"} {
		t.Run(scenario, func(t *testing.T) {
			app := authzApp(t)
			email := "login@example.test"
			id := authzUser(t, app, email, "user")
			token := createTokenExchangeSession(app.DB, id, email, "", time.Hour, "")

			switch scenario {
			case "expired":
				mustExec(t, app.DB, "UPDATE _benmore_sessions SET expires_at=CURRENT_TIMESTAMP")
			case "old":
				mustExec(t, app.DB, "UPDATE _benmore_sessions SET created_at=datetime('now','-61 seconds')")
			case "delegated":
				token = createDelegatedSession(app.DB, id, email, "", time.Hour)
			case "scoped":
				token = authzSession(t, app, id, email, "read")
			case "acting":
				mustExec(t, app.DB, "UPDATE _benmore_sessions SET acting_as_group='g'")
			case "deactivated":
				mustExec(t, app.DB, "UPDATE _benmore_users SET deactivated_at=CURRENT_TIMESTAMP")
			case "password":
				mustExec(t, app.DB, "UPDATE _benmore_users SET password_change_required=1")
			case "revoked":
				DeleteSessionFromDB(app.DB, token)
			case "verification":
				mustExec(t, app.DB, "UPDATE _benmore_users SET verified=0")
				app.Design = &DesignConfig{Auth: map[string]string{"require_verified": "true"}}
			case "mfa":
				app.Design = &DesignConfig{Auth: map[string]string{"require_mfa_for_roles": "user"}}
			case "switched off":
				app.Design = &DesignConfig{Auth: map[string]string{"api_tokens": "false"}}
			case "database failure":
				mustExec(t, app.DB, "CREATE TRIGGER stop_rotation BEFORE UPDATE OF id ON _benmore_sessions BEGIN SELECT RAISE(ABORT,'unavailable'); END")
			}
			w := httptest.NewRecorder()
			if err := rotateFlowSession(w, app, token); err == nil || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("accepted an ineligible session")
			}
			if scenario == "database failure" && GetSessionFromDB(app.DB, token) == nil {
				t.Fatal("lost original session on rollback")
			}
		})
	}
}

func TestFlowSessionConcurrentExchange(t *testing.T) {
	app := authzApp(t)
	email := "login@example.test"
	id := authzUser(t, app, email, "user")
	token := authzSession(t, app, id, email)
	result := make(chan bool, 2)
	for range 2 {
		go func() {
			w := httptest.NewRecorder()
			err := rotateFlowSession(w, app, token)
			result <- err == nil && w.Header().Get("Set-Cookie") != ""
		}()
	}
	if a, b := <-result, <-result; a == b {
		t.Fatal("exactly one request should receive a cookie")
	}
}
