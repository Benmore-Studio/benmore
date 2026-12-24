//go:build !cli

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const calendarFlow = `on:
  request: { method: POST, path: /api/calendar, auth: required }
jobs:
  run:
    steps:
      - id: tok
        run: oauth_token
        with: { provider: google }
      - if: ${{ steps.tok.outputs.connected }}
        steps:
          - id: list
            run: api
            with: { url: "https://8.8.8.8/events", auth: "Bearer ${{ steps.tok.outputs.access_token }}", handled_statuses: [401] }
          - run: respond
            with: { json: { list: "${{ steps.list.outputs }}" } }
      - run: respond
        with: { json: { connected: false } }
`

func TestOAuthTokenStepSendsTheCallersOwnTokenAndNothingElseHoldsIt(t *testing.T) {
	if msg := validateFlowsYAML(calendarFlow); msg != "" {
		t.Fatal(msg)
	}
	f := newServedTenants(t, "", map[string]string{"calendar": calendarFlow})
	StoreOAuthToken(f.app.DB, f.users["lead"], "google", "lead-access-token", "", "Bearer", 3600, "")
	StoreOAuthToken(f.app.DB, f.users["member"], "google", "member-access-token", "", "Bearer", 3600, "")
	var sent []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.Header.Get("Authorization"))
		// An upstream that repeats the request.
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"you_sent":"` + r.Header.Get("Authorization") + `"}`)), Request: r}, nil
	})}
	call := func(flow *Flow, sid string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://"+testRP+"/api/calendar", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", authMintCSRFToken(sid))
		r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: sid})
		w := httptest.NewRecorder()
		_ = executeFlowHTTPAsWithAPIClient(f.app, flow, w, r, nil, client)
		return w
	}
	lead := f.session("lead", "acme", 0)
	w := call(&f.app.Flows[0], lead)
	if len(sent) != 1 || sent[0] != "Bearer lead-access-token" {
		t.Fatalf("sent %q (%d %s)", sent, w.Code, w.Body.String())
	}
	if w.Code != 200 || strings.Contains(w.Body.String(), "access-token") || !strings.Contains(w.Body.String(), "[redacted]") {
		t.Errorf("the answer: %d %s", w.Code, w.Body.String())
	}
	if w := call(&f.app.Flows[0], f.session("root", "", 0)); !strings.Contains(w.Body.String(), `"connected":false`) || len(sent) != 1 {
		t.Errorf("not connected: %d %s", w.Code, w.Body.String())
	}
	// A support or tooling session is not the person at the provider.
	probe := createDelegatedSession(f.app.DB, f.users["lead"], "lead@example.com", "acme", time.Hour)
	if w := call(&f.app.Flows[0], probe); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"credential_not_allowed"`) || len(sent) != 1 {
		t.Errorf("a delegated session: %d %s", w.Code, w.Body.String())
	}
	// Whatever a flow does with the output, it holds no token.
	leak := f.app.Flows[0]
	leak.Steps = append(leak.Steps[:1:1], FlowStep{Type: "respond", Respond: &FlowRespond{Status: 200, JSON: map[string]any{"token": "{{tok.access_token}}", "all": "{{tok}}"}}})
	if w := call(&leak, lead); strings.Contains(w.Body.String(), "lead-access-token") {
		t.Errorf("a respond step answered the token: %s", w.Body.String())
	}
	// An expired token that cannot be refreshed is no connection.
	f.exec("UPDATE _benmore_oauth_tokens SET expires_at = '2020-01-01T00:00:00Z'")
	if w := call(&f.app.Flows[0], lead); !strings.Contains(w.Body.String(), `"connected":false`) || len(sent) != 1 {
		t.Errorf("an expired token: %d %s, sent %q", w.Code, w.Body.String(), sent)
	}
}

func TestOAuthTokenStepRefusedWhenWritten(t *testing.T) {
	t.Parallel()
	const auth = `auth: "Bearer ${{ steps.tok.outputs.access_token }}"`
	for want, file := range map[string]string{
		"the signed-in caller's own": strings.Replace(calendarFlow, "auth: required", "auth: none", 1),
		"mode: async":                strings.Replace(calendarFlow, "auth: required", "auth: required, mode: async", 1),
		"transaction: true":          strings.Replace(calendarFlow, "auth: required", "auth: required, transaction: true", 1),
		"needs an `id:`":             strings.Replace(strings.Replace(calendarFlow, "id: tok\n        run", "run", 1), "steps.tok", "steps.other", -1),
		"needs `provider:`":          strings.Replace(calendarFlow, "provider: google", `provider: "${{ params.p }}"`, 1),
		"works only in `auth:`":      strings.Replace(calendarFlow, "connected: false", `token: "${{ steps.tok.outputs.access_token }}"`, 1),
		"it is a placeholder":        strings.Replace(calendarFlow, auth, `query: { key: "${{ steps.tok.outputs.access_token }}" }`, 1),
	} {
		if msg := validateFlowsYAML(file); !strings.Contains(msg, want) {
			t.Errorf("%s: %q", want, msg)
		}
	}
	if msg := validateFlowsYAML(strings.Replace(calendarFlow, "connected: false", `tokens: "${{ steps.tok.outputs }}"`, 1)); msg == "" {
		t.Error("the whole output in an answer was accepted")
	}
}

// An authorization URL with a query of its own keeps it.
func TestOAuthRedirectKeepsTheQueryOfTheAuthURL(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	for authURL, tenant := range map[string]string{"https://id.example.com/authorize": "", "https://id.example.com/authorize?tenant=blue&response_type=token": "blue"} {
		w := httptest.NewRecorder()
		handleOAuthRedirect(w, httptest.NewRequest("GET", "https://app.example.com/auth/custom", nil), app, &OAuthProvider{ClientID: "client", AuthURL: authURL, Scopes: []string{"openid"}}, "custom")
		to, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := to.Query()
		if to.Path != "/authorize" || q.Get("tenant") != tenant || q.Get("client_id") != "client" || len(q["response_type"]) != 1 || q.Get("response_type") != "code" {
			t.Errorf("%s: redirected to %s", authURL, to)
		}
	}
}
