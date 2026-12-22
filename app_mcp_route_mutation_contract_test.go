//go:build !cli && !windows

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

// The routes with which a person manages what the connector may use of theirs:
// the key of an outside provider and the AI clients they connected. Each
// change is the caller's own, stored with its audit row for a session that is
// still live when the change is written, and published to nobody.
func TestConnectorAccountRouteContracts(t *testing.T) {
	const key = `{"secret":"` + externalSecret + `"}`
	type route struct {
		app          *App
		mux          http.Handler
		uid          int64
		cookie, path string
		state, host  string
		others       string
	}
	provider := func(stored bool) func(*testing.T) route {
		return func(t *testing.T) route {
			f := newExternalFixture(t)
			mux := http.NewServeMux()
			registerAppMCPConnectionRoutes(mux, f.app, grantFixtureResource)
			storeConnectionSecret(t, f.app, f.uid+1, f.connection("items"), externalSecret)
			if stored {
				f.setCredential(t, "items", externalSecret)
			}
			return route{app: f.app, mux: mux, uid: f.uid, cookie: CreateSession(f.app.DB, f.uid, "delegate@example.com", "17", time.Hour),
				path: "/api/_mcp/connections/items/credential", host: "https://fixture.example", state: "SELECT count(*) FROM _benmore_mcp_connection_credentials", others: "SELECT count(*) FROM _benmore_mcp_connection_credentials WHERE user_id<>?"}
		}
	}
	for _, tc := range []struct {
		name, method, body, action, before, after string
		open                                      func(*testing.T) route
	}{
		{"store a provider key", "PUT", key, "mcp_connection_credential_set", "1", "2", provider(false)},
		{"clear a provider key", "DELETE", "", "mcp_connection_credential_clear", "2", "1", provider(true)},
		{"disconnect a client", "DELETE", "", "mcp_grant_revoke", "2", "1", func(t *testing.T) route {
			f := newGrantsAPIFixture(t)
			return route{app: f.app, mux: f.mux, uid: f.session.UserID, cookie: f.sid, path: "/api/_mcp/grants/" + f.mineGrant, host: appMCPOAuthHTTPOrigin,
				state: "SELECT count(*) FROM _benmore_mcp_grants WHERE revoked=0", others: "SELECT count(*) FROM _benmore_mcp_grants WHERE revoked=0 AND user_id<>?"}
		}},
	} {
		// send makes the request; during runs once the server reads the body.
		send := func(r route, csrf string, during func(), bearer ...string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(tc.method, r.host+r.path, &endingBody{strings.NewReader(tc.body), during})
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", csrf)
			req.AddCookie(sessionCookie(r.cookie, false, time.Hour))
			for _, token := range bearer {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			r.mux.ServeHTTP(w, req)
			return w
		}
		t.Run(tc.name, func(t *testing.T) {
			r := tc.open(t)
			csrf := authMintCSRFToken(r.cookie)
			live := subscribeFlowRealtime(t, r.app, r.cookie)
			unchanged := func(when string) {
				t.Helper()
				if got := gateScalar(t, r.app, r.state); got != tc.before {
					t.Errorf("%s: %s rows, want %s", when, got, tc.before)
				}
				if n := gateScalar(t, r.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=?", tc.action); n != "0" {
					t.Errorf("%s: %s audit rows", when, n)
				}
			}
			if w := send(r, "", func() {}); w.Code != http.StatusForbidden {
				t.Errorf("without a CSRF token: %d", w.Code)
			}
			unchanged("without a CSRF token")
			if w := send(r, csrf, func() {}, r.cookie); w.Code != http.StatusForbidden {
				t.Errorf("with a Bearer credential: %d", w.Code)
			}
			unchanged("with a Bearer credential")
			mustExec(t, r.app.DB, failNoteAudit)
			if w := send(r, csrf, func() {}); w.Code < 500 || w.Header().Get(requestIDHeader) == "" || strings.Contains(w.Body.String(), "fixture storage detail") {
				t.Errorf("with the audit row failing: %d %s", w.Code, w.Body.String())
			}
			unchanged("with the audit row failing")
			mustExec(t, r.app.DB, "DROP TRIGGER fail_write")
			if w := send(r, csrf, func() {}); w.Code/100 != 2 {
				t.Errorf("the change: %d %s", w.Code, w.Body.String())
			}
			if got := gateScalar(t, r.app, r.state); got != tc.after {
				t.Errorf("after the change: %s rows, want %s", got, tc.after)
			}
			if n := gateScalar(t, r.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=? AND user_id=?", tc.action, r.uid); n != "1" {
				t.Errorf("%s audit rows", n)
			}
			if n := gateScalar(t, r.app, r.others, r.uid); n != "1" {
				t.Errorf("another account keeps %s rows, want 1", n)
			}
			if sse, ws := live.drain(); len(sse)+len(ws) != 0 {
				t.Errorf("published %v %v", sse, ws)
			}
		})
		if tc.body == "" {
			continue
		}
		// Whoever held the session keeps no key of theirs on the account: the
		// connector would go on sending the owner's requests to it.
		t.Run(tc.name+" after a password reset", func(t *testing.T) {
			r := tc.open(t)
			w := send(r, authMintCSRFToken(r.cookie), func() {
				tx, err := r.app.DB.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if err := revokePasswordCredentials(tx, r.uid); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			})
			if got := gateScalar(t, r.app, r.state); w.Code != http.StatusUnauthorized || got != tc.before {
				t.Errorf("answered %d, %s rows", w.Code, got)
			}
		})
	}
}

// A client told 401 drops its connection and the person has to approve it
// again. A database that cannot be read is no reason for that.
func TestConnectorTransportReportsAStorageFaultAsTheServers(t *testing.T) {
	for name, broken := range map[string][2]string{
		"token unreadable":   {"ALTER TABLE _benmore_mcp_credentials RENAME TO gone", "ALTER TABLE gone RENAME TO _benmore_mcp_credentials"},
		"account unreadable": {"ALTER TABLE _benmore_users RENAME COLUMN created_at TO gone", "ALTER TABLE _benmore_users RENAME COLUMN gone TO created_at"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGrantsAPIFixture(t)
			call := func(token string) *httptest.ResponseRecorder {
				return f.do(http.MethodPost, "/api/_mcp", func(r *http.Request) {
					r.Header.Set("Authorization", "Bearer "+token)
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("Accept", "application/json, text/event-stream")
				})
			}
			mustExec(t, f.app.DB, broken[0])
			if w := call(f.mine.AccessToken); w.Code != http.StatusServiceUnavailable || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get(requestIDHeader) == "" || strings.Contains(w.Body.String(), "no such") {
				t.Errorf("answered %d %s", w.Code, w.Body.String())
			}
			mustExec(t, f.app.DB, broken[1])
			if w := call(f.mine.AccessToken); w.Code == http.StatusUnauthorized || w.Code == http.StatusServiceUnavailable {
				t.Errorf("the connection did not survive the fault: %d", w.Code)
			}
			if w := call("bmca_unknown"); w.Code != http.StatusUnauthorized {
				t.Errorf("an unknown token: %d", w.Code)
			}
		})
	}
}

// The same after the call has run, when the connection is checked once more:
// a fault there is not a refusal, and a client is not told to repeat a call
// that may have changed something.
func TestConnectorResultReportsAStorageFaultAsTheServers(t *testing.T) {
	for name, tc := range map[string]struct {
		during string
		code   int
	}{
		"nothing happens":  {"SELECT 1", http.StatusOK},
		"tokens lost":      {"ALTER TABLE _benmore_mcp_credentials RENAME TO gone", http.StatusServiceUnavailable},
		"grant ended":      {"DELETE FROM _benmore_mcp_credentials", http.StatusForbidden},
		"account unusable": {"ALTER TABLE _benmore_users RENAME COLUMN created_at TO gone", http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGrantsAPIFixture(t)
			w := f.do(http.MethodPost, "/api/_mcp", func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer "+f.mine.AccessToken)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Accept", "application/json, text/event-stream")
				r.Body = io.NopCloser(&endingBody{strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), func() { mustExec(t, f.app.DB, tc.during) }})
			})
			if w.Code != tc.code || w.Header().Get("Retry-After") != "" || strings.Contains(w.Body.String(), "no such") {
				t.Errorf("answered %d %s, want %d", w.Code, w.Body.String(), tc.code)
			}
			if tc.code == http.StatusServiceUnavailable && w.Header().Get(requestIDHeader) == "" {
				t.Error("no request id")
			}
		})
	}
}

// An approval that cannot be recorded is not given, on the page of one change
// and on the page of several, and the person is told. An approval itself
// changes no data, so no page is told to refresh.
func TestConnectorApprovalNeedsItsAuditRow(t *testing.T) {
	h := newExposureHarness(t)
	id := h.prepare()
	_, _, token := h.review(h.cookie, id)
	_, page := h.do("GET", appMCPBatchRoute+"?grant="+h.pair.GrantID, h.cookie, nil, nil)
	batchToken := exposureCSRF.FindStringSubmatch(page)[1]
	posts := map[string]func() (*http.Response, string){
		"one change": func() (*http.Response, string) {
			return h.do("POST", appMCPOperationRoute+id+"/approve", h.cookie, url.Values{"_csrf": {token}}, nil)
		},
		"several changes": func() (*http.Response, string) {
			return h.do("POST", appMCPBatchRoute+"/approve", h.cookie, url.Values{"_csrf": {batchToken}, "grant": {h.pair.GrantID}, "op": {id}}, nil)
		},
	}
	mustExec(t, h.app.DB, failNoteAudit)
	for name, post := range posts {
		resp, body := post()
		if n := h.count("SELECT count(*) FROM _benmore_mcp_command_approvals"); n != 0 {
			t.Errorf("%s: approved with no audit row", name)
		}
		if resp.StatusCode < 500 || resp.Header.Get(requestIDHeader) == "" || strings.Contains(body, "fixture storage detail") {
			t.Errorf("%s: answered %d %s", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	mustExec(t, h.app.DB, "DROP TRIGGER fail_write")
	live := subscribeFlowRealtime(t, h.app, h.cookie)
	if resp, _ := posts["several changes"](); resp.StatusCode != http.StatusSeeOther || h.count("SELECT count(*) FROM _benmore_audit_log WHERE action='mcp_command_approve' AND row_id=?", id) != 1 {
		t.Errorf("the next try: %d", resp.StatusCode)
	}
	if sse, ws := live.drain(); len(sse)+len(ws) != 0 {
		t.Errorf("an approval changes no data and published %v %v", sse, ws)
	}
}
