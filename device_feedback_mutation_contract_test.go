//go:build !cli

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newSideRouteFixture registers the routes that change neither an app row nor
// a credential: phones, browser push, feedback and the testing reset. A
// published app has the feedback form without the preview password.
func newSideRouteFixture(t *testing.T, published bool) *credentialFixture {
	t.Helper()
	f := newCredentialFixture(t)
	check := webPushEndpointCheck
	webPushEndpointCheck = func(context.Context, *App, string) error { return nil }
	t.Cleanup(func() { webPushEndpointCheck = check; unregisterWebPushApp(f.app.DB) })
	if f.app.Design == nil {
		f.app.Design = &DesignConfig{}
	}
	f.app.Design.Push = "true"
	EnsureDevicesTable(f.app.DB)
	RegisterDeviceRoutes(f.mux, f.app)
	RegisterWebPushRoutes(f.mux, f.app)
	if published {
		EnsureFeedbackTables(f.app.DB)
		RegisterFeedbackAPI(f.mux, f.app)
	} else {
		RegisterDemoRoutes(f.mux, f.app, generateToken(8))
	}
	return f
}

const sideRouteState = `SELECT 'phones:'||(SELECT IFNULL(group_concat(user_id||'/'||token),'') FROM _benmore_devices)||
	' browsers:'||(SELECT IFNULL(group_concat(user_id||'/'||endpoint),'') FROM _benmore_push_subscriptions)||
	' feedback:'||(SELECT IFNULL(group_concat(visitor_email||'/'||status),'') FROM _benmore_feedback)||
	' comments:'||(SELECT IFNULL(group_concat(user_id||'/'||body),'') FROM _benmore_feedback_comments)||
	' notes:'||(SELECT IFNULL(group_concat(user_id||'/'||title),'') FROM notes)||
	' resets:'||(SELECT count(*) FROM _benmore_audit_log WHERE action='data_reset_seed')`

func TestSideRouteContracts(t *testing.T) {
	device := newPushDevice(t, newPushService(t), "phone").subscription()
	subscription, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, _ := device["endpoint"].(string)
	for _, tc := range []struct {
		name, method, path, body string
		fails                    string // the statement storage refuses
		admin                    bool   // an ordinary user is refused
		change                   [2]string
	}{
		{"register a phone", "POST", "/api/_devices", `{"token":"mine","platform":"ios"}`, "INSERT ON _benmore_devices", false, [2]string{"phones:ME/both,PEER/both", "phones:ME/both,ME/mine,PEER/both"}},
		{"remove a phone", "DELETE", "/api/_devices", `{"token":"both"}`, "DELETE ON _benmore_devices", false, [2]string{"phones:ME/both,PEER/both", "phones:PEER/both"}},
		{"remove every phone", "DELETE", "/api/_devices", `{}`, "DELETE ON _benmore_devices", false, [2]string{"phones:ME/both,PEER/both", "phones:PEER/both"}},
		{"subscribe a browser", "POST", "/api/_push/subscriptions", string(subscription), "INSERT ON _benmore_push_subscriptions", false, [2]string{"browsers:PEER/theirs,ME/mine", "browsers:PEER/theirs,ME/mine,ME/" + endpoint}},
		{"unsubscribe a browser", "DELETE", "/api/_push/subscriptions", `{"endpoint":"mine"}`, "DELETE ON _benmore_push_subscriptions", false, [2]string{"browsers:PEER/theirs,ME/mine", "browsers:PEER/theirs"}},
		{"send feedback", "POST", "/api/_feedback", `{"body":"It broke","page_url":"/","email":"writer@example.com"}`, "INSERT ON _benmore_feedback", false, [2]string{"feedback:visitor@example.com/open", "feedback:visitor@example.com/open,writer@example.com/open"}},
		{"send feedback to a published app", "POST", "/api/_feedback", `{"body":"It broke","page_url":"/","email":"writer@example.com"}`, "INSERT ON _benmore_feedback", false, [2]string{"feedback:visitor@example.com/open", "feedback:visitor@example.com/open,writer@example.com/open"}},
		{"resolve feedback", "PATCH", "/api/_feedback/1", `{"status":"resolved"}`, "UPDATE ON _benmore_feedback", true, [2]string{"visitor@example.com/open", "visitor@example.com/resolved"}},
		{"comment on feedback", "POST", "/api/_feedback/1/comment", `{"body":"Fixed"}`, "INSERT ON _benmore_feedback_comments", true, [2]string{"comments:", "comments:ME/Fixed"}},
		{"reset the test data", "POST", "/api/_testing/reset", `{}`, "INSERT ON _benmore_audit_log", true, [2]string{"notes:PEER/theirs resets:0", "notes:PEER/seeded resets:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSideRouteFixture(t, tc.name == "send feedback to a published app")
			mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_devices (user_id,token,platform) VALUES (?,'both','ios'),(?,'both','ios')", f.peerID, f.uid)
			mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_push_subscriptions (user_id,session_key,endpoint,p256dh_key,auth_secret) VALUES (?,'s','theirs','k','a'),(?,'s','mine','k','a')", f.peerID, f.uid)
			mustExec(t, f.app.DB, "INSERT INTO _benmore_feedback (visitor_email,page_url,body) VALUES ('visitor@example.com','/','Hello')")
			mustExecArgs(t, f.app.DB, "INSERT INTO notes (user_id,title) VALUES (?,'theirs')", f.peerID)
			if err := os.WriteFile(filepath.Join(f.app.Dir, "seeds.sql"), []byte("INSERT INTO notes (user_id,title) VALUES ("+itoa(int(f.peerID))+",'seeded');"), 0o600); err != nil {
				t.Fatal(err)
			}
			state := func() string { return gateScalar(t, f.app, sideRouteState) }
			before := state()
			send := func(sid, bearer, csrf string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				r.Header.Set("Content-Type", "application/json")
				if bearer != "" {
					r.Header.Set("Authorization", "Bearer "+bearer)
				} else {
					r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: sid})
					r.Header.Set("X-CSRF-Token", csrf)
				}
				w := httptest.NewRecorder()
				f.mux.ServeHTTP(w, r)
				return w
			}
			refused := func(why string, w *httptest.ResponseRecorder) {
				t.Helper()
				if w.Code != http.StatusForbidden || state() != before {
					t.Errorf("%s: %d %s, from %s to %s", why, w.Code, w.Body.String(), before, state())
				}
				f.silent(t, why)
			}
			refused("no CSRF token", send(f.sid, "", ""))
			refused("narrowed token", send("", f.readOnly, ""))
			if tc.admin {
				refused("ordinary user", send(f.peerSID, "", authMintCSRFToken(f.peerSID)))
			}

			mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE "+tc.fails+" BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
			w := send(f.sid, "", authMintCSRFToken(f.sid))
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "fixture storage detail") || state() != before {
				t.Errorf("storage failure: %d %s, from %s to %s", w.Code, w.Body.String(), before, state())
			}
			f.silent(t, "storage failure")
			mustExec(t, f.app.DB, "DROP TRIGGER fail_write")

			fill := strings.NewReplacer("PEER", itoa(int(f.peerID)), "ME", itoa(int(f.uid)))
			want := strings.Replace(before, fill.Replace(tc.change[0]), fill.Replace(tc.change[1]), 1)
			if w := send(f.sid, "", authMintCSRFToken(f.sid)); w.Code != http.StatusOK || state() != want || want == before {
				t.Errorf("authorized: %d %s\n got %s\nwant %s", w.Code, w.Body.String(), state(), want)
			}
			if tc.name != "reset the test data" {
				f.silent(t, tc.name)
				return
			}
			sse, ws := []string{`{"table":"","action":"refresh"}`}, []string{`{"type":"change","action":"refresh"}`}
			realtimeExpect(t, "admin", f.writer, sse, ws)
			realtimeExpect(t, "peer", f.peer, sse, ws)
		})
	}
}

// A registered phone outlives the session that registered it, so one is not
// registered by a session that ended while its request was arriving.
func TestAPasswordResetBeatsAPhoneBeingRegistered(t *testing.T) {
	f := newSideRouteFixture(t, false)
	w := f.browse("POST", "/api/_devices", `{"token":"thief","platform":"ios"}`, authMintCSRFToken(f.sid), f.takeBack)
	if n := countRows(t, f.app, "_benmore_devices"); w.Code != http.StatusUnauthorized || n != 0 {
		t.Fatalf("%d %s, %d phones", w.Code, w.Body.String(), n)
	}
}

// Whoever held an account's sign-ins may have registered a phone of their
// own. The phones end with the sign-ins, and only that account's.
func TestAPhoneEndsWithTheAccountsSignIns(t *testing.T) {
	for name, replace := range map[string]func(*credentialFixture) *httptest.ResponseRecorder{
		"password reset": func(f *credentialFixture) *httptest.ResponseRecorder {
			link, next := generateToken(16), "Fx!"+generateToken(12)
			EnsurePasswordResetsTable(f.app.DB)
			mustExecArgs(f.t, f.app.DB, "INSERT INTO _benmore_password_resets (token,email,expires_at,type) VALUES (?,'writer@example.com',datetime('now','+1 hour'),'reset')", hashResetToken(link))
			return f.postForm(f.app.Paths.ResetPassword, url.Values{"token": {link}, "password": {next}, "confirm": {next}, "_csrf": {authMintCSRFToken(f.sid)}})
		},
		"password change": func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.browse("POST", "/settings/password", passwordChangeBody(), authMintCSRFToken(f.sid), nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSideRouteFixture(t, false)
			mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_devices (user_id,token,platform) VALUES (?,'thief','ios'),(?,'mine','ios'),(?,'theirs','ios')", f.uid, f.uid, f.peerID)
			before := f.passwordHash()
			w := replace(f)
			if f.passwordHash() == before {
				t.Fatalf("the password was not replaced: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
			}
			if got := gateScalar(t, f.app, "SELECT group_concat(token) FROM _benmore_devices"); got != "theirs" {
				t.Fatalf("phones left: %s", got)
			}
		})
	}
}
