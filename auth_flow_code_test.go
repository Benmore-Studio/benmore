//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func codeApp(t *testing.T) *App {
	a := authzApp(t)
	EnsureMFAColumns(a.DB)
	EnsureLoginAttemptsTable(a.DB)
	return a
}

func codeYAML(mode flowCodePurpose) string {
	auth, extra := "", ""
	if mode == codeReauth {
		auth = "    auth: required\n"
	}
	if mode == codeSignup {
		extra = "      - run: sql\n        query: INSERT INTO consents(uid) VALUES(:signup_user_id)\n        expect_rows: 1\n"
	}
	return `on:
  request:
    method: POST
    path: /api/finish
    strict_json: true
    transaction: true
` + auth + `jobs:
  finish:
    steps:
` + extra + `      - run: respond
        with: {sign_in_code: ` + string(mode) + "}\n"
}

func parseCodeRoute(t *testing.T, source string) *Flow {
	t.Helper()
	fs, err := parseGHAFlowFile("finish.yaml", []byte(source))
	if err != nil || len(fs) != 1 {
		t.Fatalf("parse: %v", err)
	}
	return &fs[0]
}

func postCode(app *App, f *Flow, body, session string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "https://app.example.test"+f.Trigger.Path, strings.NewReader(body))
	req.Header.Set("Origin", "https://app.example.test")
	req.Header.Set("X-CSRF-Token", authMintCSRFToken(session))
	req.Header.Set("Content-Type", "application/json")
	if session != "" {
		req.AddCookie(sessionCookie(session, false, time.Hour))
	}
	w := httptest.NewRecorder()
	executeFlowHTTP(app, f, w, req)
	return w
}

func testProof(t *testing.T, a *App, p flowCodeRequest) map[string]string {
	t.Helper()
	sent, err := p.send(a, "/api/finish")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"action": "verify", "identifier": p.identifier, "challenge": sent.challenge, "code": sent.code, "signup_user_id": "900", "user_id": "900"}
}
func proofBody(p map[string]string) string { b, _ := json.Marshal(p); return string(b) }
func codeCookie(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("status %d, expected private success", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName && c.MaxAge > 0 && c.HttpOnly && c.Secure && c.SameSite == http.SameSiteLaxMode {
			return c.Value
		}
	}
	t.Fatal("missing secure cookie")
	return ""
}
func noCookie(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code < 400 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("expected refusal without cookies, got %d", w.Code)
	}
}
func TestFlowCodeSignupCommit(t *testing.T) {
	a := codeApp(t)
	f := parseCodeRoute(t, codeYAML(codeSignup))
	mustExec(t, a.DB, "CREATE TABLE parents(id INTEGER PRIMARY KEY)")
	mustExec(t, a.DB, "CREATE TABLE consents(uid INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED)")
	body := proofBody(testProof(t, a, flowCodeRequest{purpose: codeSignup, identifier: "new@example.test"}))
	noCookie(t, postCode(a, f, body, ""))
	var n int
	if err := a.DB.QueryRow("SELECT (SELECT count(*) FROM _benmore_users)+(SELECT count(*) FROM consents)+(SELECT count(*) FROM _benmore_sessions)").Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial signup: %v rows=%d", err, n)
	}
	mustExec(t, a.DB, "INSERT INTO parents VALUES(1)")
	sid := codeCookie(t, postCode(a, f, body, ""))
	s := GetSessionFromDB(a.DB, sid)
	if s == nil || s.UserID != 1 || !s.Verified {
		t.Fatal("wrong account")
	}
	if err := a.DB.QueryRow("SELECT uid FROM consents").Scan(&n); err != nil || n != 1 {
		t.Fatal("consent owner")
	}
	noCookie(t, postCode(a, f, body, ""))
}
func TestFlowCodeReauth(t *testing.T) {
	a := codeApp(t)
	email := "own@example.test"
	id := authzUser(t, a, email, "user")
	old := authzSession(t, a, id, email)
	other := authzSession(t, a, id, email)
	f := parseCodeRoute(t, codeYAML(codeReauth))
	body := proofBody(testProof(t, a, flowCodeRequest{purpose: codeReauth, identifier: email, sessionID: sessionStorageKey(old)}))
	noCookie(t, postCode(a, f, body, other))
	noCookie(t, postCode(a, f, body, ""))
	sid := codeCookie(t, postCode(a, f, body, old))
	req := httptest.NewRequest("POST", "https://app.example.test/api/check", nil)
	req.AddCookie(sessionCookie(sid, false, time.Hour))
	if GetSessionFromDB(a.DB, old) != nil || !recentDirectSignIn(a, req, GetSessionFromDB(a.DB, sid)) {
		t.Fatal("reauthentication did not rotate and confirm this browser")
	}
	if err := EnsurePasskeysTable(a.DB); err != nil {
		t.Fatal(err)
	}
	if status, _ := passkeyOptionsWith(a, sid, false, map[string]any{}); status != 200 {
		t.Fatalf("passkey enrollment after confirmation: %d", status)
	}
	noCookie(t, postCode(a, f, body, sid))
}
func TestFlowCodeLogin(t *testing.T) {
	for _, tc := range []string{"login", "reset", "expired", "locked", "mfa", "deactivated", "concurrent", "cross-purpose", "disabled", "sms"} {
		t.Run(tc, func(t *testing.T) {
			a := codeApp(t)
			email := "own@example.test"
			id := authzUser(t, a, email, "user")
			identifier := email
			if tc == "sms" {
				a.Design = &DesignConfig{Auth: map[string]string{"identifier": "phone"}}
				identifier = "+12025550184"
				mustExecArgs(t, a.DB, "UPDATE _benmore_users SET phone=?", identifier)
			}
			f := parseCodeRoute(t, codeYAML(codeLogin))
			p := testProof(t, a, flowCodeRequest{purpose: codeLogin, identifier: identifier})
			body := proofBody(p)
			post := func() *httptest.ResponseRecorder { return postCode(a, f, body, "") }
			switch tc {
			case "login", "sms":
				s := GetSessionFromDB(a.DB, codeCookie(t, post()))
				if s == nil || s.UserID != id {
					t.Fatal("identity")
				}
			case "concurrent":
				answers := make(chan int, 2)
				for range 2 {
					go func() { answers <- post().Code }()
				}
				if x, y := <-answers, <-answers; (x != 200 || y != 401) && (x != 401 || y != 200) {
					t.Fatalf("responses %d, %d", x, y)
				}
			case "reset":
				mustExec(t, a.DB, "UPDATE _benmore_users SET password_hash='changed'")
			case "expired":
				mustExec(t, a.DB, "UPDATE _benmore_signin_challenges SET expires_at=0")
			case "locked":
				p["code"] = "xxxxxx"
				for range 5 {
					noCookie(t, postCode(a, f, proofBody(p), ""))
				}
			case "deactivated":
				mustExec(t, a.DB, "UPDATE _benmore_users SET deactivated_at=CURRENT_TIMESTAMP")
			case "mfa":
				mustExec(t, a.DB, "UPDATE _benmore_users SET totp_secret='required'")
			case "cross-purpose":
				f = parseCodeRoute(t, codeYAML(codeSignup))
			case "disabled":
				a.Design = &DesignConfig{Auth: map[string]string{"oauth_only": "true"}}
			}
			noCookie(t, post())
		})
	}
}
func TestFlowCodeAdmission(t *testing.T) {
	for _, change := range [][2]string{{"transaction: true", "transaction: false"}, {"strict_json: true", "strict_json: false"}, {"sign_in_code: login", "sign_in_code: reauth"}, {"sign_in_code: login", "sign_in_code: login, body: x"}, {"sign_in_code: login", "sign_in_code: unknown"}, {"method: POST", "method: GET"}, {"method: POST", "method: POST\n    mode: async"}} {
		src := strings.Replace(codeYAML(codeLogin), change[0], change[1], 1)
		if validateFlowsYAML(src) == "" {
			t.Errorf("accepted %s", change[1])
		}
	}
}
func TestFlowSessionSQLCommit(t *testing.T) {
	a := codeApp(t)
	email := "own@example.test"
	id := authzUser(t, a, email, "user")
	sid := authzSession(t, a, id, email)
	mustExec(t, a.DB, "CREATE TABLE receipt(token TEXT)")
	mustExecArgs(t, a.DB, "INSERT INTO receipt VALUES(?)", sid)
	f := parseCodeRoute(t, `on:
  request:
    method: POST
    path: /api/finish
    transaction: true
jobs:
  login:
    steps:
      - id: exchange
        run: sql
        query: DELETE FROM receipt RETURNING token
      - run: respond
        with: {session_from: exchange}
`)
	mustExec(t, a.DB, "INSERT INTO receipt VALUES('invalid')")
	noCookie(t, postCode(a, f, "{}", ""))
	var n int
	if err := a.DB.QueryRow("SELECT count(*) FROM receipt").Scan(&n); err != nil || n != 2 {
		t.Fatal("failed exchange lost receipts")
	}
	mustExec(t, a.DB, "DELETE FROM receipt WHERE token='invalid'")
	next := codeCookie(t, postCode(a, f, "{}", ""))
	if GetSessionFromDB(a.DB, next) == nil || GetSessionFromDB(a.DB, sid) != nil {
		t.Fatal("rotation did not commit")
	}
}

func TestFlowCodeDeliveryAndNativeConsent(t *testing.T) {
	a := codeApp(t)
	EnsureAPITokensTable(a.DB)
	a.Design = &DesignConfig{Auth: map[string]string{"api_tokens": "false"}}
	email := "client@example.test"
	uid := authzUser(t, a, email, "user")
	var message string
	registerAppMailSender(a.Dir, func(m EmailOpts) error {
		if !strings.Contains(m.To, email) {
			t.Fatal("wrong destination")
		}
		if proven := gateScalar(t, a, "SELECT verified FROM _benmore_users WHERE id=?", uid) == "1"; proven != (m.Stream == mailOrdinary) {
			t.Errorf("a code to an address with proven=%v is marked %q", proven, m.Stream)
		}
		message = m.BodyHTML
		return nil
	})
	t.Cleanup(func() { appMailSenders.Delete(a.Dir) })
	route := parseCodeRoute(t, codeYAML(codeLogin))
	send := `{"action":"send","identifier":"client@example.test"}`
	// No code delivery or credential consumption via a cross-site form.
	for _, origin := range []string{"", "https://other.example.test"} {
		req := httptest.NewRequest("POST", "https://app.example.test/api/finish", strings.NewReader(send))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", authMintCSRFToken(authRawSessionID(req)))
		rec := httptest.NewRecorder()
		executeFlowHTTP(a, route, rec, req)
		if rec.Code != 403 || message != "" {
			t.Fatal("unexpected delivery")
		}
	}
	w := postCode(a, route, send, "")
	var res map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 202 || len(res) != 1 || len(res["challenge"]) != 64 {
		t.Fatalf("send %d: %v", w.Code, err)
	}
	code := regexp.MustCompile(`\b[0-9]{6}\b`).FindString(message)
	if code == "" {
		t.Fatal("missing code")
	}
	body := proofBody(map[string]string{"action": "verify", "identifier": email, "challenge": res["challenge"], "code": code})
	sid := codeCookie(t, postCode(a, route, body, ""))
	// The OS browser carries the cookie through consent. The native client
	// sees only the callback code and uses its original verifier, no cookie.
	mux := http.NewServeMux()
	RegisterAppOAuthProvider(mux, a)
	mustExec(t, a.DB, `INSERT INTO _benmore_oauth_clients(client_id,name,redirect_uris,scopes) VALUES('phone','Phone','["https://client.example/callback"]','notes:read')`)
	verifier := generateToken(32)
	form := url.Values{"response_type": {"code"}, "redirect_uri": {"https://client.example/callback"}, "client_id": {"phone"}, "state": {"state"}, "scope": {"notes:read"}, "code_challenge_method": {"S256"}, "code_challenge": {oauthPKCEChallenge(verifier)}}
	req := httptest.NewRequest("GET", "https://app.example.test/oauth/authorize?"+form.Encode(), nil)
	req.AddCookie(sessionCookie(sid, false, time.Hour))
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	consent := regexp.MustCompile(`name="consent" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(consent) != 2 {
		t.Fatalf("consent: %d", w.Code)
	}
	post := func(path string, params url.Values, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://app.example.test"+path, strings.NewReader(params.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			r.AddCookie(sessionCookie(cookie, false, time.Hour))
			r.Header.Set("Origin", "https://app.example.test")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	noCookie(t, post("/oauth/token", url.Values{}, sid))
	form.Set("consent", consent[1])
	form.Set("decision", "approve")
	w = post("/oauth/authorize", form, sid)
	loc, err := w.Result().Location()
	if err != nil || loc.Query().Get("state") != "state" || loc.Query().Get("code") == "" {
		t.Fatalf("callback: %d", w.Code)
	}
	exchange := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": form["redirect_uri"], "client_id": form["client_id"]}
	w = post("/oauth/token", exchange, "")
	var reply struct {
		Token string `json:"access_token"`
		Scope string `json:"scope"`
	}
	if json.Unmarshal(w.Body.Bytes(), &reply) != nil || w.Code != 200 || reply.Scope != "notes:read" {
		t.Fatalf("grant: %d", w.Code)
	}
	if s := getSession(a, authzReq("GET", "/api/notes", reply.Token, "")); s == nil || s.UserID != uid {
		t.Fatal("token not bound to this account")
	}
	noCookie(t, post("/oauth/token", exchange, ""))
}

func TestFlowCodeSignupPolicyAndRecovery(t *testing.T) {
	a := codeApp(t)
	mustExec(t, a.DB, "CREATE TABLE consents(uid INTEGER, policy TEXT)")
	f := parseCodeRoute(t, strings.Replace(codeYAML(codeSignup), "INSERT INTO consents(uid) VALUES(:signup_user_id)", "INSERT INTO consents(uid, policy) SELECT :signup_user_id, 'terms-v1' WHERE :accept_terms = 'yes'", 1))
	proof := testProof(t, a, flowCodeRequest{purpose: codeSignup, identifier: "join@example.test"})
	proof["accept_terms"] = "no"
	noCookie(t, postCode(a, f, proofBody(proof), ""))
	proof["accept_terms"] = "yes"
	a.Design = &DesignConfig{Auth: map[string]string{"signup": "false"}}
	noCookie(t, postCode(a, f, proofBody(proof), ""))
	a.Design.Auth["signup"] = "true"
	w := postCode(a, f, proofBody(proof), "")
	s := GetSessionFromDB(a.DB, codeCookie(t, w))
	if s == nil || s.UserID != 1 {
		t.Fatal("failed signup committed state")
	}
}

func TestFlowCodeSecondFactor(t *testing.T) {
	a := codeApp(t)
	email := "factor@example.test"
	id := authzUser(t, a, email, "user")
	secret := "JBSWY3DPEHPK3PXP"
	mustExecArgs(t, a.DB, "UPDATE _benmore_users SET totp_secret=? WHERE id=?", secret, id)
	f := parseCodeRoute(t, codeYAML(codeLogin))
	p := testProof(t, a, flowCodeRequest{purpose: codeLogin, identifier: email})
	noCookie(t, postCode(a, f, proofBody(p), ""))
	p["mfa_code"] = currentTOTPCode(t, secret)
	codeCookie(t, postCode(a, f, proofBody(p), ""))
	again := testProof(t, a, flowCodeRequest{purpose: codeLogin, identifier: email})
	again["mfa_code"] = p["mfa_code"]
	noCookie(t, postCode(a, f, proofBody(again), ""))
}
