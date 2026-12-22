//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// approval is the form a signed-in person posts to connect an outside app.
func (f *credentialFixture) approval() url.Values {
	f.t.Helper()
	appOAuthEnsureTables(f.app)
	mustExec(f.t, f.app.DB, `INSERT OR IGNORE INTO _benmore_oauth_clients (client_id, name, redirect_uris, scopes) VALUES ('app_test', 'Tool', '["https://tool.example/cb"]', '*')`)
	p := oauthAuthorizeParams{ClientID: "app_test", RedirectURI: "https://tool.example/cb", State: "st", Scope: "*",
		CodeChallenge: oauthPKCEChallenge("verifier-verifier-verifier-verifier-verifier-1"), CodeChallengeMethod: "S256"}
	return url.Values{"response_type": {"code"}, "client_id": {p.ClientID}, "redirect_uri": {p.RedirectURI}, "state": {p.State}, "scope": {p.Scope},
		"code_challenge": {p.CodeChallenge}, "code_challenge_method": {"S256"}, "decision": {"approve"},
		"consent": {mintOAuthConsent(appOAuthSubject(GetSessionFromDB(f.app.DB, f.sid)), p, time.Now())}}
}

func (f *credentialFixture) approve(form url.Values) *httptest.ResponseRecorder {
	return f.postForm("/oauth/authorize", form)
}

func (f *credentialFixture) postForm(path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://"+testRP+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: f.sid})
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// A request that passed its session check waits for the reset that is being
// stored. An approval written after it turns into a lasting API token, and a
// deletion cannot be undone.
func TestAPasswordResetBeatsARequestWaitingToBeStored(t *testing.T) {
	account := func(f *credentialFixture) string {
		return gateScalar(f.t, f.app, "SELECT COALESCE(email,'gone')||' '||COALESCE(first_name,'')||' '||(SELECT count(*) FROM _benmore_oauth_codes) FROM _benmore_users WHERE id=?", f.uid)
	}
	for name, request := range map[string]func(*credentialFixture) func() *httptest.ResponseRecorder{
		"approval": func(f *credentialFixture) func() *httptest.ResponseRecorder {
			form := f.approval()
			return func() *httptest.ResponseRecorder { return f.approve(form) }
		},
		"account deletion": func(f *credentialFixture) func() *httptest.ResponseRecorder {
			mustExecArgs(f.t, f.app.DB, "UPDATE _benmore_users SET role='' WHERE id=?", f.uid) // not the last admin
			return func() *httptest.ResponseRecorder {
				return f.browse("POST", "/settings/delete-account", `{"confirm":"DELETE"}`, authMintCSRFToken(f.sid), nil)
			}
		},
		"profile edit": func(f *credentialFixture) func() *httptest.ResponseRecorder {
			return func() *httptest.ResponseRecorder {
				return f.browse("PATCH", "/api/_auth/profile", `{"first_name":"Changed"}`, authMintCSRFToken(f.sid), nil)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCredentialFixture(t)
			RegisterAppOAuthProvider(f.mux, f.app)
			appOAuthEnsureTables(f.app)
			send := request(f)
			before := account(f)
			tx, err := f.app.DB.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err := revokePasswordCredentials(tx, f.uid); err != nil {
				t.Fatal(err)
			}
			answered := make(chan *httptest.ResponseRecorder, 1)
			go func() { answered <- send() }()
			select {
			case w := <-answered:
				t.Fatalf("fixture: the request did not wait for the reset: %d %s", w.Code, w.Body.String())
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if w := <-answered; w.Code < 400 || account(f) != before {
				t.Fatalf("answered %d, and the account went from %q to %q", w.Code, before, account(f))
			}
		})
	}
}

// Connecting an outside app through the connector takes two single-use steps,
// and each stores its result after the step was spent. A reset that lands
// between the two ends the account's sign-ins and connections, so neither
// step may write a new one behind it. The trigger is that reset.
func TestAPasswordResetBeatsAConnectorStepInFlight(t *testing.T) {
	reset := func(t *testing.T, f *appMCPOAuthHTTPFixture, kind string) {
		mustExec(t, f.app.DB, `CREATE TRIGGER reset_lands AFTER UPDATE OF used ON _benmore_mcp_authorizations WHEN new.kind='`+kind+`' BEGIN
			DELETE FROM _benmore_sessions WHERE user_id=new.user_id;
			UPDATE _benmore_mcp_grants SET revoked=1 WHERE user_id=new.user_id;
			DELETE FROM _benmore_mcp_authorizations WHERE user_id=new.user_id; END`)
	}
	t.Run("approval", func(t *testing.T) {
		f := newAppMCPOAuthHTTPFixture(t)
		form := appMCPOAuthHTTPConsent(t, f)
		form.Set("decision", "approve")
		reset(t, f, "consent")
		w := f.request(t, "POST", "/oauth/authorize", form, appMCPOAuthHTTPOrigin, "")
		if w.Code != http.StatusForbidden || countRows(t, f.app, "_benmore_mcp_authorizations") != 0 {
			t.Fatalf("an approval survived the reset: %d %s", w.Code, w.Header().Get("Location"))
		}
	})
	t.Run("code exchange", func(t *testing.T) {
		f := newAppMCPOAuthHTTPFixture(t)
		form := appMCPOAuthHTTPConsent(t, f)
		form.Set("decision", "approve")
		w := f.request(t, "POST", "/oauth/authorize", form, appMCPOAuthHTTPOrigin, "")
		callback, _ := url.Parse(w.Header().Get("Location"))
		reset(t, f, "code")
		w = f.request(t, "POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "client_id": f.values["client_id"], "resource": f.values["resource"],
			"code": {callback.Query().Get("code")}, "redirect_uri": f.values["redirect_uri"], "code_verifier": {strings.Repeat("v", 43)}}, "", "")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") || gateScalar(t, f.app, "SELECT count(*) FROM _benmore_mcp_grants WHERE revoked=0") != "0" {
			t.Fatalf("a connection survived the reset: %d", w.Code)
		}
	})
}

// A tool told invalid_grant throws its connection away and the person has to
// connect again, so only a real refusal says that.
func TestConnectorTokenReportsAStorageFaultAsTheServers(t *testing.T) {
	f := newAppMCPOAuthHTTPFixture(t)
	pair := fixtureGrant(t, f.app, f.session.UserID, time.Now())
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"client-fixture"}, "resource": {grantFixtureResource}, "refresh_token": {pair.RefreshToken}}
	mustExec(t, f.app.DB, `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_mcp_credentials BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`)
	w := f.request(t, "POST", "/oauth/token", refresh, "", "")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") || strings.Contains(w.Body.String(), "fixture storage detail") {
		t.Errorf("answered %d %s", w.Code, w.Body.String())
	}
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	if w = f.request(t, "POST", "/oauth/token", refresh, "", ""); w.Code != http.StatusOK {
		t.Errorf("the connection did not survive the fault: %d %s", w.Code, w.Body.String())
	}
}

// A storage fault is the server's, not the person's: these routes answer a
// server error with an id to look it up by, and change nothing.
func TestSignInRoutesReportAStorageFaultAsTheServers(t *testing.T) {
	for _, tc := range []struct {
		name, path, trigger string
		body                func(*credentialFixture) string
	}{
		{"password change", "/settings/password", failNoteAudit, func(*credentialFixture) string {
			return passwordChangeBody()
		}},
		{"account deletion", "/settings/delete-account", failNoteAudit, func(f *credentialFixture) string {
			mustExec(t, f.app.DB, "UPDATE _benmore_users SET role='' WHERE role='admin'") // not the last admin
			return `{"confirm":"DELETE"}`
		}},
		{"token sign-in", "/api/_auth/token", `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_sessions BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`,
			func(*credentialFixture) string {
				return `{"email":"writer@example.com","password":"` + fixturePassword + `"}`
			}},
		{"passkey sign-in", "/api/_auth/passkeys/login", `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_sessions BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`,
			(*credentialFixture).passkeyAssertion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredentialFixture(t)
			body := tc.body(f)
			before, hash := f.credentials(f.uid), f.passwordHash()
			mustExec(t, f.app.DB, tc.trigger)
			w := f.browse("POST", tc.path, body, authMintCSRFToken(f.sid), nil)
			var out struct {
				Error string `json:"error"`
				ID    string `json:"request_id"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusInternalServerError || out.Error == "" || out.ID == "" || strings.Contains(w.Body.String(), "fixture storage detail") {
				t.Errorf("answered %d %s", w.Code, w.Body.String())
			}
			if f.credentials(f.uid) != before || f.passwordHash() != hash {
				t.Errorf("the account went from %s to %s", before, f.credentials(f.uid))
			}
			if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_login_attempts WHERE success=0"); n != "0" {
				t.Errorf("counted as %s failed attempts", n)
			}
		})
	}
}

func TestPasskeySignInNeedsACSRFToken(t *testing.T) {
	f := newCredentialFixture(t)
	assertion := f.passkeyAssertion()
	for path, body := range map[string]string{"/api/_auth/passkeys/login/options": "{}", "/api/_auth/passkeys/login": assertion} {
		if w := f.browse("POST", path, body, "", nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "CSRF") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	if w := f.browse("POST", "/api/_auth/passkeys/login", assertion, authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK {
		t.Errorf("the refusal spent the challenge: %d %s", w.Code, w.Body.String())
	}
}

func TestConfirmingAnEmailReportsAStorageFaultAsTheServers(t *testing.T) {
	f := newCredentialFixture(t)
	ensureEmailChangesTable(f.app.DB)
	const token = "link-token-of-the-confirmation-mail"
	mustExecArgs(t, f.app.DB, `INSERT INTO _benmore_email_changes (token_hash, user_id, new_email, expires_at) VALUES (?, ?, 'next@example.com', ?)`,
		hashResetToken(token), f.uid, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	form := url.Values{"token": {token}}
	if w := f.postForm("/settings/confirm-email", form); w.Code != http.StatusForbidden || gateScalar(t, f.app, "SELECT email FROM _benmore_users WHERE id=?", f.uid) != "writer@example.com" {
		t.Errorf("without a CSRF token: %d", w.Code)
	}
	form.Set("_csrf", authMintCSRFToken(f.sid))
	mustExec(t, f.app.DB, failNoteAudit)
	w := f.postForm("/settings/confirm-email", form)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "request_id") || strings.Contains(w.Body.String(), "fixture storage detail") {
		t.Errorf("answered %d %s", w.Code, w.Body.String())
	}
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	if w = f.postForm("/settings/confirm-email", form); gateScalar(t, f.app, "SELECT email FROM _benmore_users WHERE id=?", f.uid) != "next@example.com" {
		t.Errorf("the link did not survive the fault: %d %s", w.Code, w.Body.String())
	}
	f.silent(t, "email confirmed")
}

// Opening a mailed link while the database cannot be read is not an expired
// link, and it must not use the link up.
func TestOpeningAnEmailLinkReportsAStorageFault(t *testing.T) {
	f := newCredentialFixture(t)
	db := f.app.DB
	ensureEmailChangesTable(db)
	const token = "link-token-of-the-confirmation-mail"
	mustExecArgs(t, db, `INSERT INTO _benmore_email_changes (token_hash, user_id, new_email, expires_at) VALUES (?, ?, 'next@example.com', ?)`,
		hashResetToken(token), f.uid, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	mustExecArgs(t, db, `INSERT INTO _benmore_password_resets (email, token, expires_at, used, type) VALUES ('writer@example.com', ?, datetime('now', '+1 hour'), 0, 'verify')`, hashResetToken(token))
	open := func(path, what string) {
		t.Helper()
		w := f.browse("GET", path+"?token="+token, "", "", nil)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Open the link again") || strings.Contains(w.Body.String(), "no such") {
			t.Errorf("%s: %d %s %s", what, w.Code, w.Header().Get("Location"), w.Body.String())
		}
	}
	mustExec(t, db, `ALTER TABLE _benmore_email_changes RENAME COLUMN new_email TO moved`)
	open("/settings/confirm-email", "email change link")
	mustExec(t, db, `ALTER TABLE _benmore_users RENAME COLUMN password_hash TO moved`)
	open(f.app.Paths.VerifyEmail, "account behind the verification link")
	if used := gateScalar(t, f.app, `SELECT used FROM _benmore_password_resets WHERE type='verify'`); used != "0" {
		t.Error("the link was used up without verifying the account")
	}
	mustExec(t, db, `ALTER TABLE _benmore_password_resets RENAME COLUMN email TO moved`)
	open(f.app.Paths.VerifyEmail, "verification link")
}

func (f *credentialFixture) passwordHash() string {
	f.t.Helper()
	return gateScalar(f.t, f.app, "SELECT COALESCE(password_hash,'') FROM _benmore_users WHERE id=?", f.uid)
}

// passkeyAssertion adds a passkey to the account and signs a sign-in with it.
func (f *credentialFixture) passkeyAssertion() string {
	f.t.Helper()
	auth := newTestAuthenticator(f.t, false)
	begin := func(path string) []byte {
		w := f.browse("POST", path, `{"password":"`+fixturePassword+`"}`, authMintCSRFToken(f.sid), nil)
		var options struct{ Challenge string }
		if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil || w.Code != http.StatusOK {
			f.t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		challenge, _ := b64url(options.Challenge)
		return challenge
	}
	clientData, attestation := auth.create(testRP, testOrigin, begin("/api/_auth/passkeys/register/options"), webauthnFlagUP|webauthnFlagUV|webauthnFlagAT)
	credential := func(response map[string]any) string {
		raw, _ := json.Marshal(map[string]any{"id": b64urlEncode(auth.credID), "rawId": b64urlEncode(auth.credID), "type": "public-key", "response": response})
		return string(raw)
	}
	if w := f.browse("POST", "/api/_auth/passkeys/register", credential(map[string]any{"clientDataJSON": b64urlEncode(clientData), "attestationObject": b64urlEncode(attestation)}),
		authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK {
		f.t.Fatalf("passkey register: %d %s", w.Code, w.Body.String())
	}
	clientData, authData, signature := auth.get(testRP, testOrigin, begin("/api/_auth/passkeys/login/options"), webauthnFlagUP|webauthnFlagUV)
	return credential(map[string]any{"clientDataJSON": b64urlEncode(clientData), "authenticatorData": b64urlEncode(authData), "signature": b64urlEncode(signature),
		"userHandle": b64urlEncode(passkeyUserHandle(f.app, f.uid))})
}

// The preview password page is open to everyone, so many guesses can arrive
// at once: they share one limit, and the count is never read unguarded.
func TestPreviewPasswordGuessesShareOneLimit(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	mux := http.NewServeMux()
	RegisterDemoLoginRoute(mux, app, "right-password")
	guess := func(password string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/_demo/login", strings.NewReader(url.Values{"password": {password}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "198.51.100.77:1"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	t.Cleanup(func() { demoTracker.mu.Lock(); clear(demoTracker.attempts); demoTracker.mu.Unlock() })
	if w := guess("right-password"); w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		t.Fatalf("the right password: %d", w.Code)
	}
	var wrong atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if strings.Contains(guess("wrong").Body.String(), "Incorrect password.") {
				wrong.Add(1)
			}
		})
	}
	wg.Wait()
	if wrong.Load() != 2 { // the third answer already says the address is locked
		t.Errorf("%d guesses were answered as open tries, want 2", wrong.Load())
	}
	if w := guess("right-password"); w.Code == http.StatusSeeOther {
		t.Error("a locked address got in")
	}
}

// Every settings route a signed-in person uses to change their own account:
// what it refuses, whose account it touches, and what it records.
func TestAccountSettingsRouteContracts(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body, action, trigger string
	}{
		{"password", "POST", "/settings/password", passwordChangeBody(), "password_change", failNoteAudit},
		{"email", "POST", "/settings/profile", `{"email":"next@example.com","current_password":"` + fixturePassword + `"}`, accountAuditEmailChangeRequest, failNoteAudit},
		{"email by API", "PATCH", "/api/_auth/profile", `{"email":"next@example.com","current_password":"` + fixturePassword + `"}`, accountAuditEmailChangeRequest, failNoteAudit},
		{"profile", "PATCH", "/api/_auth/profile", `{"first_name":"Changed"}`, "", `CREATE TRIGGER fail_write BEFORE UPDATE OF first_name ON _benmore_users BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`},
		{"passkey options", "POST", "/api/_auth/passkeys/register/options", `{"password":"` + fixturePassword + `"}`, "", ""},
		{"delete", "POST", "/settings/delete-account", `{"confirm":"DELETE"}`, "account_purge", failNoteAudit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredentialFixture(t)
			ensureEmailChangesTable(f.app.DB)
			EnsureLoginAttemptsTable(f.app.DB)
			mail := captureSMTP(t, f.app)
			f.app.Design = &DesignConfig{SEO: map[string]string{"url": testOrigin}}
			mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='' WHERE id=?", f.uid) // not the last admin
			account := func(id int64) string {
				return f.credentials(id) + gateScalar(t, f.app, `SELECT ' '||COALESCE(email,'gone')||' '||COALESCE(first_name,'')||' '||COALESCE(password_hash,'')||' '||
					(SELECT count(*) FROM _benmore_email_changes WHERE user_id=u.id) FROM _benmore_users u WHERE id=?`, id)
			}
			before, peer := account(f.uid), account(f.peerID)
			recorded := func() string {
				return gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=?", tc.action)
			}
			if w := f.browse(tc.method, tc.path, tc.body, "", nil); w.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(w.Body.String()), "csrf") {
				t.Errorf("without a CSRF token: %d %s", w.Code, w.Body.String())
			}
			if w := f.sendMutation(tc.method, tc.path, tc.body, f.readOnly, ""); w.Code != http.StatusForbidden {
				t.Errorf("with a narrowed token: %d %s", w.Code, w.Body.String())
			}
			if tc.trigger != "" {
				mustExec(t, f.app.DB, tc.trigger)
				w := f.browse(tc.method, tc.path, tc.body, authMintCSRFToken(f.sid), nil)
				if w.Code < 500 || strings.Contains(w.Body.String(), "fixture storage detail") || !strings.Contains(w.Body.String(), `"request_id"`) {
					t.Errorf("with storage failing: %d %s", w.Code, w.Body.String())
				}
				mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
			}
			if got := account(f.uid); got != before || recorded() != "0" {
				t.Fatalf("a refused request changed the account from %s to %s", before, got)
			}
			if w := f.browse(tc.method, tc.path, tc.body, authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK && w.Code != http.StatusAccepted {
				t.Fatalf("the change: %d %s", w.Code, w.Body.String())
			}
			if tc.action == accountAuditEmailChangeRequest {
				<-mail
			}
			if tc.name != "passkey options" && account(f.uid) == before {
				t.Error("the change was not stored")
			}
			if tc.action != "" && recorded() != "1" {
				t.Errorf("%s recorded %s times", tc.action, recorded())
			}
			if got := account(f.peerID); got != peer {
				t.Errorf("another account went from %s to %s", peer, got)
			}
			f.silent(t, tc.name)
		})
	}
}

// The routes that sign someone in or connect an outside app: a storage fault
// is a server error with a request id and no detail, the next try works, and
// nobody else's live connection hears of either.
func TestSignInRouteContracts(t *testing.T) {
	asJSON := func(path, body string) func(*credentialFixture) *httptest.ResponseRecorder {
		return func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.browse("POST", path, body, authMintCSRFToken(f.sid), nil)
		}
	}
	noInsert := func(table string) string {
		return "CREATE TRIGGER fail_write BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END"
	}
	for _, tc := range []struct {
		name, trigger string
		want          int
		send          func(*credentialFixture) *httptest.ResponseRecorder
	}{
		{"token sign-in", noInsert("_benmore_sessions"), http.StatusOK, asJSON("/api/_auth/token", `{"email":"writer@example.com","password":"`+fixturePassword+`"}`)},
		{"passkey sign-in", noInsert("_benmore_sessions"), http.StatusOK, func(f *credentialFixture) *httptest.ResponseRecorder {
			return asJSON("/api/_auth/passkeys/login", f.passkeyAssertion())(f)
		}},
		{"temporary password replaced", failNoteAudit, http.StatusOK, func(f *credentialFixture) *httptest.ResponseRecorder {
			mustExecArgs(f.t, f.app.DB, "UPDATE _benmore_users SET password_change_required=1 WHERE id=?", f.uid)
			return asJSON(passwordChangeAPIPath, passwordChangeBody())(f)
		}},
		{"outside app registered", noInsert("_benmore_oauth_clients"), http.StatusCreated, asJSON("/oauth/register", `{"client_name":"Tool","redirect_uris":["https://tool.example/cb"]}`)},
		{"outside app approved", noInsert("_benmore_oauth_codes"), http.StatusFound, func(f *credentialFixture) *httptest.ResponseRecorder { return f.approve(f.approval()) }},
		{"code exchanged", noInsert("_benmore_api_tokens"), http.StatusOK, func(f *credentialFixture) *httptest.ResponseRecorder {
			callback, _ := url.Parse(f.approve(f.approval()).Header().Get("Location"))
			return f.postForm("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "client_id": {"app_test"},
				"redirect_uri": {"https://tool.example/cb"}, "code_verifier": {"verifier-verifier-verifier-verifier-verifier-1"}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredentialFixture(t)
			RegisterAppOAuthProvider(f.mux, f.app)
			appOAuthEnsureTables(f.app)
			f.approval() // the outside app exists
			mustExec(t, f.app.DB, tc.trigger)
			w := tc.send(f)
			if w.Code != http.StatusInternalServerError || w.Header().Get(requestIDHeader) == "" || strings.Contains(w.Body.String(), "fixture storage detail") {
				t.Errorf("with storage failing: %d %s", w.Code, w.Body.String())
			}
			mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
			if w = tc.send(f); w.Code != tc.want || strings.Contains(w.Header().Get("Location"), "error=") {
				t.Errorf("the next try: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
			}
			if tc.name == "code exchanged" { // once: the token of the failed try was never made
				if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=? AND user_id=? AND new_values LIKE '%oauth: Tool%'", accountAuditAPITokenCreated, f.uid); n != "1" {
					t.Errorf("the token's creation is recorded %s times", n)
				}
			}
			f.silent(t, tc.name)
		})
	}
}
