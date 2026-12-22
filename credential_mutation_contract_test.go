//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// credentialFixture is an account with a browser session, its password, and
// the routes that add, change and remove its credentials.
type credentialFixture struct {
	*noteMutationFixture
	t       *testing.T
	cookies map[string]*http.Cookie // the sign-in step cookies it holds
}

func newCredentialFixture(t *testing.T) *credentialFixture {
	t.Helper()
	f := &credentialFixture{noteMutationFixture: newConsoleFixture(t), t: t, cookies: map[string]*http.Cookie{}}
	hash, err := bcrypt.GenerateFromPassword([]byte(fixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET password_hash=?", string(hash))
	f.app.Paths = DiscoverAuthPaths(nil)
	RegisterAuthRoutes(f.mux, f.app)
	RegisterMFARoutes(f.mux, f.app)
	RegisterSettingsRoutes(f.mux, f.app)
	RegisterOAuthTokensAPI(f.mux, f.app)
	RegisterPasskeyRoutes(f.mux, f.app)
	return f
}

// browse sends a request from the account's browser. during, when set, runs
// once the server starts to read the body, after the caller was identified.
func (f *credentialFixture) browse(method, path, body, csrf string, during func()) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if during != nil {
		r = httptest.NewRequest(method, path, &endingBody{strings.NewReader(body), during})
	}
	r.Host = testRP
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: f.sid})
	for _, c := range f.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	requestSessionCacheMiddleware(f.mux).ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge >= 0 && c.Name != sessionCookieNameFor(!f.app.DevMode) {
			f.cookies[c.Name] = c
		}
	}
	return w
}

// newPasskey runs the options step and returns the registration to send.
func (f *credentialFixture) newPasskey() string {
	f.t.Helper()
	w := f.browse("POST", "/api/_auth/passkeys/register/options", `{"password":"`+fixturePassword+`"}`, authMintCSRFToken(f.sid), nil)
	var options struct{ Challenge string }
	if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil || w.Code != http.StatusOK {
		f.t.Fatalf("passkey options: %d %s", w.Code, w.Body.String())
	}
	challenge, _ := b64url(options.Challenge)
	auth := newTestAuthenticator(f.t, false)
	clientData, attestation := auth.create(testRP, testOrigin, challenge, webauthnFlagUP|webauthnFlagUV|webauthnFlagAT)
	raw, _ := json.Marshal(map[string]any{"id": b64urlEncode(auth.credID), "rawId": b64urlEncode(auth.credID), "type": "public-key", "name": "Laptop",
		"response": map[string]any{"clientDataJSON": b64urlEncode(clientData), "attestationObject": b64urlEncode(attestation)}})
	return string(raw)
}

// startFactor begins an enrollment and returns its secret.
func (f *credentialFixture) startFactor() string {
	f.t.Helper()
	w := f.browse("POST", "/api/_auth/mfa/setup", `{"password":"`+fixturePassword+`"}`, authMintCSRFToken(f.sid), nil)
	var out struct{ Secret string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		f.t.Fatalf("mfa setup: %d %s", w.Code, w.Body.String())
	}
	return out.Secret
}

func (f *credentialFixture) code(secret string, step uint64) string {
	return `{"code":"` + totpAt(f.t, secret, step) + `"}`
}

func (f *credentialFixture) pendingFactor() string {
	f.t.Helper()
	return f.code(f.startFactor(), totpStep())
}

// takeBack is what the owner's password reset does: every session and token
// of the account ends, and its passkeys go.
func (f *credentialFixture) takeBack() {
	f.t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("Another-Horse-2"), bcrypt.MinCost)
	if err != nil {
		f.t.Fatal(err)
	}
	tx, err := f.app.DB.Begin()
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE _benmore_users SET password_hash=? WHERE id=?", string(hash), f.uid); err != nil {
		f.t.Fatal(err)
	}
	if err := revokePasswordCredentials(tx, f.uid); err != nil {
		f.t.Fatal(err)
	}
	if _, err := revokeAccountPasskeys(tx, f.uid); err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
}

// credentials is everything that signs the account in or guards the way in.
func (f *credentialFixture) credentials(userID int64) string {
	f.t.Helper()
	return gateScalar(f.t, f.app, `SELECT (SELECT count(*) FROM _benmore_sessions WHERE user_id=?1) || ' sessions, ' ||
		(SELECT count(*) FROM _benmore_api_tokens WHERE user_id=?1) || ' tokens, ' || (SELECT count(*) FROM _benmore_passkeys WHERE user_id=?1) || ' passkeys, factor ' ||
		(SELECT CASE WHEN COALESCE(totp_secret,'')='' THEN 'none' WHEN totp_secret LIKE 'pending:%' THEN 'pending' ELSE 'active' END FROM _benmore_users WHERE id=?1)`, userID)
}

// A reset must be the end of whoever held the old session: a request of
// theirs still being sent leaves no way back in, and does not turn on a
// second factor the owner does not have.
func TestAPasswordResetBeatsACredentialRequestInFlight(t *testing.T) {
	plain := func(body string) func(*credentialFixture) string {
		return func(*credentialFixture) string { return body }
	}
	for _, tc := range []struct {
		name, path, after string
		body              func(*credentialFixture) string
	}{
		{"API token", "/api/_auth/api-tokens", "0 sessions, 0 tokens, 0 passkeys, factor none", plain(`{"name":"ci","scopes":"*"}`)},
		{"passkey", "/api/_auth/passkeys/register", "0 sessions, 0 tokens, 0 passkeys, factor none", (*credentialFixture).newPasskey},
		{"passkey options", "/api/_auth/passkeys/register/options", "0 sessions, 0 tokens, 0 passkeys, factor none", plain(`{}`)},
		{"second factor setup", "/api/_auth/mfa/setup", "0 sessions, 0 tokens, 0 passkeys, factor none", plain(`{"password":"` + fixturePassword + `"}`)},
		{"second factor", "/api/_auth/mfa/verify", "0 sessions, 0 tokens, 0 passkeys, factor pending", (*credentialFixture).pendingFactor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredentialFixture(t)
			body := tc.body(f)
			w := f.browse("POST", tc.path, body, authMintCSRFToken(f.sid), f.takeBack)
			if w.Code < 400 || w.Code >= 500 {
				t.Errorf("answered %d %s", w.Code, w.Body.String())
			}
			if got := f.credentials(f.uid); got != tc.after {
				t.Errorf("the account has %s, want %s", got, tc.after)
			}
		})
	}
}

// Each route that adds or removes a credential refuses a request without a
// CSRF token and a narrowed credential, stores the change only with its audit
// row, leaves other accounts alone, and tells no live subscriber.
func TestCredentialRouteContracts(t *testing.T) {
	fixed := func(body string) func(*credentialFixture) string {
		return func(*credentialFixture) string { return body }
	}
	// seed stores one row for the account and returns its id.
	seed := func(query string) func(*credentialFixture) string {
		return func(f *credentialFixture) string {
			mustExecArgs(f.t, f.app.DB, query, f.uid)
			return gateScalar(f.t, f.app, "SELECT last_insert_rowid()")
		}
	}
	const passkeyRow = "INSERT INTO _benmore_passkeys (user_id,credential_id,public_key,alg,name) VALUES (?,'cred',x'00',-7,'Laptop')"
	for _, tc := range []struct {
		name, method, path, action string
		target                     func(*credentialFixture) string // the {id} in path, a row of the account's own
		body                       func(*credentialFixture) func() string
	}{
		{name: "API token mint", method: "POST", path: "/api/_auth/api-tokens", action: accountAuditAPITokenCreated,
			body: func(*credentialFixture) func() string { return func() string { return `{"name":"ci","scopes":"*"}` } }},
		{name: "API token revoke", method: "DELETE", path: "/api/_auth/api-tokens/", action: accountAuditAPITokenRevoked,
			target: seed("INSERT INTO _benmore_api_tokens (user_id,name,token_hash,scopes) VALUES (?,'old','fixture-hash','*')")},
		{name: "session revoke", method: "DELETE", path: "/api/_auth/sessions/", action: accountAuditSessionRevoked,
			target: func(f *credentialFixture) string {
				return sessionOpaqueID(sessionStorageKey(CreateSession(f.app.DB, f.uid, "writer@example.com", "", time.Hour)))
			}},
		{name: "provider disconnect", method: "DELETE", path: "/api/_auth/oauth-tokens/", action: accountAuditOAuthDisconnected,
			target: func(f *credentialFixture) string {
				seed("INSERT INTO _benmore_oauth_tokens (user_id,provider,access_token) VALUES (?,'google','fixture')")(f)
				return "google"
			}},
		{name: "passkey add", method: "POST", path: "/api/_auth/passkeys/register", action: accountAuditPasskeyAdded,
			body: func(f *credentialFixture) func() string { return f.newPasskey }},
		{name: "passkey remove", method: "DELETE", path: "/api/_auth/passkeys/", action: accountAuditPasskeyRemoved, target: seed(passkeyRow)},
		{name: "passkeys remove all", method: "DELETE", path: "/api/_auth/passkeys", action: accountAuditPasskeysRemovedAll,
			body: func(f *credentialFixture) func() string { seed(passkeyRow)(f); return func() string { return "" } }},
		{name: "second factor setup", method: "POST", path: "/api/_auth/mfa/setup", action: accountAuditMFACodesGenerated,
			body: func(*credentialFixture) func() string {
				return func() string { return `{"password":"` + fixturePassword + `"}` }
			}},
		{name: "second factor on", method: "POST", path: "/api/_auth/mfa/verify", action: accountAuditMFAEnrolled,
			body: func(f *credentialFixture) func() string {
				body := f.pendingFactor()
				return func() string { return body }
			}},
		{name: "second factor off", method: "POST", path: "/api/_auth/mfa/disable", action: accountAuditMFARemoved,
			body: func(f *credentialFixture) func() string {
				secret, step := f.startFactor(), totpStep()
				if w := f.browse("POST", "/api/_auth/mfa/verify", f.code(secret, step-1), authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK {
					f.t.Fatalf("mfa verify: %d %s", w.Code, w.Body.String())
				}
				return func() string { return f.code(secret, step) }
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredentialFixture(t)
			path, body := tc.path, fixed("")
			if tc.target != nil {
				path += tc.target(f)
			}
			if tc.body != nil {
				next := tc.body(f)
				body = func(*credentialFixture) string { return next() }
			}
			connected := "SELECT count(*) FROM _benmore_oauth_tokens"
			state := func() string { return f.credentials(f.uid) + ", providers " + gateScalar(t, f.app, connected) }
			before, peer := state(), f.credentials(f.peerID)
			recorded := func() string {
				return gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=? AND user_id=?", tc.action, f.uid)
			}
			audited := recorded()
			unchanged := func(why string) {
				t.Helper()
				if got := state(); got != before || recorded() != audited {
					t.Fatalf("%s changed the account from %s to %s", why, before, got)
				}
			}

			if w := f.browse(tc.method, path, body(f), "", nil); w.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(w.Body.String()), "csrf") {
				t.Fatalf("without a CSRF token: %d %s", w.Code, w.Body.String())
			}
			unchanged("a request without a CSRF token")
			if w := f.sendMutation(tc.method, path, body(f), f.readOnly, ""); w.Code != http.StatusForbidden {
				t.Fatalf("with a narrowed token: %d %s", w.Code, w.Body.String())
			}
			unchanged("a narrowed token")
			if tc.target != nil {
				account := *f.noteMutationFixture
				account.sid = f.peerSID
				other := &credentialFixture{noteMutationFixture: &account, t: t, cookies: map[string]*http.Cookie{}}
				if w := other.browse(tc.method, path, "", authMintCSRFToken(f.peerSID), nil); w.Code != http.StatusNotFound {
					t.Fatalf("another account: %d %s", w.Code, w.Body.String())
				}
				unchanged("another account")
			}
			send := body(f)
			before, audited = state(), recorded()
			mustExec(t, f.app.DB, failNoteAudit)
			w := f.browse(tc.method, path, send, authMintCSRFToken(f.sid), nil)
			if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "fixture storage detail") || !strings.Contains(w.Body.String(), `"request_id"`) {
				t.Fatalf("with storage failing: %d %s", w.Code, w.Body.String())
			}
			unchanged("a failed write")
			mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
			if w := f.browse(tc.method, path, body(f), authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK {
				t.Fatalf("the change: %d %s", w.Code, w.Body.String())
			}
			if state() == before || gateScalar(t, f.app, "SELECT count(*)-? FROM _benmore_audit_log WHERE action=? AND user_id=?", audited, tc.action, f.uid) != "1" {
				t.Fatalf("the change is not stored and recorded once: %s", state())
			}
			if got := f.credentials(f.peerID); got != peer {
				t.Fatalf("another account went from %s to %s", peer, got)
			}
			f.silent(t, tc.name)
		})
	}
}
