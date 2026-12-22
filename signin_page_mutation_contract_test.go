//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const failSessionInsert = `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_sessions BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`

// nextPassword is a new password that passes the policy, made here so that no
// secret scanner reads it as a real one.
func nextPassword() string { return "Fx!" + strings.Repeat("next", 3) + "9" }

// newPageFixture is an app with its sign-in pages. Mail goes to sent.
func newPageFixture(t *testing.T) (f *credentialFixture, sent *[]string) {
	t.Helper()
	f = newCredentialFixture(t)
	EnsurePasswordResetsTable(f.app.DB)
	f.app.Design = &DesignConfig{Auth: map[string]string{}, SEO: map[string]string{"url": "https://" + testRP}}
	sent = &[]string{}
	orig := sendVerificationEmail
	sendVerificationEmail = func(_ *App, to, _, _ string) error { *sent = append(*sent, to); return nil }
	t.Cleanup(func() { sendVerificationEmail = orig })
	return f, sent
}

// link stores an emailed link for the account and returns its token.
func (f *credentialFixture) link(kind, email string) string {
	f.t.Helper()
	token := generateToken(16)
	mustExecArgs(f.t, f.app.DB, "INSERT INTO _benmore_password_resets (token,email,expires_at,type) VALUES (?,?,?,?)", hashResetToken(token), email, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), kind)
	return token
}

// givesSession reports whether the answer sets a session cookie, and
// endsSession whether it takes one away.
func givesSession(w *httptest.ResponseRecorder) (gives, ends bool) {
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, sessionCookieName) {
			gives, ends = gives || c.MaxAge >= 0, ends || c.MaxAge < 0
		}
	}
	return gives, ends
}

// A page that could not store its step says so. It does not report a sign-in,
// a sign-out or a verification that did not happen, and does not blame what
// the person typed.
func TestSignInPagesReportAStorageFaultAsTheServers(t *testing.T) {
	next := nextPassword()
	for _, tc := range []struct {
		name, trigger string
		send          func(*credentialFixture) *httptest.ResponseRecorder
	}{
		{"sign in", failSessionInsert, func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.postForm(f.app.Paths.Login, url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}, "_csrf": {authMintCSRFToken(f.sid)}})
		}},
		{"sign up", failSessionInsert, func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.postForm(f.app.Paths.Signup, url.Values{"email": {"new@example.com"}, "password": {next}, "_csrf": {authMintCSRFToken(f.sid)}})
		}},
		{"sign out", `CREATE TRIGGER fail_write BEFORE DELETE ON _benmore_sessions BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.postForm(f.app.Paths.Logout, url.Values{"_csrf": {authMintCSRFToken(f.sid)}})
		}},
		{"reset the password", failNoteAudit, func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.postForm(f.app.Paths.ResetPassword, url.Values{"token": {f.link("reset", "writer@example.com")}, "password": {next}, "confirm": {next}})
		}},
		{"verify the address", `CREATE TRIGGER fail_write BEFORE DELETE ON _benmore_sessions BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, func(f *credentialFixture) *httptest.ResponseRecorder {
			mustExecArgs(f.t, f.app.DB, "UPDATE _benmore_users SET verified=0 WHERE id=?", f.uid)
			return f.postForm(f.app.Paths.VerifyEmail, url.Values{"token": {f.link("verify", "writer@example.com")}, "password": {fixturePassword}, "_csrf": {authMintCSRFToken(f.sid)}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newPageFixture(t)
			before, hash := f.credentials(f.uid), f.passwordHash()
			mustExec(t, f.app.DB, tc.trigger)
			w := tc.send(f)
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "request_id") && w.Header().Get(requestIDHeader) == "" || strings.Contains(w.Body.String(), "fixture storage detail") {
				t.Errorf("answered %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
			}
			if gives, ends := givesSession(w); gives || ends {
				t.Errorf("changed the session cookie: %v", w.Result().Cookies())
			}
			if f.credentials(f.uid) != before || f.passwordHash() != hash {
				t.Errorf("the account went from %s to %s", before, f.credentials(f.uid))
			}
			if tc.name == "verify the address" && gateScalar(t, f.app, "SELECT verified||(SELECT used FROM _benmore_password_resets) FROM _benmore_users WHERE id=?", f.uid) != "00" {
				t.Error("the address was verified while the account's other sign-ins stayed, or the link was spent")
			}
			if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_login_attempts WHERE success=0"); n != "0" {
				t.Errorf("counted as %s failed attempts", n)
			}
		})
	}
}

// A sign-in the database could not look up is no wrong password: it must not
// lock the account out.
func TestALookupFaultIsNotAWrongPassword(t *testing.T) {
	f, _ := newPageFixture(t)
	csrf := authMintCSRFToken(f.sid)
	mustExec(t, f.app.DB, "ALTER TABLE _benmore_users RENAME COLUMN password_hash TO password_hash_gone")
	w := f.postForm(f.app.Paths.Login, url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}, "_csrf": {csrf}})
	if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_login_attempts WHERE success=0"); w.Code != http.StatusInternalServerError || n != "0" {
		t.Errorf("answered %d %s, %s failed attempts", w.Code, w.Body.String(), n)
	}
}

// The only link a sign-up gets is mailed once it is stored, or the person is
// told to look for a link that cannot work.
func TestSignUpMailsOnlyALinkItStored(t *testing.T) {
	f, sent := newPageFixture(t)
	f.app.Design.Auth["verify_email"], f.app.Design.Auth["require_verified"] = "true", "true"
	signUp := func(email string) string {
		return f.postForm(f.app.Paths.Signup, url.Values{"email": {email}, "password": {nextPassword()}, "_csrf": {authMintCSRFToken(f.sid)}}).Body.String()
	}
	if body := signUp("one@example.com"); len(*sent) != 1 || !strings.Contains(body, unverifiedSignupLinkMessage) {
		t.Fatalf("control: mailed %v, %s", *sent, body)
	}
	mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_password_resets BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
	if body := signUp("two@example.com"); len(*sent) != 1 || strings.Contains(body, unverifiedSignupLinkMessage) {
		t.Errorf("mailed %v, %s", *sent, body)
	}
}

// A sign-in that cannot read whether the account has a second factor stops.
// Taking the fault for "none" would sign in on the password alone.
func TestSignInStopsWhenTheSecondFactorCannotBeRead(t *testing.T) {
	login, err := json.Marshal(map[string]string{"email": "writer@example.com", "password": fixturePassword})
	if err != nil {
		t.Fatal(err)
	}
	for name, send := range map[string]func(*credentialFixture) *httptest.ResponseRecorder{
		"page": func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.postForm(f.app.Paths.Login, url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}, "_csrf": {authMintCSRFToken(f.sid)}})
		},
		"token": func(f *credentialFixture) *httptest.ResponseRecorder {
			return f.browse("POST", "/api/_auth/token", string(login), "", nil)
		},
		"social": func(f *credentialFixture) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			if !oauthMFAGate(w, httptest.NewRequest("GET", "https://"+testRP+"/auth/oauth/callback", nil), f.app, f.uid, "writer@example.com", "") {
				f.t.Error("a social sign-in went on to its session")
			}
			return w
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := newPageFixture(t)
			mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET totp_secret='JBSWY3DPEHPK3PXP' WHERE id=?", f.uid)
			before := f.credentials(f.uid)
			if w := send(f); strings.Contains(w.Body.String(), `"token"`) || f.credentials(f.uid) == "" {
				t.Fatalf("control: %d %s", w.Code, w.Body.String())
			} else if gives, _ := givesSession(w); gives {
				t.Fatal("control: signed in without the second factor")
			}
			mustExec(t, f.app.DB, "ALTER TABLE _benmore_users RENAME COLUMN totp_secret TO totp_secret_gone")
			w := send(f)
			gives, _ := givesSession(w)
			if gives || strings.Contains(w.Body.String(), `"token"`) || w.Code < 500 && name != "social" {
				t.Errorf("answered %d %s (session cookie: %v)", w.Code, w.Body.String(), gives)
			}
			if sessions := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_sessions WHERE user_id=?", f.uid); sessions != "1" {
				t.Errorf("the account went from %s to %s sessions", before, sessions)
			}
		})
	}
}

// Each page changes nothing for a request without its proof that the person's
// own page sent it, then changes the one account it is about. Nobody's live
// connection hears of either.
func TestSignInPageContracts(t *testing.T) {
	next := nextPassword()
	login := url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}}
	// step starts a sign-in and returns the code page's form.
	step := func(f *credentialFixture, kind string) url.Values {
		f.t.Helper()
		code, token := generateToken(3), ""
		if kind == flowCookieOTP {
			mustExecArgs(f.t, f.app.DB, "INSERT INTO _benmore_otp (email,code,expires_at) VALUES ('writer@example.com',?,?)", code, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			token = mintSignInChallenge(f.app, tempCookieOTP, f.uid, "writer@example.com", "writer@example.com")
		} else {
			hash, err := generateBcryptHash([]byte(code))
			if err != nil {
				f.t.Fatal(err)
			}
			mustExecArgs(f.t, f.app.DB, "UPDATE _benmore_users SET totp_secret='JBSWY3DPEHPK3PXP', backup_codes=? WHERE id=?", `["`+string(hash)+`"]`, f.uid)
			token = mintSignInChallenge(f.app, tempCookieMFA, f.uid, "writer@example.com", "")
		}
		w := httptest.NewRecorder()
		setFlowCookie(w, kind, token, !f.app.DevMode, 300)
		f.cookies[kind] = w.Result().Cookies()[0]
		return url.Values{"code": {code}}
	}
	for _, tc := range []struct {
		name   string
		path   func(*AuthPaths) string
		proof  string // "token", "origin" or "link"
		form   func(*credentialFixture) url.Values
		effect string // a count that goes from 0 to 1
		signs  bool   // sets a session cookie
	}{
		{"sign in", func(p *AuthPaths) string { return p.Login }, "token", func(*credentialFixture) url.Values { return login },
			"SELECT count(*) FROM _benmore_audit_log WHERE action='sign_in' AND user_id=1", true},
		{"sign up", func(p *AuthPaths) string { return p.Signup }, "token", func(*credentialFixture) url.Values {
			return url.Values{"email": {"new@example.com"}, "password": {next}, "role": {"admin"}}
		}, "SELECT count(*) FROM _benmore_users u JOIN _benmore_audit_log a ON a.user_id=u.id AND a.action='sign_in' WHERE u.email='new@example.com' AND u.role<>'admin'", true},
		{"sign out", func(p *AuthPaths) string { return p.Logout }, "token", func(*credentialFixture) url.Values { return url.Values{} },
			"SELECT count(*)=0 FROM _benmore_sessions WHERE user_id=1", false},
		{"forgot password", func(p *AuthPaths) string { return p.ForgotPassword }, "token", func(*credentialFixture) url.Values { return url.Values{"email": {"writer@example.com"}} },
			"SELECT count(*) FROM _benmore_password_resets WHERE type='reset' AND email='writer@example.com'", false},
		{"verify email", func(p *AuthPaths) string { return p.VerifyEmail }, "token", func(f *credentialFixture) url.Values {
			mustExecArgs(f.t, f.app.DB, "UPDATE _benmore_users SET verified=0 WHERE id=?", f.uid)
			return url.Values{"token": {f.link("verify", "writer@example.com")}, "password": {fixturePassword}}
		}, "SELECT verified AND NOT EXISTS (SELECT 1 FROM _benmore_sessions WHERE user_id=1) FROM _benmore_users WHERE id=1", false},
		{"reset the password", func(p *AuthPaths) string { return p.ResetPassword }, "link", func(f *credentialFixture) url.Values {
			return url.Values{"token": {f.link("reset", "writer@example.com")}, "password": {next}, "confirm": {next}}
		}, "SELECT count(*) FROM _benmore_audit_log WHERE action='password_reset' AND user_id=1 AND NOT EXISTS (SELECT 1 FROM _benmore_sessions WHERE user_id=1)", false},
		{"emailed code", func(p *AuthPaths) string { return p.VerifyOTP }, "origin", func(f *credentialFixture) url.Values { return step(f, flowCookieOTP) },
			"SELECT count(*) FROM _benmore_audit_log WHERE action='sign_in' AND user_id=1", true},
		{"second factor", func(p *AuthPaths) string { return p.VerifyMFA }, "origin", func(f *credentialFixture) url.Values { return step(f, flowCookieMFA) },
			"SELECT count(*) FROM _benmore_audit_log WHERE action='sign_in' AND user_id=1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newPageFixture(t)
			orig := dispatchAuthEmail
			dispatchAuthEmail = func(func()) {}
			t.Cleanup(func() { dispatchAuthEmail = orig })
			f.app.Design.Auth[signInAuditKey] = "true"
			EnsureAuditLogTable(f.app.DB)
			RegisterMFALoginRoute(f.mux, f.app)
			path, form := tc.path(f.app.Paths), tc.form(f)
			peer := f.credentials(f.peerID) + gateScalar(t, f.app, "SELECT password_hash||verified FROM _benmore_users WHERE id=?", f.peerID)
			before := f.credentials(f.uid)
			send := func(site string) *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", "https://"+testRP+path, strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Sec-Fetch-Site", site)
				r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: f.sid})
				for _, c := range f.cookies {
					r.AddCookie(c)
				}
				w := httptest.NewRecorder()
				f.mux.ServeHTTP(w, r)
				return w
			}
			refused := "same-origin"
			if tc.proof == "origin" {
				refused = "same-site" // another app under the same domain
			}
			link := form.Get("token")
			if tc.proof == "link" {
				form.Set("token", "not-the-link")
			}
			w := send(refused)
			gives, ends := givesSession(w)
			if gives || ends || gateScalar(t, f.app, tc.effect) != "0" || f.credentials(f.uid) != before {
				t.Fatalf("without its %s: %d %s", tc.proof, w.Code, w.Header().Get("Location"))
			}
			if tc.proof == "link" {
				form.Set("token", link) // the page sends no CSRF token
			} else {
				form.Set("_csrf", authMintCSRFToken(f.sid))
			}
			w = send("same-origin")
			if gives, _ := givesSession(w); gateScalar(t, f.app, tc.effect) != "1" || gives != tc.signs {
				t.Errorf("the step: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
			}
			if got := f.credentials(f.peerID) + gateScalar(t, f.app, "SELECT password_hash||verified FROM _benmore_users WHERE id=?", f.peerID); got != peer {
				t.Errorf("another account went from %s to %s", peer, got)
			}
			f.silent(t, tc.name)
		})
	}
}

// The code steps meet a fault as every other page does, with the half-finished
// sign-in and its code left for the next try.
func TestCodeStepsReportAStorageFaultAsTheServers(t *testing.T) {
	for name, table := range map[string]string{"half-finished sign-in unreadable": "_benmore_signin_challenges", "code unreadable": "_benmore_otp"} {
		t.Run(name, func(t *testing.T) {
			f, _ := newPageFixture(t)
			mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_otp (email,code,expires_at) VALUES ('writer@example.com','123456',?)", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			token := mintSignInChallenge(f.app, tempCookieOTP, f.uid, "writer@example.com", "writer@example.com")
			post := func() *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", "https://"+testRP+f.app.Paths.VerifyOTP, strings.NewReader("code=123456"))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Accept", "application/json")
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				c := httptest.NewRecorder()
				setFlowCookie(c, flowCookieOTP, token, !f.app.DevMode, 300)
				r.AddCookie(c.Result().Cookies()[0])
				w := httptest.NewRecorder()
				f.mux.ServeHTTP(w, r)
				return w
			}
			mustExec(t, f.app.DB, "ALTER TABLE "+table+" RENAME TO gone")
			if w := post(); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "no such table") {
				t.Errorf("answered %d %s", w.Code, w.Body.String())
			}
			mustExec(t, f.app.DB, "ALTER TABLE gone RENAME TO "+table)
			if gives, _ := givesSession(post()); !gives {
				t.Error("the next try did not sign in")
			}
		})
	}
}
