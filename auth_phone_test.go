//go:build !cli

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	provedPhone  = "+15550100001"
	anotherPhone = "+15550100002"
)

type sentText struct{ To, Body string }

func (s sentText) code() string { return strings.TrimPrefix(s.Body, "Your verification code: ") }

// captureTexts collects the app's text messages; fail makes the provider
// refuse them.
func captureTexts(t *testing.T, app *App) (texts *[]sentText, fail *bool) {
	t.Helper()
	texts, fail = new([]sentText), new(bool)
	SetAppEnv(app.Dir, "SMS_PROVIDER", "webhook")
	SetAppEnv(app.Dir, "SMS_WEBHOOK_URL", testSMSWebhook(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var s sentText
		_ = json.Unmarshal(raw, &s)
		*texts = append(*texts, s)
	})))
	return texts, fail
}

func TestOTPChannelTextsOnlyAProvedNumber(t *testing.T) {
	f := newServedTenants(t, "  otp: true\n  otp_channel: SMS\n", nil)
	texts, _ := captureTexts(t, f.app)
	uid := f.users["lead"]
	signIn := func() (step string) {
		t.Helper()
		w := f.send("", "POST", "/login", `{"email":"lead@example.com","password":"`+fixturePassword+`"}`)
		if out := f.want(w, 200, "sign-in"); out["otp_required"] != true {
			t.Fatalf("no code asked: %v", out)
		}
		for _, c := range w.Result().Cookies() {
			if strings.HasSuffix(c.Name, flowCookieOTP) {
				return c.Name + "=" + c.Value
			}
		}
		t.Fatal("no step cookie")
		return ""
	}
	channel := func() string { return f.text("SELECT channel FROM _benmore_otp WHERE email = 'lead@example.com'") }
	mailed := func(why string) string {
		t.Helper()
		step, had := signIn(), len(*texts)
		if channel() != otpChannelEmail || len(*texts) != had {
			t.Errorf("%s: channel %s, %d texts", why, channel(), len(*texts)-had)
		}
		return step
	}
	mailed("no number")
	f.exec("UPDATE _benmore_users SET phone = ? WHERE id = ?", provedPhone, uid)
	mailed("a number nobody proved")

	sid := f.session("lead", "acme", 0)
	start := `{"phone":"+1 (555) 010-0001","current_password":"` + fixturePassword + `"}`
	f.want(f.send(sid, "POST", "/api/_auth/phone", start), 200, "asking for a code")
	proof := (*texts)[0]
	if proof.To != provedPhone {
		t.Fatalf("texted %q", proof.To)
	}
	mailed("a number whose code was not entered")
	f.want(f.send(sid, "POST", "/api/_auth/phone/verify", `{"phone":"`+provedPhone+`","code":"`+proof.code()+`"}`), 200, "proving the number")
	if out := f.want(f.send(sid, "GET", "/api/_auth/profile", ""), 200, "profile"); out["phone_verified"] != true || out[verifiedPhoneColumn] != nil {
		t.Errorf("profile: %v", out)
	}

	// A texted code signs in and says nothing about the address.
	finish := func(step, code, what string) {
		t.Helper()
		w := f.send("", "POST", "/verify-otp", `{"code":"`+code+`"}`, "Cookie", step)
		if to := w.Header().Get("Location"); w.Code != http.StatusSeeOther || strings.Contains(to, "error=") {
			t.Fatalf("%s: %d %s %s", what, w.Code, to, w.Body.String())
		}
	}
	step := signIn()
	if len(*texts) != 2 || (*texts)[1].To != provedPhone || channel() != otpChannelSMS {
		t.Fatalf("texts %v, channel %s", *texts, channel())
	}
	f.exec("UPDATE _benmore_users SET verified = 0 WHERE id = ?", uid)
	finish(step, (*texts)[1].code(), "the texted code")
	if f.text("SELECT CAST(verified AS TEXT) FROM _benmore_users WHERE id = ?", uid) != "0" {
		t.Error("a texted code verified the email address")
	}
	step = mailed("an address nobody proved")
	finish(step, f.text("SELECT code FROM _benmore_otp WHERE email = 'lead@example.com'"), "the mailed code")
	if f.text("SELECT CAST(verified AS TEXT) FROM _benmore_users WHERE id = ?", uid) != "1" {
		t.Error("a mailed code did not verify the address")
	}

	// A new code goes the same way, three texts to a number in 15 minutes: the
	// one of the proof and two of these. A number changed while the step waits
	// is not texted.
	step = signIn()
	resend := func(what string, status int) {
		t.Helper()
		f.exec("UPDATE _benmore_signin_challenges SET code_sent_at = code_sent_at - 61")
		if w := f.send("", "POST", "/verify-otp/resend", "{}", "Cookie", step); w.Code != status {
			t.Errorf("%s: %d %s", what, w.Code, w.Body.String())
		}
	}
	had := len(*texts)
	resend("a second text", 200)
	resend("a third text", 200)
	resend("a fourth text", http.StatusTooManyRequests)
	if len(*texts) != had+2 || channel() != otpChannelSMS {
		t.Errorf("%d texts, want 2, channel %s", len(*texts)-had, channel())
	}
	f.exec("UPDATE _benmore_users SET phone = ? WHERE id = ?", anotherPhone, uid)
	resend("a number changed while the step waits", 400) // no mail provider here
	if len(*texts) != had+2 || channel() != otpChannelEmail {
		t.Errorf("%d texts, channel %s", len(*texts)-had, channel())
	}

	// Whoever changes the number elsewhere has not proved the new one.
	f.exec("UPDATE _benmore_users SET phone = ? WHERE id = ?", anotherPhone, uid)
	mailed("a number changed since")
}

// The number is a second factor: its proof needs the account's own sign-in
// and password, has limits, and is good for one number of one account.
func TestPhoneProofRouteContracts(t *testing.T) {
	f := newCredentialFixture(t)
	f.app.Design = &DesignConfig{Auth: map[string]string{"otp": "true", "otp_channel": "sms"}}
	texts, fail := captureTexts(t, f.app)
	const start, finish = "/api/_auth/phone", "/api/_auth/phone/verify"
	csrf := authMintCSRFToken(f.sid)
	ask := func(phone string) string {
		return `{"phone":"` + phone + `","current_password":"` + fixturePassword + `"}`
	}
	enter := func(phone, code string) string { return `{"phone":"` + phone + `","code":"` + code + `"}` }
	number := func(id int64) string {
		return gateScalar(t, f.app, "SELECT COALESCE(phone,'')||'/'||COALESCE(verified_phone,'') FROM _benmore_users WHERE id=?", id)
	}
	peer := number(f.peerID)
	refuse := func(why string, w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status || number(f.uid) != "/" {
			t.Errorf("%s: %d %s, number %s; want %d", why, w.Code, w.Body.String(), number(f.uid), status)
		}
	}
	for _, path := range []string{start, finish} {
		refuse(path+" without a CSRF token", f.browse("POST", path, ask(provedPhone), "", nil), 403)
		refuse(path+" with a narrowed token", f.sendMutation("POST", path, ask(provedPhone), f.readOnly, ""), 403)
		refuse(path+" with a bad number", f.browse("POST", path, ask("5550100001"), csrf, nil), 400)
	}
	refuse("no password", f.browse("POST", start, enter(provedPhone, ""), csrf, nil), 400)
	refuse("a wrong password", f.browse("POST", start, strings.Replace(ask(provedPhone), fixturePassword, "wrong", 1), csrf, nil), 403)
	probe := *f.noteMutationFixture
	probe.sid = createDelegatedSession(f.app.DB, f.uid, "writer@example.com", "", time.Hour)
	delegated := &credentialFixture{noteMutationFixture: &probe, t: t, cookies: map[string]*http.Cookie{}}
	refuse("a delegated session", delegated.browse("POST", start, ask(provedPhone), authMintCSRFToken(probe.sid), nil), 403)
	if len(*texts) != 0 {
		t.Fatalf("a refused request sent %v", *texts)
	}
	*fail = true
	refuse("a provider that refuses", f.browse("POST", start, ask(anotherPhone), csrf, nil), 502)
	*fail = false
	mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_otp BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
	if w := f.browse("POST", start, ask(provedPhone), csrf, nil); w.Code != 500 || strings.Contains(w.Body.String(), "fixture storage") || len(*texts) != 0 {
		t.Errorf("with storage failing: %d %s", w.Code, w.Body.String())
	}
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")

	if w := f.browse("POST", start, ask(provedPhone), csrf, nil); w.Code != 200 || len(*texts) != 1 || strings.Contains(w.Body.String(), (*texts)[0].code()) {
		t.Fatalf("the code: %d %s %v", w.Code, w.Body.String(), *texts)
	}
	code := (*texts)[0].code()
	refuse("the code for another number", f.browse("POST", finish, enter(anotherPhone, code), csrf, nil), 403)
	probe.sid = f.peerSID
	refuse("the code in another account", delegated.browse("POST", finish, enter(provedPhone, code), authMintCSRFToken(f.peerSID), nil), 403)
	refuse("a wrong code", f.browse("POST", finish, enter(provedPhone, "nope"), csrf, nil), 403)
	mustExec(t, f.app.DB, failNoteAudit)
	if w := f.browse("POST", finish, enter(provedPhone, code), csrf, nil); w.Code != 500 || strings.Contains(w.Body.String(), "fixture storage") || number(f.uid) != "/" {
		t.Errorf("without its audit row: %d %s, number %s", w.Code, w.Body.String(), number(f.uid))
	}
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET phone=? WHERE id=?", provedPhone, f.peerID)
	refuse("a number of another account", f.browse("POST", finish, enter(provedPhone, code), csrf, nil), 409)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET phone=NULL WHERE id=?", f.peerID)
	if w := f.browse("POST", finish, enter(provedPhone, code), csrf, nil); w.Code != 200 || number(f.uid) != provedPhone+"/"+provedPhone {
		t.Fatalf("the proof: %d %s, number %s", w.Code, w.Body.String(), number(f.uid))
	}
	if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='phone_verified' AND user_id=?", f.uid); n != "1" {
		t.Errorf("%s audit rows", n)
	}
	if w := f.browse("POST", finish, enter(provedPhone, code), csrf, nil); w.Code != 403 {
		t.Errorf("the same code again: %d", w.Code)
	}
	if number(f.peerID) != peer {
		t.Errorf("another account went from %s to %s", peer, number(f.peerID))
	}
	f.silent(t, "a phone proof")

	// One account cannot text strangers without end.
	for i := 0; i < 5; i++ {
		f.browse("POST", start, ask("+1555010001"+string(rune('0'+i))), csrf, nil)
	}
	if w := f.browse("POST", start, ask("+15550100099"), csrf, nil); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Errorf("past the account's limit: %d %s", w.Code, w.Body.String())
	}
	// Without the setting there is nothing to prove a number for.
	f.app.Design.Auth["otp_channel"] = "email"
	if w := f.browse("POST", start, ask(provedPhone), csrf, nil); w.Code != 404 {
		t.Errorf("without otp_channel: %d %s", w.Code, w.Body.String())
	}
}

func TestOTPChannelOfAPhoneApp(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ setting, email, key, want string }{
		{"", "a@example.com", provedPhone, otpChannelSMS},
		{"sms", "a@example.com", provedPhone, otpChannelSMS},
		{"email", "a@example.com", provedPhone, otpChannelEmail},
		{"email", "", provedPhone, otpChannelSMS},
		{"", "a@example.com", "a@example.com", otpChannelEmail}, // a sign-up
	} {
		app := &App{Design: &DesignConfig{Auth: map[string]string{"identifier": "phone", "otp": "true", "otp_channel": c.setting}}}
		if got, err := loginOTPChannel(app, nil, 1, c.email, c.key); got != c.want || err != nil {
			t.Errorf("%+v: %s %v", c, got, err)
		}
	}
	for value, refused := range map[string]bool{"sms": false, "Email": false, "text": true, "true": true} {
		if msg := validateAppYAML("auth: { otp: true, otp_channel: " + value + " }"); (msg != "") != refused {
			t.Errorf("otp_channel: %s: %q", value, msg)
		}
	}
}
