//go:build !cli

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// answerFixture is the sign-in pages of one app, with every mail it sends in
// sent. A send answers mailErr.
type answerFixture struct {
	*credentialFixture
	sent    []EmailOpts
	mailErr error
}

func newAnswerFixture(t *testing.T, auth map[string]string) *answerFixture {
	t.Helper()
	f := &answerFixture{credentialFixture: newCredentialFixture(t)}
	EnsurePasswordResetsTable(f.app.DB)
	RegisterMFALoginRoute(f.mux, f.app)
	if auth == nil {
		auth = map[string]string{}
	}
	f.app.Design = &DesignConfig{Auth: auth, SEO: map[string]string{"url": "https://" + testRP}}
	registerAppMailSender(f.app.Dir, func(opts EmailOpts) error {
		if f.mailErr != nil {
			return f.mailErr
		}
		f.sent = append(f.sent, opts)
		return nil
	})
	orig := dispatchAuthEmail
	dispatchAuthEmail = func(send func()) { send() }
	t.Cleanup(func() {
		dispatchAuthEmail = orig
		appMailSenders.Delete(filepath.Clean(f.app.Dir))
	})
	return f
}

// post sends a form from a signed-out browser, as a page (html) or a script.
func (f *answerFixture) post(path string, form url.Values, html bool, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	form = maps.Clone(form)
	form.Set("_csrf", authMintCSRFToken(""))
	r := httptest.NewRequest("POST", "https://"+testRP+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if !html {
		r.Header.Set("Accept", "application/json")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

func answerBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d answered no JSON object: %s", w.Code, w.Body.String())
	}
	return out
}

// comparableAnswer is everything of an answer a caller can see and compare.
func comparableAnswer(w *httptest.ResponseRecorder) string {
	h := w.Header().Clone()
	h.Del(requestIDHeader)
	headers, _ := json.Marshal(h)
	return strconv.Itoa(w.Code) + " " + string(headers) + " " + w.Body.String()
}

// Nobody learns from an answer whether an address has an account: the same
// request about a known, a deactivated and an unknown address gets the same
// status, headers and body, as a page and as JSON.
func TestAnswersNeverSayWhetherAnAccountExists(t *testing.T) {
	good := nextPassword()
	for name, tc := range map[string]struct {
		auth  map[string]string
		times int // the answer compared is the last of this many
		path  func(*AuthPaths) string
		form  url.Values
		want  authCode // "" for the answer that nothing went wrong
	}{
		"forgot password":                 {nil, 1, func(p *AuthPaths) string { return p.ForgotPassword }, url.Values{}, ""},
		"forgot password past its limits": {nil, 8, func(p *AuthPaths) string { return p.ForgotPassword }, url.Values{}, ""},
		"wrong password":                  {nil, 1, func(p *AuthPaths) string { return p.Login }, url.Values{"password": {"Wrong!1234"}}, authCodeInvalidCredentials},
		"locked out":                      {nil, 6, func(p *AuthPaths) string { return p.Login }, url.Values{"password": {"Wrong!1234"}}, authCodeTooManyAttempts},
		"sign-up with a weak password":    {nil, 1, func(p *AuthPaths) string { return p.Signup }, url.Values{"password": {"weak"}}, authCodeWeakPassword},
		"sign-up without a required field": {map[string]string{"signup_required": "first_name"}, 1, func(p *AuthPaths) string { return p.Signup },
			url.Values{"password": {good}}, authCodeMissingFields},
		"sign-up without a phone number": {map[string]string{"identifier": "phone"}, 1, func(p *AuthPaths) string { return p.Signup },
			url.Values{"password": {good}}, authCodeMissingFields},
	} {
		for _, html := range []bool{true, false} {
			t.Run(name+" html="+strconv.FormatBool(html), func(t *testing.T) {
				answers := map[string]string{}
				for _, email := range []string{"writer@example.com", "peer@example.com", "nobody@example.com"} {
					f := newAnswerFixture(t, maps.Clone(tc.auth))
					mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET deactivated_at=datetime('now') WHERE id=?", f.peerID)
					form := maps.Clone(tc.form)
					form.Set("email", email)
					if email == "peer@example.com" && form.Get("password") == "Wrong!1234" {
						form.Set("password", fixturePassword) // the right one opens nothing
					}
					var w *httptest.ResponseRecorder
					for range tc.times {
						w = f.post(tc.path(f.app.Paths), form, html)
					}
					answers[email] = comparableAnswer(w)
					if tc.want != "" && !strings.Contains(answers[email], string(tc.want)) {
						t.Errorf("%s: want %s, got %s", email, tc.want, answers[email])
					}
				}
				if answers["writer@example.com"] != answers["nobody@example.com"] || answers["peer@example.com"] != answers["nobody@example.com"] {
					t.Errorf("the answers differ:\nknown       %s\ndeactivated %s\nunknown     %s", answers["writer@example.com"], answers["peer@example.com"], answers["nobody@example.com"])
				}
			})
		}
	}
}

// Every code a sign-in answer can carry is in the reference a page author
// reads, and is one lower-case word a page can compare.
func TestEveryAuthCodeIsDocumented(t *testing.T) {
	src, err := os.ReadFile("auth_answers.go")
	if err != nil {
		t.Fatal(err)
	}
	codes := []string{emailVerificationRequiredCode}
	for _, m := range regexp.MustCompile(`authCode = "([a-z_]+)"`).FindAllStringSubmatch(string(src), -1) {
		codes = append(codes, m[1])
	}
	if len(codes) < 20 {
		t.Fatalf("found only %d codes in auth_answers.go", len(codes))
	}
	page, err := os.ReadFile(filepath.Join("docs", "reference", "auth", "redirects.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range codes {
		if !strings.Contains(string(page), code) {
			t.Errorf("auth.redirects does not list %s", code)
		}
	}
}

var resetTokenRe = regexp.MustCompile(`token=([0-9a-f]+)`)

// mailedToken is the token of the last mail's link.
func (f *answerFixture) mailedToken() string {
	f.t.Helper()
	if len(f.sent) == 0 {
		f.t.Fatal("no mail was sent")
	}
	m := resetTokenRe.FindStringSubmatch(f.sent[len(f.sent)-1].BodyHTML)
	if m == nil {
		f.t.Fatalf("the last mail holds no link: %s", f.sent[len(f.sent)-1].BodyHTML)
	}
	return m[1]
}

func (f *answerFixture) linkValid(token string) any {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest("GET", "https://"+testRP+"/api/_auth/reset-password?token="+token, nil))
	body := answerBody(f.t, w)
	if w.Code != http.StatusOK || len(body) != 1 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		f.t.Errorf("link check: %d %v %v", w.Code, w.Header(), body)
	}
	return body["valid"]
}

// A reset done by a script: every step answers JSON, a refusal says what was
// missing and keeps the link, and the link says itself whether it still works.
func TestPasswordResetAnswersAScript(t *testing.T) {
	f := newAnswerFixture(t, map[string]string{"reset_link_minutes": "30"})
	if w := f.post(f.app.Paths.ForgotPassword, url.Values{"email": {"writer@example.com"}}, false); w.Code != http.StatusOK || answerBody(t, w)["message"] != resetRequestedMessage {
		t.Fatalf("forgot password: %d %s", w.Code, w.Body.String())
	}
	token := f.mailedToken()
	if mail := f.sent[0].BodyHTML; !strings.Contains(mail, "30 minutes") {
		t.Errorf("the mail names another lifetime: %s", mail)
	}
	if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_password_resets WHERE datetime(expires_at) BETWEEN datetime('now','+28 minutes') AND datetime('now','+31 minutes')"); n != "1" {
		t.Error("the link does not live 30 minutes")
	}
	if f.linkValid(token) != true || f.linkValid("unknown") != false {
		t.Error("the link check is wrong before the reset")
	}
	next := nextPassword()
	for _, tc := range []struct {
		form url.Values
		code authCode
		says string
	}{
		{url.Values{"password": {next}}, authCodeMissingFields, "confirm field is required"},
		{url.Values{"password": {next}, "confirm": {next + "x"}}, authCodePasswordMismatch, "do not match"},
		{url.Values{"password": {"short"}, "confirm": {"short"}}, authCodeWeakPassword, "Password needs at least 8 characters, an uppercase letter and a punctuation mark such as !"},
	} {
		tc.form.Set("token", token)
		w := f.post(f.app.Paths.ResetPassword, tc.form, false)
		if body := answerBody(t, w); w.Code != http.StatusBadRequest || body["code"] != string(tc.code) || !strings.Contains(body["error"].(string), tc.says) {
			t.Errorf("want %s: %d %v", tc.code, w.Code, body)
		}
	}
	done := url.Values{"token": {token}, "password": {next}, "confirm": {next}}
	if w := f.post(f.app.Paths.ResetPassword, done, false); w.Code != http.StatusOK || answerBody(t, w)["ok"] != true || answerBody(t, w)["redirect"] != f.app.Paths.Login {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}
	if f.linkValid(token) != false {
		t.Error("a spent link still counts as valid")
	}
	if w := f.post(f.app.Paths.ResetPassword, done, true); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error_code="+string(authCodeLinkExpired)) {
		t.Errorf("a spent link on a page: %d %s", w.Code, w.Header().Get("Location"))
	}
	// A value outside the bounds leaves the default in force.
	for _, bad := range []string{"", "5", "100000", "soon"} {
		f.app.Design.Auth["reset_link_minutes"] = bad
		if got := resetLinkLifetime(f.app); got != time.Hour {
			t.Errorf("reset_link_minutes %q lives %s", bad, got)
		}
	}
}

// A verification mail that could not be sent does not count as sent: the next
// attempt mails one instead of pointing at a link nobody holds. Asking again
// is still bounded, whether the mails went out or not.
func TestAnUnsentVerificationMailIsNotSent(t *testing.T) {
	f := newAnswerFixture(t, map[string]string{"verify_email": "true", "require_verified": "true"})
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET verified=0 WHERE id=?", f.uid)
	signIn := func() string {
		w := f.post(f.app.Paths.Login, url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}}, false)
		if w.Code != http.StatusForbidden {
			t.Fatalf("an unverified account signed in: %d %s", w.Code, w.Body.String())
		}
		return answerBody(t, w)["message"].(string)
	}
	f.mailErr = errors.New("the mail server is down")
	if msg := signIn(); strings.Contains(msg, "We sent") || gateScalar(t, f.app, "SELECT count(*) FROM _benmore_password_resets") != "0" {
		t.Errorf("a failed send counted: %s", msg)
	}
	f.mailErr = nil
	if msg := signIn(); !strings.Contains(msg, "We sent") || len(f.sent) != 1 {
		t.Errorf("the next attempt sent %d mails: %s", len(f.sent), msg)
	}
	if signIn(); len(f.sent) != 1 {
		t.Errorf("a link sent a moment ago was sent again: %d mails", len(f.sent))
	}
}

// POST /api/_auth/resend-verification mails the caller's own address only,
// and its limit counts failed sends too.
func TestResendVerification(t *testing.T) {
	f := newAnswerFixture(t, map[string]string{"verify_email": "true"})
	const path = "/api/_auth/resend-verification"
	csrf := authMintCSRFToken(f.sid)
	if w := f.browse("POST", path, `{}`, csrf, nil); answerBody(t, w)["verified"] != true || len(f.sent) != 0 {
		t.Fatalf("a verified account: %d %s", w.Code, w.Body.String())
	}
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET verified=0 WHERE id=?", f.uid)
	if w := f.browse("POST", path, `{}`, "", nil); w.Code != http.StatusForbidden || answerBody(t, w)["code"] != string(authCodeCSRF) {
		t.Errorf("without a CSRF token: %d %s", w.Code, w.Body.String())
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest("POST", "https://"+testRP+path, nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("signed out: %d", w.Code)
	}
	if w := f.browse("POST", path, `{"email":"stranger@example.com"}`, csrf, nil); answerBody(t, w)["sent"] != true || len(f.sent) != 1 || f.sent[0].To != "writer@example.com" {
		t.Errorf("mailed %v: %s", f.sent, w.Body.String())
	}
	mustExec(t, f.app.DB, "DELETE FROM _benmore_password_resets")
	f.mailErr = errors.New("the mail server is down")
	for i := range 20 {
		w := f.browse("POST", path, `{}`, csrf, nil)
		if w.Code == http.StatusTooManyRequests {
			if w.Header().Get("Retry-After") == "" {
				t.Error("429 without Retry-After")
			}
			return
		}
		if w.Code != http.StatusBadGateway {
			t.Fatalf("failed send %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	t.Error("twenty requests met no limit")
}

// A verification link that no longer works says so to a signed-out browser.
func TestADeadVerificationLinkSaysSo(t *testing.T) {
	f := newAnswerFixture(t, nil)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest("GET", "https://"+testRP+f.app.Paths.VerifyEmail+"?token=gone", nil))
	if to := w.Header().Get("Location"); w.Code != http.StatusSeeOther || !strings.HasPrefix(to, f.app.Paths.Login+"?error=") || !strings.Contains(to, "error_code="+string(authCodeLinkExpired)) {
		t.Errorf("answered %d %q", w.Code, to)
	}
}

// Mail to an address nobody has confirmed carries the mark, so its bounces are
// judged apart from the app's other mail; mail to a confirmed one does not.
func TestAccountMailIsMarkedUntilTheAddressIsProven(t *testing.T) {
	for verified, account := range map[int]mailStream{0: mailUnproven, 1: mailOrdinary} {
		f := newAnswerFixture(t, map[string]string{"otp": "true", "verify_email": "true"})
		mails := make(chan EmailOpts, 8)
		registerAppMailSender(f.app.Dir, func(opts EmailOpts) error { mails <- opts; return nil })
		mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET verified=? WHERE id=?", verified, f.uid)
		want := func(what, to string, stream mailStream) {
			t.Helper()
			select {
			case m := <-mails:
				if m.To != to || m.Stream != stream {
					t.Errorf("verified=%d, %s: to %s marked %q, want %s marked %q", verified, what, m.To, m.Stream, to, stream)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("verified=%d, %s: no mail", verified, what)
			}
		}
		f.otpStep()
		want("sign-in code", "writer@example.com", account)
		f.post(f.app.Paths.ForgotPassword, url.Values{"email": {"writer@example.com"}}, false)
		want("reset link", "writer@example.com", account)
		fresh := fmt.Sprintf("fresh%d@example.com", verified)
		f.post(f.app.Paths.Signup, url.Values{"email": {fresh}, "password": {nextPassword()}}, false)
		want("sign-up link", fresh, mailUnproven)
		want("sign-up code", fresh, mailUnproven)

		moved := fmt.Sprintf("moved%d@example.com", verified)
		if w := f.browse("PATCH", "/api/_auth/profile", `{"email":"`+moved+`","current_password":"`+fixturePassword+`"}`, authMintCSRFToken(f.sid), nil); w.Code != http.StatusAccepted {
			t.Fatalf("email change: %d %s", w.Code, w.Body.String())
		}
		want("email-change link", moved, mailUnproven)
		mustExecArgs(t, f.app.DB, "UPDATE _benmore_email_changes SET token_hash=?", hashResetToken("change"))
		f.post("/settings/confirm-email", url.Values{"token": {"change"}, "password": {fixturePassword}}, false)
		want("notice to the old address", "writer@example.com", account)
		if !accountEmailProven(f.app, moved) {
			t.Error("the confirmed new address does not count as proven")
		}
		mustExec(t, f.app.DB, "ALTER TABLE _benmore_users RENAME TO gone")
		if accountEmailProven(f.app, moved) {
			t.Error("an address that cannot be looked up counts as proven")
		}
		mustExec(t, f.app.DB, "ALTER TABLE gone RENAME TO _benmore_users")
	}
}

// otpStep signs in with the password and returns the step cookie.
func (f *answerFixture) otpStep() *http.Cookie {
	f.t.Helper()
	w := f.post(f.app.Paths.Login, url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}}, false)
	for _, c := range w.Result().Cookies() {
		if strings.HasSuffix(c.Name, flowCookieOTP) && c.MaxAge >= 0 {
			return c
		}
	}
	f.t.Fatalf("no code step: %d %s", w.Code, w.Body.String())
	return nil
}

// A person whose code never arrived asks for another one. The new code
// replaces the old one, and the step, the mailbox and the account's lock
// bound how often.
func TestResendSignInCode(t *testing.T) {
	storedCode := func(f *answerFixture) string {
		return gateScalar(f.t, f.app, "SELECT code FROM _benmore_otp WHERE email='writer@example.com'")
	}
	waited := func(f *answerFixture) {
		mustExec(f.t, f.app.DB, "UPDATE _benmore_signin_challenges SET code_sent_at=code_sent_at-60")
	}
	f := newAnswerFixture(t, map[string]string{"otp": "true"})
	resend := f.app.Paths.VerifyOTP + otpResendSuffix
	step := f.otpStep()
	first := storedCode(f)

	if w := f.post(resend, url.Values{}, false, step); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || len(f.sent) != 1 || storedCode(f) != first {
		t.Fatalf("a resend at once: %d %s, %d mails", w.Code, w.Body.String(), len(f.sent))
	}
	waited(f)
	f.mailErr = errors.New("the mail server is down")
	if w := f.post(resend, url.Values{}, false, step); answerBody(t, w)["code"] != string(authCodeServerError) {
		t.Errorf("a failed send: %d %s", w.Code, w.Body.String())
	}
	f.mailErr = nil
	waited(f)
	if w := f.post(resend, url.Values{"next": {"/reports"}}, true, step); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "success=") || !strings.Contains(w.Header().Get("Location"), "next=%2Freports") {
		t.Errorf("a resend from the page: %d %s", w.Code, w.Header().Get("Location"))
	}
	second := storedCode(f)
	if len(f.sent) != 2 || !strings.Contains(f.sent[1].BodyHTML, second) {
		t.Fatalf("the new code was not mailed: %d mails", len(f.sent))
	}
	waited(f)
	if w := f.post(resend, url.Values{}, false, step); w.Code != http.StatusOK {
		t.Errorf("the third resend: %d %s", w.Code, w.Body.String())
	}
	waited(f)
	if w := f.post(resend, url.Values{}, false, step); w.Code != http.StatusTooManyRequests || len(f.sent) != 3 {
		t.Errorf("a fourth resend: %d %s, %d mails", w.Code, w.Body.String(), len(f.sent))
	}
	if first != second {
		if w := f.post(f.app.Paths.VerifyOTP, url.Values{"code": {first}}, false, step); answerBody(t, w)["code"] != string(authCodeInvalidCode) {
			t.Errorf("the replaced code: %d %s", w.Code, w.Body.String())
		}
	}
	if gives, _ := givesSession(f.post(f.app.Paths.VerifyOTP, url.Values{"code": {storedCode(f)}}, true, step)); !gives {
		t.Error("the newest code did not sign in")
	}

	// Without the step, from another site, and for a locked account.
	if w := f.post(resend, url.Values{}, false); answerBody(t, w)["code"] != string(authCodeStepExpired) {
		t.Errorf("without a step: %s", w.Body.String())
	}
	f = newAnswerFixture(t, map[string]string{"otp": "true"})
	step = f.otpStep()
	waited(f)
	r := httptest.NewRequest("POST", "https://"+testRP+resend, nil)
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(step)
	w := httptest.NewRecorder()
	if f.mux.ServeHTTP(w, r); answerBody(t, w)["code"] != string(authCodeCSRF) || len(f.sent) != 1 {
		t.Errorf("from another site: %d %s", w.Code, w.Body.String())
	}
	for range 5 {
		recordLoginAttempt(f.app.DB, "otp:writer@example.com", false)
	}
	if w := f.post(resend, url.Values{}, false, step); answerBody(t, w)["code"] != string(authCodeTooManyAttempts) || len(f.sent) != 1 {
		t.Errorf("a locked account: %d %s", w.Code, w.Body.String())
	}

	// Signing in again starts a new step, not a new allowance for the mailbox.
	f = newAnswerFixture(t, map[string]string{"otp": "true"})
	for range recipientMailRate + 2 {
		step = f.otpStep()
		waited(f)
		w = f.post(resend, url.Values{}, false, step)
	}
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("one mailbox had no limit across steps: %d %s", w.Code, w.Body.String())
	}
}

// What a sign-up accepts and requires.
func TestSignupFieldsAndLimits(t *testing.T) {
	password := nextPassword()
	signUp := func(f *answerFixture, form url.Values) (*httptest.ResponseRecorder, map[string]any) {
		if !form.Has("email") {
			form.Set("email", "new@example.com")
		}
		form.Set("password", password)
		w := f.post(f.app.Paths.Signup, form, false)
		return w, answerBody(t, w)
	}
	for _, tc := range []struct {
		name   string
		auth   map[string]string
		form   url.Values
		says   string // "" when the sign-up goes through
		stored string // username|phone|first_name
	}{
		{"phone identifier keeps the number", map[string]string{"identifier": "phone"}, url.Values{"phone": {"+14155550123"}}, "", "new|+14155550123|"},
		{"phone identifier needs one", map[string]string{"identifier": "phone"}, url.Values{}, "phone is required", ""},
		{"phone identifier refuses a local number", map[string]string{"identifier": "phone"}, url.Values{"phone": {"4155550123"}}, "international phone number", ""},
		{"another identifier drops an unlisted phone", nil, url.Values{"phone": {"+14155550123"}}, "", "new||"},
		{"username identifier keeps the name", map[string]string{"identifier": "username"}, url.Values{"username": {"river.song"}}, "", "river.song||"},
		{"username identifier still makes one", map[string]string{"identifier": "username"}, url.Values{}, "", "new||"},
		{"username identifier refuses a look-alike", map[string]string{"identifier": "username"}, url.Values{"username": {"River Song"}}, "lowercase letters", ""},
		{"username taken", map[string]string{"identifier": "username"}, url.Values{"username": {"taken"}}, "Unable to complete sign-up", ""},
		{"email identifier ignores a username", nil, url.Values{"username": {"river.song"}}, "", "new||"},
		{"required field blank", map[string]string{"signup_required": "first_name"}, url.Values{"first_name": {"  "}}, "first_name is required", ""},
		{"required field sent", map[string]string{"signup_required": "first_name"}, url.Values{"first_name": {"Ada"}}, "", "new||Ada"},
		{"required field that is never accepted", map[string]string{"signup_required": "role"}, url.Values{}, "", "new||"},
		{"address without a dot", nil, url.Values{"email": {"new@host"}}, "no dot", ""},
		{"address without a dot that the app allows", map[string]string{"domain": "host"}, url.Values{"email": {"new@host"}}, "", "new||"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAnswerFixture(t, tc.auth)
			mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET username='taken' WHERE id=?", f.peerID)
			before := countRows(t, f.app, "_benmore_users")
			w, body := signUp(f, tc.form)
			if tc.says != "" {
				if msg, _ := body["error"].(string); w.Code != http.StatusBadRequest || !strings.Contains(msg, tc.says) || countRows(t, f.app, "_benmore_users") != before {
					t.Errorf("want a refusal with %q: %d %v", tc.says, w.Code, body)
				}
				return
			}
			if w.Code != http.StatusOK {
				t.Fatalf("%d %v", w.Code, body)
			}
			if got := gateScalar(t, f.app, "SELECT username||'|'||COALESCE(phone,'')||'|'||COALESCE(first_name,'') FROM _benmore_users WHERE email LIKE 'new@%'"); got != tc.stored {
				t.Errorf("stored %s, want %s", got, tc.stored)
			}
		})
	}

	// The limit that was reached names itself and how long to wait.
	f := newAnswerFixture(t, map[string]string{"verify_email": "true"})
	for i := range 20 {
		w, body := signUp(f, url.Values{"email": {"one+" + strconv.Itoa(i) + "@example.com"}})
		if w.Code == http.StatusTooManyRequests {
			if msg, _ := body["error"].(string); !strings.Contains(msg, "for this mailbox") || !strings.Contains(msg, "Try again in ") || w.Header().Get("Retry-After") == "" {
				t.Errorf("the mailbox limit: %v", body)
			}
			return
		}
	}
	t.Error("twenty sign-ups for one mailbox met no limit")
}

// An address without a dot is refused where a person types a new one, and
// nowhere else: an account that holds one keeps signing in.
func TestAnExistingAddressWithoutADotStillSignsIn(t *testing.T) {
	f := newAnswerFixture(t, nil)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET email='writer@host' WHERE id=?", f.uid)
	if gives, _ := givesSession(f.post(f.app.Paths.Login, url.Values{"email": {"writer@host"}, "password": {fixturePassword}}, false)); !gives {
		t.Error("the account can no longer sign in")
	}
}

// A sign-in with a temporary password goes to the page that replaces it, from
// every step that finishes one.
func TestATemporaryPasswordGoesToTheChangePage(t *testing.T) {
	type finish func(*answerFixture, bool) *httptest.ResponseRecorder
	login := url.Values{"email": {"writer@example.com"}, "password": {fixturePassword}, "next": {"/reports"}}
	for name, tc := range map[string]struct {
		otp    string
		finish finish
		json   bool // whether the step answers JSON to a script
	}{
		"password": {"", func(f *answerFixture, html bool) *httptest.ResponseRecorder {
			return f.post(f.app.Paths.Login, login, html)
		}, true},
		"emailed code": {"true", func(f *answerFixture, html bool) *httptest.ResponseRecorder {
			step := f.otpStep()
			return f.post(f.app.Paths.VerifyOTP, url.Values{"code": {gateScalar(f.t, f.app, "SELECT code FROM _benmore_otp")}, "next": {"/reports"}}, html, step)
		}, false},
		"second factor": {"", func(f *answerFixture, html bool) *httptest.ResponseRecorder {
			secret := "JBSWY3DPEHPK3PXP"
			mustExecArgs(f.t, f.app.DB, "UPDATE _benmore_users SET totp_secret=? WHERE id=?", secret, f.uid)
			first := f.post(f.app.Paths.Login, login, false)
			return f.post(f.app.Paths.VerifyMFA, url.Values{"code": {totpAt(f.t, secret, uint64(time.Now().Unix()/30))}, "next": {"/reports"}}, html, first.Result().Cookies()...)
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, pending := range []int{0, 1} {
				f := newAnswerFixture(t, map[string]string{"otp": tc.otp})
				mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET password_change_required=? WHERE id=?", pending, f.uid)
				want := "/reports"
				if pending == 1 {
					want = passwordChangePagePath
				}
				if w := tc.finish(f, true); w.Header().Get("Location") != want {
					t.Errorf("pending=%d: the page goes to %q, want %s (%d %s)", pending, w.Header().Get("Location"), want, w.Code, w.Body.String())
				}
				if !tc.json {
					continue
				}
				f = newAnswerFixture(t, map[string]string{"otp": tc.otp})
				mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET password_change_required=? WHERE id=?", pending, f.uid)
				body := answerBody(t, tc.finish(f, false))
				if (body["password_change_required"] == true) != (pending == 1) || (body["redirect"] == passwordChangePagePath) != (pending == 1) {
					t.Errorf("pending=%d: the script gets %v", pending, body)
				}
			}
		})
	}
}

// The profile says whether two-step sign-in is on, from the enrolled factor
// and not from an app column of that name, and answers about the signed-in
// person are never cached.
func TestProfileAnswers(t *testing.T) {
	f := newAnswerFixture(t, nil)
	mustExec(t, f.app.DB, "ALTER TABLE _benmore_users ADD COLUMN mfa_enabled INTEGER DEFAULT 1")
	enabled := func() any { return answerBody(t, f.browse("GET", "/api/_auth/profile", "", "", nil))["mfa_enabled"] }
	if got := enabled(); got != false {
		t.Errorf("without a factor: %v", got)
	}
	secret := f.startFactor()
	if got := enabled(); got != false {
		t.Errorf("a started enrollment counts as on: %v", got)
	}
	if w := f.browse("POST", "/api/_auth/mfa/verify", f.code(secret, uint64(time.Now().Unix()/30)), authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", w.Code, w.Body.String())
	}
	if got := enabled(); got != true {
		t.Errorf("with a factor: %v", got)
	}
	for _, path := range []string{"/api/_auth/profile", "/api/_auth/users", "/api/_auth/sessions", "/api/_auth/api-tokens"} {
		if w := f.browse("GET", path, "", "", nil); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Errorf("GET %s: %d, Cache-Control %q", path, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}

// Deactivated accounts are listed to an admin who asks for them, and a caller
// who may not see them is told so.
func TestListingDeactivatedAccounts(t *testing.T) {
	f := newAnswerFixture(t, nil)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET deactivated_at='2026-01-02 03:04:05' WHERE id=?", f.peerID)
	const all = "/api/_auth/users?include_deactivated=1"
	if body := f.browse("GET", "/api/_auth/users", "", "", nil).Body.String(); strings.Contains(body, "peer@example.com") {
		t.Errorf("the ordinary list holds a deactivated account: %s", body)
	}
	if body := f.browse("GET", all, "", "", nil).Body.String(); !strings.Contains(body, "peer@example.com") || !strings.Contains(body, `"deactivated_at":"2026-01-02`) {
		t.Errorf("the admin's list: %s", body)
	}
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='user' WHERE id=?", f.uid)
	if w := f.browse("GET", all, "", "", nil); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "peer@example.com") {
		t.Errorf("an ordinary user: %d %s", w.Code, w.Body.String())
	}
}

// An admin makes an account for a person, who chooses the password through
// the mailed link. Nobody else can, the address and role follow the sign-up
// and role rules, and the change and its record are stored together.
func TestAdminCreatesAnAccount(t *testing.T) {
	const path = "/api/_auth/users"
	f := newAnswerFixture(t, nil)
	csrf := authMintCSRFToken(f.sid)
	accounts := countRows(t, f.app, "_benmore_users")
	refused := func(why string, w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status || countRows(t, f.app, "_benmore_users") != accounts || len(f.sent) != 0 {
			t.Errorf("%s: %d %s, %d mails", why, w.Code, w.Body.String(), len(f.sent))
		}
	}
	refused("without a CSRF token", f.browse("POST", path, `{"email":"new@example.com"}`, "", nil), http.StatusForbidden)
	for body, status := range map[string]int{
		`{}`:                           http.StatusBadRequest,
		`{"email":"not one"}`:          http.StatusBadRequest,
		`{"email":"new@host"}`:         http.StatusBadRequest,
		`{"email":"PEER@example.com"}`: http.StatusConflict,
	} {
		refused(body, f.browse("POST", path, body, csrf, nil), status)
	}
	refused("an admin demoted while the request was read", f.browse("POST", path, `{"email":"new@example.com"}`, csrf, func() {
		mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='user' WHERE id=?", f.uid)
	}), http.StatusForbidden)
	refused("an ordinary user", f.browse("POST", path, `{"email":"new@example.com"}`, csrf, nil), http.StatusForbidden)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='admin' WHERE id=?", f.uid)
	mustExec(t, f.app.DB, failNoteAudit)
	refused("when the record cannot be stored", f.browse("POST", path, `{"email":"new@example.com"}`, csrf, nil), http.StatusInternalServerError)
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")

	w := f.browse("POST", path, `{"email":"New@example.com"}`, csrf, nil)
	body := answerBody(t, w)
	if w.Code != http.StatusCreated || body["email"] != "new@example.com" || body["role"] != "user" || body["link_sent"] != true || len(f.sent) != 1 || f.sent[0].To != "new@example.com" {
		t.Fatalf("created: %d %v, mails %v", w.Code, body, f.sent)
	}
	if strings.Contains(w.Body.String(), f.mailedToken()) {
		t.Error("the answer holds the set-password link")
	}
	if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=? AND user_id=? AND row_id=?", accountAuditUserCreated, f.uid, fmt.Sprint(body["id"])); n != "1" {
		t.Errorf("%s records of the new account", n)
	}
	// No password opens it before the link is used.
	if gives, _ := givesSession(f.post(f.app.Paths.Login, url.Values{"email": {"new@example.com"}, "password": {"x"}}, false)); gives {
		t.Error("an account without a password signed in")
	}
	next := nextPassword()
	if w := f.post(f.app.Paths.ResetPassword, url.Values{"token": {f.mailedToken()}, "password": {next}, "confirm": {next}}, false); w.Code != http.StatusOK {
		t.Fatalf("set the password: %d %s", w.Code, w.Body.String())
	}
	if gives, _ := givesSession(f.post(f.app.Paths.Login, url.Values{"email": {"new@example.com"}, "password": {next}}, false)); !gives {
		t.Error("the new person cannot sign in")
	}
	if conflict := answerBody(t, f.browse("POST", path, `{"email":"writer@example.com"}`, csrf, nil)); conflict["code"] != accountExistsCode {
		t.Errorf("an address that has an account: %v", conflict)
	}
}

// Refusals that name what to send instead.
func TestAuthRefusalsNameTheWayOn(t *testing.T) {
	f := newAnswerFixture(t, nil)
	csrf := authMintCSRFToken(f.sid)
	expect := func(why string, w *httptest.ResponseRecorder, status int, code string, says ...string) {
		t.Helper()
		body := answerBody(t, w)
		msg, _ := body["error"].(string)
		if got, _ := body["code"].(string); w.Code != status || got != code {
			t.Errorf("%s: %d %v", why, w.Code, body)
		}
		for _, s := range says {
			if !strings.Contains(strings.ToLower(msg), strings.ToLower(s)) {
				t.Errorf("%s: %q does not say %q", why, msg, s)
			}
		}
	}
	expect("CSRF on the API", f.browse("PATCH", "/api/notes/2", `{"title":"x"}`, "", nil), http.StatusForbidden, string(authCodeCSRF), "invalid csrf token")
	expect("CSRF on a passkey route", f.browse("POST", "/api/_auth/passkeys/login/options", `{}`, "", nil), http.StatusForbidden, string(authCodeCSRF), "invalid csrf token", "GET /api/_csrf", "Bearer")

	// The cookie that carries the passkey challenge.
	registration := f.newPasskey()
	cookies := f.cookies
	f.cookies = map[string]*http.Cookie{}
	expect("a passkey without its cookie", f.browse("POST", "/api/_auth/passkeys/register", registration, csrf, nil), http.StatusBadRequest, "", "cookie was not sent back", "same origin")
	f.cookies = cookies
	if w := f.browse("POST", "/api/_auth/passkeys/register", registration, csrf, nil); w.Code >= 300 {
		t.Fatalf("control: %d %s", w.Code, w.Body.String())
	}
	f.cookies = cookies
	expect("the same challenge again", f.browse("POST", "/api/_auth/passkeys/register", registration, csrf, nil), http.StatusBadRequest, "", "expired or was already used")

	if code, out := passkeyOptionsWith(f.app, f.sid, true, map[string]any{}); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "Bearer token does not count") {
		t.Errorf("a Bearer session adding a passkey: %d %v", code, out)
	}

	// The set-up answer carries a picture of the same secret, and turning the
	// factor off takes the app's own code.
	w := f.browse("POST", "/api/_auth/mfa/setup", `{"password":"`+fixturePassword+`"}`, csrf, nil)
	setup := answerBody(t, w)
	picture, isPNG := strings.CutPrefix(setup["qr_png"].(string), "data:image/png;base64,")
	if raw, err := base64.StdEncoding.DecodeString(picture); !isPNG || err != nil || !strings.HasPrefix(string(raw), "\x89PNG") {
		t.Errorf("qr_png is no picture: %.60s", setup["qr_png"])
	}
	if w := f.browse("POST", "/api/_auth/mfa/verify", f.code(setup["secret"].(string), uint64(time.Now().Unix()/30)), csrf, nil); w.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", w.Code, w.Body.String())
	}
	expect("a wrong code to turn the factor off", f.browse("POST", "/api/_auth/mfa/disable", `{"code":"000000"}`, csrf, nil), http.StatusForbidden, "", "authenticator app", "backup code")
}

// ?next= on a social sign-in: the browser that started the attempt lands
// there, no other page can choose it, and the callback's own query cannot.
func TestSocialSignInReturnsToNext(t *testing.T) {
	mux := managedNonceApp(t)
	start := func(next string) (nonce string, cookies []*http.Cookie) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/auth/google?next="+url.QueryEscape(next), nil))
		to, err := url.Parse(w.Header().Get("Location"))
		if err != nil || to.Query().Get("n") == "" || strings.Contains(to.RawQuery, "reports") {
			t.Fatalf("start: %d %q", w.Code, w.Header().Get("Location"))
		}
		return to.Query().Get("n"), w.Result().Cookies()
	}
	finish := func(nonce, extra string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/auth/managed/callback?token="+url.QueryEscape(managedAssertionToken(t, nonce))+extra, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if !sessionIssued(w) {
			t.Fatalf("no sign-in: %d %s", w.Code, w.Body.String())
		}
		return w
	}
	nonce, cookies := start("/reports?tab=2")
	w := finish(nonce, "", cookies)
	if got := w.Header().Get("Location"); got != "/reports?tab=2" {
		t.Errorf("landed on %q", got)
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		cleared = cleared || strings.HasSuffix(c.Name, flowCookieOAuthNext) && c.MaxAge < 0
	}
	if !cleared {
		t.Error("the return page outlives its sign-in")
	}
	for _, bad := range []string{"https://evil.example/x", "//evil.example", "/\\evil.example"} {
		nonce, cookies := start(bad)
		if got := finish(nonce, "", cookies).Header().Get("Location"); got != "/" {
			t.Errorf("next=%s landed on %q", bad, got)
		}
	}
	nonce, cookies = start("")
	if got := finish(nonce, "&next=%2Fchosen", cookies).Header().Get("Location"); got != "/" {
		t.Errorf("the callback address chose %q", got)
	}
	// A cookie of another attempt is not this one's page.
	_, other := start("/other")
	nonce, cookies = start("")
	for _, c := range other {
		if strings.HasSuffix(c.Name, flowCookieOAuthNext) {
			cookies = append(cookies, c)
		}
	}
	if got := finish(nonce, "", cookies).Header().Get("Location"); got != "/" {
		t.Errorf("another attempt's page: %q", got)
	}
}
