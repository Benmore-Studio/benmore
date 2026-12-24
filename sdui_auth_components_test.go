//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	esbuild "github.com/benmore-studio/benmore/third_party/esbuild/pkg/api"
	"github.com/dop251/goja"
)

// sduiAuthVM runs the shipped auth components on a small DOM double that
// keeps each element's event handlers, so a test can submit a form.
func sduiAuthVM(t *testing.T) *goja.Runtime {
	t.Helper()
	compiled := esbuild.Build(esbuild.BuildOptions{
		Stdin:  &esbuild.StdinOptions{Contents: "export { Login, Signup, Reset, StepUp, MfaSetup } from 'sdui';"},
		Bundle: true, Write: false, Format: esbuild.FormatIIFE, GlobalName: "sdui", Target: esbuild.ES2020,
		Plugins: []esbuild.Plugin{{Name: "fixture-modules", Setup: func(build esbuild.PluginBuild) {
			build.OnResolve(esbuild.OnResolveOptions{Filter: "^(sdui|bm)$"}, func(args esbuild.OnResolveArgs) (esbuild.OnResolveResult, error) {
				return esbuild.OnResolveResult{Path: args.Path, Namespace: "fixture"}, nil
			})
			build.OnLoad(esbuild.OnLoadOptions{Filter: ".*", Namespace: "fixture"}, func(args esbuild.OnLoadArgs) (esbuild.OnLoadResult, error) {
				source := "export default globalThis.fixtureBM;"
				if args.Path == "sdui" {
					source = string(sduiJS)
				}
				return esbuild.OnLoadResult{Contents: &source, Loader: esbuild.LoaderJS}, nil
			})
		}}},
	})
	if len(compiled.Errors) != 0 {
		t.Fatalf("compile shipped components: %v", compiled.Errors)
	}
	vm := goja.New()
	if _, err := vm.RunString(`
function mkEl(name) {
  var e = {name: name, kids: {}, handlers: {}, values: {}, hidden: true, textContent: '', style: {}};
  var html = '';
  Object.defineProperty(e, 'innerHTML', {get: function () { return html; }, set: function (v) { html = String(v); e.kids = {}; }});
  e.querySelector = function (sel) { if (!e.kids[sel]) e.kids[sel] = mkEl(sel); return e.kids[sel]; };
  e.querySelectorAll = function () { return []; };
  e.addEventListener = function (type, fn) { e.handlers[type] = fn; };
  e.removeEventListener = function () {};
  e.setAttribute = function () {};
  e.appendChild = function (c) { return c; };
  e.remove = function () {};
  return e;
}
var created = [];
var document = {getElementById: function () { return {}; }, createElement: function (tag) { var e = mkEl(tag); created.push(e); return e; }, body: mkEl('body')};
var window = {addEventListener: function () {}, removeEventListener: function () {}};
var location = {href: 'https://app.example.test/login', origin: 'https://app.example.test'};
function FormData(form) { this.get = function (k) { return form.values[k] === undefined ? null : form.values[k]; }; }
function setTimeout(fn) { fn(); }
var fetched = [];
function fetch(url, init) { fetched.push({url: url, init: init || {}}); return Promise.resolve({ok: true, status: 200, json: function () { return Promise.resolve({ok: true}); }}); }
var me = {id: 7, email: 'member@example.test', mfa_enabled: false};
var enrolled = [];
var answers = {};
var disabled = [];
var fixtureBM = {
  auth: {
    me: function () { return Promise.resolve(me); },
    refreshMe: function () { return Promise.resolve(me); },
    signIn: function () { return Promise.resolve(me); },
    signUp: function () { return Promise.resolve(me); },
  },
  mfa: {
    // The server refuses enrollment from a session without the password.
    enroll: function (password) {
      enrolled.push(password);
      if (!password) return Promise.reject(new Error('password required to enable MFA'));
      return Promise.resolve({secret: 'SECRETB32', otpauth_uri: 'otpauth://totp/App:member@example.test?secret=SECRETB32&issuer=App', qr_png: 'data:image/png;base64,QRPICTURE', backup_codes: ['bkp-one-1111', 'bkp-two-2222']});
    },
    verify: function () { return Promise.resolve({ok: true}); },
    disable: function (code) { disabled.push(code); return Promise.resolve({status: 'mfa_disabled'}); },
  },
  api: {post: function (path, body) { fetched.push({url: path, body: body}); return Promise.resolve({ok: true}); },
    get: function (path) { fetched.push({url: path}); return Promise.resolve(answers[path.split('?')[0]] || {}); },
    raw: {post: function (path, body) {
    fetched.push({url: path, init: {method: 'POST', body: body}});
    if (path === '/api/_auth/token' && body.password === 'right-password') return Promise.resolve({ok: true, status: 200, data: {token: 'minted-session-token', user_id: 7}});
    return Promise.resolve({ok: false, status: 401, data: {error: 'invalid credentials'}});
  }}},
};
function submit(form, values) { form.values = values || {}; return form.handlers.submit({preventDefault: function () {}}); }
`); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunString(string(compiled.OutputFiles[0].Contents)); err != nil {
		t.Fatal(err)
	}
	return vm
}

func sduiRun(t *testing.T, vm *goja.Runtime, js string) goja.Value {
	t.Helper()
	v, err := vm.RunString(js)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := v.Export().(*goja.Promise); ok {
		if p.State() != goja.PromiseStateFulfilled {
			t.Fatalf("component operation did not complete: %v", p.Result())
		}
		return p.Result()
	}
	return v
}

// StepUp confirms a password by exchanging it at /api/_auth/token, which
// mints a Bearer session the component has no use for. It ends that session
// at once, with the token as the only credential (credentials: 'omit', so
// the browser's own cookie session is untouched), so a confirmation leaves
// no live session behind.
func TestSDUIStepUpRevokesTheTokenItMints(t *testing.T) {
	t.Parallel()
	vm := sduiAuthVM(t)
	sduiRun(t, vm, `var result; sdui.StepUp({}).then(function (v) { result = v; }); 0`)
	sduiRun(t, vm, `submit(created[1].kids['[data-bm-body]'].kids['form'], {password: 'right-password'});`)
	if got := vm.Get("result").Export(); got != true {
		t.Fatalf("StepUp with the right password resolved %v", got)
	}
	revoked := sduiRun(t, vm, `JSON.stringify(fetched.filter(function (c) { return c.url === '/logout'; }).map(function (c) { return c.init; }))`).String()
	if !strings.Contains(revoked, `"Authorization":"Bearer minted-session-token"`) || !strings.Contains(revoked, `"credentials":"omit"`) || !strings.Contains(revoked, `"method":"POST"`) {
		t.Fatalf("minted step-up token was not revoked with only its own credential: %s", revoked)
	}

	vm = sduiAuthVM(t)
	sduiRun(t, vm, `var result; sdui.StepUp({}).then(function (v) { result = v; }); 0`)
	sduiRun(t, vm, `submit(created[1].kids['[data-bm-body]'].kids['form'], {password: 'wrong'});`)
	if got := vm.Get("result").Export(); got != nil {
		t.Fatalf("StepUp settled on a wrong password: %v", got)
	}
	if n := sduiRun(t, vm, `fetched.filter(function (c) { return c.url === '/logout'; }).length`).ToInteger(); n != 0 {
		t.Fatalf("a refused confirmation sent %d logout requests", n)
	}
}

// MfaSetup enrolls with the password the server requires from a signed-in
// session, reads the setup link from otpauth_uri as the server returns it,
// and shows the backup codes the server returns exactly once.
func TestSDUIMfaSetupEnrollsWithPasswordAndShowsBackupCodes(t *testing.T) {
	t.Parallel()
	vm := sduiAuthVM(t)
	sduiRun(t, vm, `var el = mkEl('target'); sdui.MfaSetup(el, {});`)
	if n := sduiRun(t, vm, `enrolled.length`).ToInteger(); n != 0 {
		t.Fatalf("MfaSetup enrolled before the user confirmed their password (%d calls)", n)
	}
	sduiRun(t, vm, `submit(el.kids['form'], {password: 'right-password'});`)
	if got := sduiRun(t, vm, `JSON.stringify(enrolled)`).String(); got != `["right-password"]` {
		t.Fatalf("enroll called with %s, want the confirmed password", got)
	}
	html := vm.Get("el").ToObject(vm).Get("innerHTML").String()
	for _, want := range []string{"SECRETB32", "otpauth://totp/App:member@example.test", "data:image/png;base64,QRPICTURE", "bkp-one-1111", "bkp-two-2222"} {
		i := strings.Index(html, want)
		if i < 0 {
			t.Fatalf("enrollment view lacks %q: %s", want, html)
		}
		open := strings.LastIndex(html[:i], "<")
		if tag := html[open:i]; !strings.Contains(tag, "data-bm-mask") {
			t.Errorf("%q is not inside a [data-bm-mask] element (session recordings would capture it): %s", want, tag)
		}
	}
	if !strings.Contains(html, "6-digit code") {
		t.Fatalf("enrollment view lacks the verify form: %s", html)
	}
}

// The server turns the factor off only for a current authenticator code, so
// the disable form asks for that code, not the password, and passes it to
// bm.mfa.disable.
func TestSDUIMfaSetupDisablesWithAnAuthenticatorCode(t *testing.T) {
	t.Parallel()
	vm := sduiAuthVM(t)
	sduiRun(t, vm, `me.mfa_enabled = true; var el = mkEl('target'); sdui.MfaSetup(el, {});`)
	html := vm.Get("el").ToObject(vm).Get("innerHTML").String()
	if !strings.Contains(html, "Disable 2FA") || !strings.Contains(html, `name="code"`) || strings.Contains(html, `type="password"`) {
		t.Fatalf("disable view must ask for an authenticator code, not a password: %s", html)
	}
	sduiRun(t, vm, `submit(el.kids['form'], {code: ' 123456 '});`)
	if got := sduiRun(t, vm, `JSON.stringify(disabled)`).String(); got != `["123456"]` {
		t.Fatalf("bm.mfa.disable called with %s, want the typed code", got)
	}
}

// Login/Signup navigate to opts.redirect only when it stays on this origin.
// Blocking script URLs is not enough here: an app that forwards a ?next=
// value would otherwise be an open redirect after sign-in.
func TestSDUILoginRedirectStaysOnThisOrigin(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/dashboard?tab=1":                       "/dashboard?tab=1",
		"settings":                               "settings",
		"https://app.example.test/projects":      "https://app.example.test/projects",
		"https://app.example.test?tab=2":         "https://app.example.test?tab=2",
		"https://app.example.test":               "https://app.example.test",
		`https://app.example.test\@evil.example`: "/",
		"https://evil.example/phish":             "/",
		"//evil.example/phish":                   "/",
		`/\evil.example`:                         "/",
		`\\evil.example`:                         "/",
		"/\t/evil.example":                       "/",
		" https://evil.example":                  "/",
		"https://app.example.test.evil.example/": "/",
		"https://app.example.test@evil.example/": "/",
		"javascript:alert(1)":                    "/",
	}
	for _, component := range []string{"Login", "Signup"} {
		for in, want := range cases {
			vm := sduiAuthVM(t)
			vm.Set("redirectTo", in)
			sduiRun(t, vm, `var el = mkEl('target'); sdui.`+component+`(el, {redirect: redirectTo});`)
			sduiRun(t, vm, `submit(el.kids['form'], {identifier: 'member@example.test', email: 'member@example.test', password: 'right-password'});`)
			if got := sduiRun(t, vm, `location.href`).String(); got != want {
				t.Errorf("%s redirect %q navigated to %q, want %q", component, in, got, want)
			}
		}
	}
}

// What the Reset component posts is what the server accepts: the new password
// twice, with the link's token. A dead link says so before anyone types.
func TestSDUIResetSendsWhatTheServerAccepts(t *testing.T) {
	f := newAnswerFixture(t, nil)
	f.post(f.app.Paths.ForgotPassword, url.Values{"email": {"writer@example.com"}}, false)
	next := nextPassword()
	vm := sduiAuthVM(t)
	vm.Set("token", f.mailedToken())
	vm.Set("next", next)
	sduiRun(t, vm, `answers['/api/_auth/reset-password'] = {valid: true}; var el = mkEl('target'); sdui.Reset(el, {token: token});`)
	sduiRun(t, vm, `submit(el.kids['form'], {password: next, confirm: next});`)
	var sent map[string]string
	if err := json.Unmarshal([]byte(sduiRun(t, vm, `JSON.stringify(fetched.filter(function (c) { return c.url === '/reset-password'; })[0].body)`).String()), &sent); err != nil {
		t.Fatal(err)
	}
	form := url.Values{}
	for k, v := range sent {
		form.Set(k, v)
	}
	if w := f.post("/reset-password", form, false); w.Code != http.StatusOK {
		t.Fatalf("the server refuses what the component posts: %d %s", w.Code, w.Body.String())
	}

	vm = sduiAuthVM(t)
	sduiRun(t, vm, `answers['/api/_auth/reset-password'] = {valid: false}; var el = mkEl('target'); sdui.Reset(el, {token: 'dead'});`)
	if got := sduiRun(t, vm, `String(el.kids['[data-bm-error]'].hidden) + el.kids['[data-bm-error]'].textContent`).String(); !strings.HasPrefix(got, "falseThis reset link is invalid") {
		t.Errorf("a dead link shows %q", got)
	}
}

// bm.auth.passwordProblem tells a person what the server would say.
func TestPasswordProblemMatchesTheServer(t *testing.T) {
	t.Parallel()
	_, js := signInStepVM(t)
	start := strings.Index(js, "function passwordProblem(")
	if start < 0 {
		t.Fatal("embedded/bm.js: passwordProblem not found")
	}
	end := strings.Index(js[start:], "\n}\n")
	vm := goja.New()
	if _, err := vm.RunString(js[start : start+end+3]); err != nil {
		t.Fatal(err)
	}
	accepted := 0
	for _, password := range []string{
		"", "a", "A", "!", "short", "longenough", "Longenough", "longenough!", "Longenough!", "SHORT!", "Aa!4567", "Aa!45678", "Aa 45678", "Aa~45678", "Aa`45678", "Aa_45678",
		"Éééé!é", "ééééé!A", "密码密码密!A", "\U0001F600\U0001F600!A", "Aaaaaaa\u20ac", strings.Repeat("A!", 64), strings.Repeat("A!", 64) + "x", strings.Repeat("é", 63) + "A!", strings.Repeat("é", 64) + "A!",
	} {
		vm.Set("password", password)
		v, err := vm.RunString("passwordProblem(password)")
		if err != nil {
			t.Fatalf("%q: %v", password, err)
		}
		got := ""
		if !goja.IsNull(v) {
			got = v.String()
		}
		if want := validatePasswordComplexity(password); got != want {
			t.Errorf("%q: the SDK says %q, the server %q", password, got, want)
		} else if want == "" {
			accepted++
		}
	}
	if accepted < 5 {
		t.Errorf("only %d of the samples are acceptable passwords", accepted)
	}
}
