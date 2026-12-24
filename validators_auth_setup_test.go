//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// authSetupFixture writes files into a new app directory.
func authSetupFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, dir, name, content)
	}
	return dir
}

// `benmore check` warns about each sign-in setting that leaves somebody
// outside, and is quiet once the app does what the warning says.
func TestCheckWarnsAboutSignInDeadEnds(t *testing.T) {
	const signInPage = `<form method="post"><input type="password" name="password"></form>`
	const membership = "groups:\n  table: members\n  key: org_id\n  user_field: email\n"
	const members = "model Member {\n  id Int @id @default(autoincrement())\n  email String\n  org_id Int\n  @@map(\"members\")\n}\n"
	const codeFlow = `name: Code sign-in
on:
  request:
    path: /api/code-login
    method: POST
    inputs:
      email: {type: email, required: true}
      code: {type: text, required: true}
jobs:
  main:
    steps:
      - id: r
        run: respond
        with:
          sign_in_code: login
`
	page := func(name string) map[string]string {
		return map[string]string{"static/" + name + ".html": "<html></html>"}
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		says  string            // what the warning says
		fix   map[string]string // files that make it stop
	}{
		{"no code page", map[string]string{"app.yaml": "auth: {otp: true}\n"}, "no page serves /verify-otp", page("verify-otp")},
		{"no code page, script draws it", map[string]string{"app.yaml": "auth: {otp: true}\n"}, "no page serves /verify-otp",
			map[string]string{"static/app.tsx": `if (path === "/verify-otp") return <Code/>;`}},
		{"no authenticator page for a role", map[string]string{"app.yaml": "auth: {require_mfa_for_roles: admin}\n"}, "no page serves /verify-mfa", page("verify-mfa")},
		{"no authenticator page for an app that enrolls", map[string]string{"app.yaml": "auth: {identifier: email}\n", "static/account.tsx": "await bm.mfa.enroll(code)"},
			"no page serves /verify-mfa", page("verify-mfa")},
		{"no reset page", map[string]string{"app.yaml": "auth: {identifier: email}\n", "static/login.html": signInPage, "static/forgot-password.html": "<html></html>"},
			"no page serves /reset-password", page("reset-password")},
		{"no reset page, only linked", map[string]string{"app.yaml": "auth: {identifier: email}\n", "static/login.html": signInPage + `<a href="/forgot-password">Forgot?</a>`},
			"no page serves /forgot-password", map[string]string{"app.yaml": "auth: {password_reset: false}\n"}},
		{"nothing verifies an address", map[string]string{"app.yaml": "auth: {require_verified: true}\n"}, "nothing sends a verification mail", map[string]string{"app.yaml": "auth: {require_verified: true, verify_email: true}\n"}},
		{"membership by email", map[string]string{"app.yaml": "auth: {identifier: email}\n" + membership, "schema.prisma": members}, "membership is keyed by email",
			map[string]string{"app.yaml": "auth: {verify_email: true}\n" + membership}},
		{"unknown role", map[string]string{"app.yaml": "auth: {require_mfa_for_roles: \"manager\"}\nroles:\n  editor: {}\n"}, "not a role declared under roles:",
			map[string]string{"app.yaml": "auth: {require_mfa_for_roles: \"editor, admin\"}\nroles:\n  editor: {}\n"}},
		{"passkeys turned off", map[string]string{"app.yaml": "auth: {oauth_only: true}\n", "static/login.tsx": "bm.passkeys.signIn()"}, "turns passkeys off",
			map[string]string{"app.yaml": "auth: {oauth_only: true, passkeys: true}\n"}},
		{"no phone field", map[string]string{"app.yaml": "auth: {identifier: phone}\n", "static/signup.html": `<form action="/signup" method="post"><input name="email"></form>`}, "has no phone field",
			map[string]string{"static/signup.html": `<form action="/signup" method="post"><input name="email"><input name="phone"></form>`}},
		{"code flow beside auth.otp", map[string]string{"app.yaml": "auth: {otp: true}\n", "flows/code-login.yaml": codeFlow}, "answers with sign_in_code",
			map[string]string{"app.yaml": "auth: {identifier: email}\n"}},
		{"hook on the sign-up", map[string]string{"app.yaml": "auth: {identifier: email}\n", "schema.prisma": members, "hooks.yaml": "before_insert:\n  _benmore_users:\n    - sql: \"SELECT 1\"\n"}, "does not run for a sign-up",
			map[string]string{"hooks.yaml": "on_insert:\n  _benmore_users:\n    - sql: \"SELECT 1\"\n"}},
		{"hook on another framework table", map[string]string{"app.yaml": "auth: {identifier: email}\n", "schema.prisma": members, "hooks.yaml": "on_delete:\n  _benmore_sessions:\n    - sql: \"SELECT 1\"\n"}, "it is a framework table",
			map[string]string{"hooks.yaml": "on_insert: {}\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := authSetupFixture(t, tc.files)
			found := func() []string {
				var out []string
				for _, f := range RunSourceCheck(dir, "").Findings {
					if strings.Contains(f.Message, tc.says) {
						out = append(out, f.Severity+": "+f.Message)
					}
				}
				return out
			}
			if got := found(); len(got) != 1 || !strings.HasPrefix(got[0], "warning: ") {
				t.Fatalf("want one warning with %q, got %v", tc.says, got)
			}
			for name, content := range tc.fix {
				writeTestFile(t, dir, name, content)
			}
			if got := found(); len(got) != 0 {
				t.Errorf("still warned after the fix: %v", got)
			}
		})
	}
	// A new app is clean.
	dir := t.TempDir()
	if err := WriteHTMLScaffoldFiles(dir, "Notes"); err != nil {
		t.Fatal(err)
	}
	for _, f := range authzWarnings(dir) {
		t.Errorf("the scaffold: %s: %s", f.Severity, f.Message)
	}
}

// The confirmation of an account erasure is typed by the person: an input
// that defaults to it is worth a warning, not a refusal.
func TestPurgeConfirmDefaultIsFlagged(t *testing.T) {
	flow := func(confirm string) string {
		return "on:\n  request:\n    path: /api/erase\n    inputs:\n      confirm: {" + confirm + "}\njobs:\n  main:\n    steps:\n      - run: purge_current_user\n        with: {confirm: \"{{confirm}}\"}\n"
	}
	if got := ghaPurgeDefaultConfirmWarnings(flow("type: string, default: DELETE")); len(got) != 1 {
		t.Errorf("a default was not flagged: %v", got)
	}
	if got := ghaPurgeDefaultConfirmWarnings(flow("type: string, required: true")); len(got) != 0 {
		t.Errorf("flagged without a default: %v", got)
	}
}

// auth.login_path moves the sign-in page and every redirect to it. The address
// the SDK posts to stays, and a path the framework serves is refused.
func TestLoginPath(t *testing.T) {
	for value, ok := range map[string]bool{
		"/signin": true, "/account/sign-in": true, "/login": true,
		"/": false, "signin": false, "//evil.example": false, "https://evil.example/": false, "/signin/": false, "/signin?x=1": false, "/{id}": false,
		"/signup": false, "/verify-otp": false, "/api/login": false, "/static/login": false, "/_admin": false, "/settings/login": false, "/a/../b": false,
	} {
		if msg := validateAppYAML("auth:\n  login_path: \"" + value + "\"\n"); (msg == "") != ok {
			t.Errorf("login_path %q: %q", value, msg)
		}
	}
	for _, bad := range []string{"5", "1441", "soon"} {
		if msg := validateAppYAML("auth:\n  reset_link_minutes: " + bad + "\n"); !strings.Contains(msg, "reset_link_minutes") {
			t.Errorf("reset_link_minutes %s: %q", bad, msg)
		}
	}
	const valid = "auth:\n  signup_fields: company\n  signup_required: company, first_name\n  reset_link_minutes: 1440\n"
	if msg := validateAppYAML(valid) + validateSignupFields(valid); msg != "" {
		t.Errorf("valid settings refused: %s", msg)
	}
	if msg := validateSignupFields("auth:\n  signup_required: company\n"); !strings.Contains(msg, "signup_required") {
		t.Errorf("a required field no sign-up accepts: %q", msg)
	}

	dir := authSetupFixture(t, map[string]string{"app.yaml": "auth: {login_path: /signin}\n"})
	app, err := loadApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Shutdown)
	mux, err := buildAppMuxChecked(app, false, "https://"+testRP)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/signin", "/login"} {
		f := &answerFixture{credentialFixture: &credentialFixture{noteMutationFixture: &noteMutationFixture{app: app, mux: mux}, t: t}}
		body := answerBody(t, f.post(path, map[string][]string{"email": {"nobody@example.com"}, "password": {"x"}}, false))
		if body["code"] != string(authCodeInvalidCredentials) {
			t.Errorf("POST %s: %v", path, body)
		}
	}
	if app.Paths.Login != "/signin" {
		t.Errorf("the sign-in page is %s", app.Paths.Login)
	}
}
