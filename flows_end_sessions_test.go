//go:build !cli

package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func endSessionsFlow(name, role, before, after string) string {
	return `on:
  request: { method: POST, path: /api/` + name + `, role: ` + role + `, transaction: true }
jobs:
  run:
    steps:
` + before + `      - id: out
        run: end_sessions
        with: { user_id: "${{ params.id }}" }
` + after + `      - run: respond
        with: { status: 200, json: { scope: "${{ steps.out.outputs.scope }}", sessions: "${{ steps.out.outputs.sessions }}" } }
`
}

func TestEndSessionsReachesOnlyTheAccountsTheCallerMaySignOut(t *testing.T) {
	const suspend = "      - query: \"UPDATE org_members SET active = 0 WHERE user_id = :id AND org_id = :_group_id\"\n"
	const join = "      - query: \"INSERT INTO org_members (org_id, user_id) VALUES (:_group_id, :id)\"\n"
	f := newServedTenants(t, "", map[string]string{
		"suspend": endSessionsFlow("suspend", "lead", suspend, ""),
		"grab":    endSessionsFlow("grab", "lead", join, ""),
		"broken":  endSessionsFlow("broken", "lead", suspend, "      - query: \"INSERT INTO no_such_table (id) VALUES (1)\"\n"),
		"lockout": endSessionsFlow("lockout", "admin", "", ""),
	})
	f.exec("INSERT INTO _benmore_users (username, email, role, verified) VALUES ('staff', 'staff@example.com', 'user', 1), ('stranger', 'stranger@example.com', 'user', 1), ('boss', 'boss@example.com', 'admin', 1)")
	for _, name := range []string{"staff", "stranger", "boss"} {
		f.users[name] = toInt64(f.text("SELECT CAST(id AS TEXT) FROM _benmore_users WHERE username = ?", name))
	}
	f.exec("INSERT INTO org_members (org_id, user_id) VALUES ('acme', ?), ('bolt', ?), ('acme', ?)", f.users["staff"], f.users["stranger"], f.users["boss"])
	lead := f.session("lead", "acme", 0)
	call := func(sid, flow, target string) (int, string) {
		t.Helper()
		w := f.send(sid, "POST", "/api/"+flow, fmt.Sprintf(`{"id":%d}`, f.users[target]))
		return w.Code, w.Body.String()
	}
	open := func(name, org string) int64 {
		return toInt64(f.text("SELECT CAST(COUNT(*) AS TEXT) FROM _benmore_sessions WHERE user_id = ? AND COALESCE(group_id, '') = ?", f.users[name], org))
	}
	for _, name := range []string{"staff", "stranger", "boss", "root"} {
		f.session(name, map[string]string{"staff": "acme", "stranger": "bolt", "boss": "acme"}[name], time.Hour)
	}
	f.session("member", "acme", 0)
	f.session("member", "bolt", 0)

	// Outside the caller's tenant, an admin, the caller, nobody.
	f.users["nobody"] = 9999
	for _, c := range [][2]string{{"suspend", "stranger"}, {"grab", "stranger"}, {"suspend", "boss"}, {"suspend", "root"}, {"suspend", "lead"}, {"suspend", "nobody"}} {
		if code, body := call(lead, c[0], c[1]); code != http.StatusForbidden || !strings.Contains(body, `"target_not_allowed"`) {
			t.Errorf("a tenant lead on %s via %s: %d %s", c[1], c[0], code, body)
		}
	}
	if open("stranger", "bolt") != 1 || open("boss", "acme") != 1 || open("root", "") != 1 || open("lead", "acme") != 1 {
		t.Error("a refused call ended a session")
	}
	if n := f.text("SELECT COUNT(*) FROM org_members WHERE org_id = 'acme' AND user_id = ?", f.users["stranger"]); n != "0" {
		t.Error("a refused call kept its other writes")
	}
	// A flow that fails after the step signs nobody out.
	if code, body := call(lead, "broken", "staff"); code < 500 || open("staff", "acme") != 1 {
		t.Errorf("a failed flow: %d %s, %d sessions left", code, body, open("staff", "acme"))
	}

	// The member the flow has just suspended, with everything they hold.
	f.exec("INSERT INTO _benmore_api_tokens (user_id, name, token_hash, scopes) VALUES (?, 'x', 'h', '*')", f.users["staff"])
	if code, body := call(lead, "suspend", "staff"); code != 200 || !strings.Contains(body, `"account"`) || open("staff", "acme") != 0 {
		t.Errorf("suspending a member: %d %s, %d sessions left", code, body, open("staff", "acme"))
	}
	if n := f.text("SELECT COUNT(*) FROM _benmore_api_tokens WHERE user_id = ?", f.users["staff"]); n != "0" {
		t.Error("the suspended member keeps an API token")
	}
	if got := f.text("SELECT user_email || ' ' || new_values FROM _benmore_audit_log WHERE action = 'sessions_ended' AND row_id = ?", fmt.Sprint(f.users["staff"])); !strings.HasPrefix(got, "lead@example.com ") || !strings.Contains(got, `"flow":"suspend"`) {
		t.Errorf("audit row = %q", got)
	}
	// A member of two tenants keeps the other one.
	if code, body := call(lead, "suspend", "member"); code != 200 || !strings.Contains(body, `"tenant"`) || open("member", "acme") != 0 || open("member", "bolt") != 1 {
		t.Errorf("a member of two tenants: %d %s, acme %d, bolt %d", code, body, open("member", "acme"), open("member", "bolt"))
	}

	// A global admin reaches any account but an admin's.
	root := f.session("root", "", 0)
	if code, body := call(root, "lockout", "stranger"); code != 200 || open("stranger", "bolt") != 0 {
		t.Errorf("a global admin: %d %s", code, body)
	}
	if code, _ := call(root, "lockout", "boss"); code != http.StatusForbidden || open("boss", "acme") != 1 {
		t.Errorf("a global admin on another admin: %d", code)
	}
	probe := createDelegatedSession(f.app.DB, f.users["root"], "root@example.com", "", time.Hour)
	if code, body := call(probe, "lockout", "member"); code != http.StatusForbidden || !strings.Contains(body, `"credential_not_allowed"`) {
		t.Errorf("a delegated session: %d %s", code, body)
	}
}

func TestEndSessionsRefusedWhenWritten(t *testing.T) {
	t.Parallel()
	good := endSessionsFlow("x", "lead", "", "")
	if msg := validateFlowsYAML(good); msg != "" {
		t.Fatal(msg)
	}
	swap := func(from, to string) string { return strings.Replace(good, from, to, 1) }
	for want, file := range map[string]string{
		"needs a `role:`":         swap("role: lead", "auth: required"),
		"transaction: true":       swap(", transaction: true", ""),
		"mode: async":             swap("transaction: true", "transaction: true, mode: async"),
		"cannot be a GET":         swap("POST", "GET"),
		"needs `user_id`":         swap(`user_id: "${{ params.id }}"`, `user_id: ""`),
		"inside `for_each`":       swap("      - id: out\n        run: end_sessions\n        with: { user_id: \"${{ params.id }}\" }\n", "      - for_each: ${{ params.ids }}\n        as: id\n        steps:\n          - run: end_sessions\n            with: { user_id: \"${{ id }}\" }\n"),
		"an HTTP request trigger": "on:\n  schedule: { cron: '@daily' }\njobs:\n  x:\n    steps:\n      - run: end_sessions\n        with: { user_id: \"5\" }\n",
	} {
		if msg := validateFlowsYAML(file); !strings.Contains(msg, want) {
			t.Errorf("%s: %q", want, msg)
		}
		if flows, err := parseGHAFlowFile("x.yaml", []byte(file)); err == nil {
			t.Errorf("%s: a deployed file still loads %d flows", want, len(flows))
		}
	}
}
