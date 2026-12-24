//go:build !cli

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const saveNoteFlow = `
on:
  request:
    method: POST
    path: /api/save-note
    auth: required
    inputs: { title: { type: text, required: true } }
jobs:
  save:
    steps:
      - run: sql
        with:
          query: "INSERT INTO notes (org_id, title) VALUES (:_group_id, :title)"
      - run: respond
        with: { status: 200, json: { saved: true } }
`

// Two tabs of one browser: one was loaded for acme, the other switches the
// session to bolt. No mutation path of the first tab writes in bolt.
func TestWriteBuiltForAnotherTenantIsRefusedOnEveryPath(t *testing.T) {
	f := newServedTenants(t, "", map[string]string{"save-note": saveNoteFlow})
	sid := f.session("member", "acme", 0)
	f.exec("INSERT INTO notes (id, org_id, title) VALUES (1, 'bolt', 'kept')")
	f.want(f.send(sid, "POST", "/api/_switch_group", `{"group_id":"bolt"}`), 200, "the other tab switches")

	state := func() string {
		return f.text(`SELECT (SELECT group_concat(id || org_id || title) FROM notes) || '|' ||
			(SELECT COUNT(*) FROM _benmore_audit_log WHERE table_name = 'notes') || '|' ||
			(SELECT group_id FROM _benmore_sessions)`)
	}
	before := state()
	for _, tc := range []struct{ name, method, path, body, contentType string }{
		{"create", "POST", "/api/notes", `{"title":"x"}`, ""},
		{"update", "PATCH", "/api/notes/1", `{"title":"x"}`, ""},
		{"delete", "DELETE", "/api/notes/1", ``, ""},
		{"batch create", "POST", "/api/notes/batch", `[{"title":"x"}]`, ""},
		{"batch delete", "DELETE", "/api/notes/batch", `{"ids":[1]}`, ""},
		{"transaction", "POST", "/api/_transaction", `{"operations":[{"action":"create","table":"notes","data":{"title":"x"}}]}`, ""},
		{"ingest", "POST", "/api/notes/ingest", `{"title":"x"}`, "application/x-ndjson"},
		{"flow", "POST", "/api/save-note", `{"title":"x"}`, ""},
		{"upload", "POST", "/api/_upload", "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--b--\r\n", "multipart/form-data; boundary=b"},
		{"import", "POST", "/api/_import", `{"table":"notes"}`, ""},
		{"record lock", "POST", "/api/notes/1/lock", `{}`, ""},
	} {
		headers := []string{tenantHeader, "acme"}
		if tc.contentType != "" {
			headers = append(headers, "Content-Type", tc.contentType)
		}
		out := f.want(f.send(sid, tc.method, tc.path, tc.body, headers...), 409, tc.name)
		if out["code"] != "tenant_changed" || out["error"] != "tenant_changed" || out["group_id"] != "bolt" || out["docs"] == nil {
			t.Errorf("%s: answer %v", tc.name, out)
		}
		if got := state(); got != before {
			t.Fatalf("%s: a refused request changed %q to %q", tc.name, before, got)
		}
	}

	// The header names the session's own tenant, or is not there: as ever.
	for _, headers := range [][]string{{tenantHeader, "bolt"}, {tenantHeader, "%62olt"}, nil} {
		f.want(f.send(sid, "POST", "/api/save-note", `{"title":"mine"}`, headers...), 200, "a write in the current tenant")
	}
	if got := f.text("SELECT COUNT(*) FROM notes WHERE org_id = 'bolt' AND title = 'mine'"); got != "3" {
		t.Errorf("%s notes saved in the current tenant, want 3", got)
	}
	f.want(f.send(sid, "GET", "/api/notes", "", tenantHeader, "acme"), 200, "a read ignores the header")
	// A Bearer client gets the same answer.
	r := httptest.NewRequest("DELETE", "https://"+testRP+"/api/notes/1", nil)
	r.Header.Set("Authorization", "Bearer "+sid)
	r.Header.Set(tenantHeader, "acme")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	f.want(w, 409, "Bearer")
}

// A person removed from the organization a tab shows is a live member of
// another: the tab's write is refused, and the refusal does not move the
// session. The next ordinary request does.
func TestRefusedWriteOfARemovedMemberLeavesTheSession(t *testing.T) {
	f := newServedTenants(t, "", nil)
	sid := f.session("member", "acme", 0)
	row := func() string { return f.text("SELECT COALESCE(group_id, '') FROM _benmore_sessions") }

	f.exec("DELETE FROM org_members WHERE org_id = 'acme' AND user_id = ?", f.users["member"])
	for range 2 {
		out := f.want(f.send(sid, "POST", "/api/notes", `{"title":"x"}`, tenantHeader, "acme"), 409, "removed from acme")
		if out["group_id"] != "bolt" || row() != "acme" {
			t.Fatalf("answered %v and left the session in %q", out, row())
		}
	}
	if out := f.want(f.send(sid, "GET", "/api/_auth/profile", ""), 200, "profile"); out["group_id"] != "bolt" || row() != "bolt" {
		t.Fatalf("the next read answered %v and left the session in %q", out["group_id"], row())
	}

	f.exec("DELETE FROM org_members WHERE user_id = ?", f.users["member"])
	out := f.want(f.send(sid, "POST", "/api/notes", `{"title":"x"}`, tenantHeader, "bolt"), 409, "removed from both")
	if group, present := out["group_id"]; !present || group != nil {
		t.Errorf("group_id of an account in no tenant: %v", out)
	}
	if got := f.text("SELECT COUNT(*) FROM notes"); got != "0" {
		t.Errorf("%s notes written", got)
	}
}

// The switch lands while the first tab's request is being read, slowly enough
// for the per-request session cache to expire. The write is made in the
// tenant the tab named, or not at all.
func TestTenantSwitchDuringAWriteNeverRedirectsIt(t *testing.T) {
	f := newServedTenants(t, "", map[string]string{"save-note": saveNoteFlow})
	for _, path := range []string{"/api/notes", "/api/save-note"} {
		sid := f.session("member", "acme", 0)
		w := f.sendReader(sid, "POST", path, &endingBody{strings.NewReader(`{"title":"x"}`), func() {
			f.exec("UPDATE _benmore_sessions SET group_id = 'bolt' WHERE id = ?", sessionStorageKey(sid))
			time.Sleep(requestSessionCacheTTL + 50*time.Millisecond)
		}}, tenantHeader, "acme")
		if got := f.text("SELECT COUNT(*) FROM notes WHERE org_id = 'bolt'"); got != "0" {
			t.Errorf("%s: answered %d and wrote in bolt", path, w.Code)
		}
	}
}
