//go:build !cli

package main

import (
	"net/http"
	"net/url"
	"testing"
)

func newRecordFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	f := newNoteMutationFixture(t)
	mustExecArgs(t, f.app.DB, "INSERT INTO notes (id,user_id,title) VALUES (1,?,'original')", f.uid)
	return f
}

func (f *noteMutationFixture) audits(t *testing.T, actions ...string) []bulkAuditRow {
	t.Helper()
	rows := bulkAuditRows(t, f.app, "notes")
	if len(rows) != len(actions) {
		t.Fatalf("want audit actions %v, got %+v", actions, rows)
	}
	for i, row := range rows {
		if row.Action != actions[i] || row.UserID != f.uid || row.RowID != "1" {
			t.Fatalf("want %s by owner on note 1, got %+v", actions[i], row)
		}
	}
	return rows
}

func TestRecordShareRevokeByIDContract(t *testing.T) {
	checkRecordGrant(t, false)
}

func TestRecordShareRevokeByEmailContract(t *testing.T) {
	checkRecordGrant(t, true)
}

// The same reader follows the row from private to shared and back. Read
// through the API after each decision so the ledger alone cannot prove access.
func checkRecordGrant(t *testing.T, byEmail bool) {
	t.Helper()
	f := newRecordFixture(t)
	RegisterPermissionRoutes(f.mux, f.app)
	const peer = "peer@example.com"
	const grant = `SELECT id FROM _benmore_permissions WHERE resource_type='notes'
		AND resource_id='1' AND grant_type='user' AND grantee_id=? AND permission='view' AND granted_by=?`
	private := func(why string) {
		t.Helper()
		assertStatus(t, f.mux, "GET", "/api/notes/1", f.peerSID, nil, http.StatusNotFound)
		if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_permissions") != "0" {
			t.Fatalf("%s: unexpected grant", why)
		}
		f.silent(t, why)
	}
	unshared := func(why string) {
		t.Helper()
		private(why)
		f.audits(t)
	}
	unshared("initial")
	f.exercise(t, "POST", "/api/notes/1/share", `{"email":"peer@example.com","permission":"view"}`,
		`CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_permissions
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, unshared)

	id := gateScalar(t, f.app, grant, peer, f.uid)
	shared := func(why string) {
		t.Helper()
		assertStatus(t, f.mux, "GET", "/api/notes/1", f.peerSID, nil, http.StatusOK)
		if gateScalar(t, f.app, grant, peer, f.uid) != id {
			t.Fatalf("%s: expected the same grant", why)
		}
		audit := f.audits(t, "share")[0]
		if audit.New["shared_with"] != peer || audit.New["permission"] != "view" {
			t.Fatalf("wrong grant audit: %+v", audit)
		}
		f.silent(t, why)
	}
	shared("granted")
	path, key, target := "/api/notes/1/share/"+id, "permission_id", id
	if byEmail {
		path, key, target = "/api/notes/1/permissions/"+url.PathEscape(peer), "shared_with", peer
	}
	assertStatus(t, f.mux, "DELETE", path, f.peerSID, nil, http.StatusForbidden)
	shared("reader cannot revoke")
	f.exercise(t, "DELETE", path, "",
		`CREATE TRIGGER fail_write BEFORE DELETE ON _benmore_permissions
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, shared)
	private("revoked")
	audit := f.audits(t, "share", "revoke_share")[1]
	if audit.New[key] != target {
		t.Fatalf("wrong revocation target: %+v", audit)
	}
}

func TestRecordLockLifecycleContract(t *testing.T) {
	f := newRecordFixture(t)
	RegisterLockRoutes(f.mux, f.app)
	mustExec(t, f.app.DB, `INSERT INTO _benmore_permissions
		(resource_type,resource_id,grant_type,grantee_id,permission) VALUES ('notes','1','user','peer@example.com','edit')`)
	const path = "/api/notes/1/lock"
	check := func(reason, want string) {
		t.Helper()
		if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_locks"); n != want {
			t.Fatalf("%s: lock count %s, want %s", reason, n, want)
		}
		if want == "1" && gateScalar(t, f.app, `SELECT count(*) FROM _benmore_locks WHERE
			table_name='notes' AND row_id='1' AND user_id=? AND datetime(expires_at)>=datetime('now')`, f.uid) != "1" {
			t.Fatalf("%s: owner should hold the active lock", reason)
		}
		if gateScalar(t, f.app, "SELECT title FROM notes WHERE id=1") != "original" {
			t.Fatalf("%s: content changed", reason)
		}
		f.silent(t, reason)
	}
	f.exercise(t, "POST", path, "", `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_locks
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, func(reason string) { check(reason, "0") })
	check("acquired", "1")
	assertStatus(t, f.mux, "POST", path, f.sid, nil, http.StatusOK)
	check("renewed", "1")
	assertStatus(t, f.mux, "POST", path, f.peerSID, nil, http.StatusConflict)
	assertStatus(t, f.mux, "DELETE", path, f.peerSID, nil, http.StatusForbidden)
	edit := map[string]any{"title": "edited"}
	assertStatus(t, f.mux, "PATCH", "/api/notes/1", f.peerSID, edit, http.StatusConflict)
	check("competing editor", "1")
	f.exercise(t, "DELETE", path, "", `CREATE TRIGGER fail_write BEFORE DELETE ON _benmore_locks
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, func(reason string) { check(reason, "1") })
	check("released", "0")
	assertStatus(t, f.mux, "PATCH", "/api/notes/1", f.peerSID, edit, http.StatusOK)
	if gateScalar(t, f.app, "SELECT title FROM notes WHERE id=1") != "edited" {
		t.Fatal("editor's change missing after release")
	}
}

func TestRecordVersionRevertContract(t *testing.T) {
	f := newRecordFixture(t)
	cfg := &VersionedConfig{Tables: []string{"notes"}}
	if err := InstallVersioningTriggers(f.app.DB, cfg); err != nil {
		t.Fatal(err)
	}
	RegisterVersioningAPI(f.mux, f.app, cfg)
	mustExec(t, f.app.DB, "UPDATE notes SET title='current' WHERE id=1")
	check := func(title, versions string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT title FROM notes WHERE id=1 AND user_id=?", f.uid) != title ||
			gateScalar(t, f.app, "SELECT count(*) FROM notes_history WHERE id=1") != versions {
			t.Fatalf("want %q with %s prior versions", title, versions)
		}
	}
	unchanged := func(why string) {
		t.Helper()
		check("current", "1")
		f.audits(t)
		f.silent(t, why)
	}
	const path = "/api/notes/1/revert/1"
	assertStatus(t, f.mux, "POST", path, f.peerSID, nil, http.StatusNotFound)
	unchanged("other user")
	f.exercise(t, "POST", path, "", failNoteAudit, unchanged)
	check("original", "2")
	if gateScalar(t, f.app, "SELECT title FROM notes_history WHERE id=1 AND _version=2") != "current" {
		t.Fatal("revert did not preserve the displaced value")
	}
	f.audits(t, "update", "revert")
	if gateScalar(t, f.app, `SELECT json_extract(old_values,'$._reverted_to_version')
		FROM _benmore_audit_log WHERE table_name='notes' AND action='revert'`) != "1" {
		t.Fatal("revert audit missing target version")
	}
	f.published(t, "update")
}
