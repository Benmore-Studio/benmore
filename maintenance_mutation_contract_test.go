//go:build !cli && !windows

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The two routes that rewrite encrypted data: a new key for everything, and a
// new index for one column. Each needs an admin who is still one when the
// data is written, and leaves an audit row naming that admin.
func TestEncryptionMaintenanceRouteContracts(t *testing.T) {
	newKey := strings.Repeat("rotated-key-", 6)
	for _, tc := range []struct {
		name, path, action string
		body               map[string]any
	}{
		{"new key", "/api/_internal/encryption/rotate", "encryption_key_rotated", map[string]any{"new_key": newKey, "confirm": true}},
		{"new index", "/api/_internal/blind/backfill", "blind_index_backfilled", map[string]any{"table": "patients", "column": "ssn", "confirm": true}},
	} {
		body, err := json.Marshal(tc.body)
		if err != nil {
			t.Fatal(err)
		}
		open := func(t *testing.T) (f blindRotationFixture, state func() string) {
			f = newBlindRotationFixture(t)
			f.seed(t)
			appEncryptionRotationMustExec(t, f.app.DB, "UPDATE patients SET ssn_blind = 'stale' WHERE id = 1")
			return f, func() string {
				return gateScalar(t, f.app, "SELECT group_concat(COALESCE(ssn,'') || COALESCE(ssn_blind,'')) FROM patients")
			}
		}
		send := func(f blindRotationFixture, sid, csrf string, during func(), bearer ...string) *httptest.ResponseRecorder {
			req := httptest.NewRequest("POST", tc.path, &endingBody{strings.NewReader(string(body)), during})
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", csrf)
			if len(bearer) == 0 {
				req.AddCookie(sessionCookie(sid, false, time.Hour))
			}
			for _, token := range bearer {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			f.mux.ServeHTTP(w, req)
			return w
		}
		t.Run(tc.name, func(t *testing.T) {
			f, state := open(t)
			before, csrf := state(), authMintCSRFToken(f.admin)
			unchanged := func(when string, w *httptest.ResponseRecorder, code int) {
				t.Helper()
				if w.Code != code || state() != before {
					t.Errorf("%s: answered %d, want %d; changed %v: %s", when, w.Code, code, state() != before, w.Body.String())
				}
				if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=?", tc.action); n != "0" {
					t.Errorf("%s: %s audit rows", when, n)
				}
			}
			scoped := CreateSession(f.app.DB, GetSessionFromDB(f.app.DB, f.admin).UserID, "admin@example.com", "", time.Hour, "patients:write")
			unchanged("without a CSRF token", send(f, f.admin, "", nil), http.StatusForbidden)
			unchanged("as an ordinary account", send(f, f.owner, authMintCSRFToken(f.owner), nil), http.StatusForbidden)
			unchanged("with a scoped credential of the admin", send(f, "", "", nil, scoped), http.StatusForbidden)
			mustExec(t, f.app.DB, failNoteAudit)
			w := send(f, f.admin, csrf, nil)
			unchanged("with the audit row failing", w, http.StatusInternalServerError)
			if w.Header().Get(requestIDHeader) == "" || strings.Contains(w.Body.String(), "fixture storage detail") {
				t.Errorf("the fault: %v %s", w.Header(), w.Body.String())
			}
			mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
			live := subscribeFlowRealtime(t, f.app, f.admin)
			if w := send(f, f.admin, csrf, nil); w.Code != http.StatusOK || state() == before {
				t.Errorf("the change: %d %s", w.Code, w.Body.String())
			}
			admin := GetSessionFromDB(f.app.DB, f.admin)
			if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=? AND user_id=? AND user_email=?", tc.action, admin.UserID, admin.Email); n != "1" {
				t.Errorf("%s audit rows name the admin", n)
			}
			if sse, ws := live.drain(); len(sse)+len(ws) != 0 {
				t.Errorf("published %v %v", sse, ws)
			}
		})
		for ending, end := range map[string]struct {
			sql  string
			code int
		}{
			"signed out": {"DELETE FROM _benmore_sessions WHERE user_id = ?", http.StatusUnauthorized},
			"demoted":    {"UPDATE _benmore_users SET role = 'user' WHERE id = ?", http.StatusForbidden},
		} {
			t.Run(tc.name+" by an admin "+ending+" meanwhile", func(t *testing.T) {
				f, state := open(t)
				before, admin := state(), GetSessionFromDB(f.app.DB, f.admin)
				w := send(f, f.admin, authMintCSRFToken(f.admin), func() { mustExecArgs(t, f.app.DB, end.sql, admin.UserID) })
				if w.Code != end.code || state() != before {
					t.Errorf("answered %d, want %d; changed %v", w.Code, end.code, state() != before)
				}
			})
		}
	}
}

// A request whose key cannot be read is refused: it must not become a
// rotation to a key the caller never sent.
func TestKeyRotationRefusesABodyItCannotRead(t *testing.T) {
	f := newBlindRotationFixture(t)
	f.seed(t)
	w := crudScopeRequest(t, f.mux, http.MethodPost, "/api/_internal/encryption/rotate", f.admin, map[string]any{"confirm": true, "new_key": 5})
	if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='encryption_key_rotated'"); w.Code != http.StatusBadRequest || n != "0" {
		t.Errorf("answered %d with %s rotations: %s", w.Code, n, w.Body.String())
	}
}

// Once the data is under the new key, a file that cannot be written any more
// does not turn the answer into "failed": the rotation happened.
func TestKeyRotationReportsAKeyItCouldNotSave(t *testing.T) {
	f := newBlindRotationFixture(t)
	f.seed(t)
	old := rotationCommitted
	t.Cleanup(func() { rotationCommitted = old })
	rotationCommitted = func() {
		// A directory in the file's place cannot be replaced by a file.
		env := filepath.Join(f.app.Dir, "env.yaml")
		_ = os.Remove(env)
		if err := os.MkdirAll(filepath.Join(env, "held"), 0o755); err != nil {
			t.Error(err)
		}
	}
	out := f.post(t, "/api/_internal/encryption/rotate", map[string]any{"new_key": strings.Repeat("rotated-key-", 6), "confirm": true})
	if warning, _ := out["warning"].(string); out["status"] != "rotated" || !strings.Contains(warning, "ENCRYPTION_KEY") || strings.Contains(warning, "rotated-key-") {
		t.Errorf("answered %v", out)
	}
	f.expectFound(t, "after the rotation")
}

// The admin panel writes a row through the same pipeline as the API: the same
// refusals, one audit row naming the admin, the same events.
func TestAdminPanelRouteContracts(t *testing.T) {
	for _, tc := range []struct{ name, path, body, action, title string }{
		{"create", "create", `{"title":"after"}`, "insert", "after"},
		{"update", "update/2", `{"title":"after"}`, "update", "after"},
		{"delete", "delete/2", ``, "delete", "before"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdminPanelFixture(t)
			rows := "SELECT COALESCE(group_concat(id || ':' || title || ':' || (deleted_at IS NOT NULL)), '') FROM notes"
			mustExecArgs(t, f.app.DB, "INSERT INTO notes (id,user_id,title) VALUES (1,?,'peer')", f.peerID)
			if tc.action != "insert" {
				mustExecArgs(t, f.app.DB, "INSERT INTO notes (id,user_id,title) VALUES (2,?,'before')", f.uid)
			}
			before := gateScalar(t, f.app, rows)
			unchanged := func(reason string) {
				t.Helper()
				if got := gateScalar(t, f.app, rows); got != before || len(bulkAuditRows(t, f.app, "notes")) != 0 {
					t.Fatalf("%s: rows %s, want %s; audit %+v", reason, got, before, bulkAuditRows(t, f.app, "notes"))
				}
				f.silent(t, reason)
			}
			f.exerciseRefusing(t, "admin access", "POST", "/_admin/api/notes/"+tc.path, tc.body, failNoteAudit, unchanged)
			want := "1:peer:0,2:" + tc.title + ":0"
			if tc.action == "delete" {
				want = "1:peer:0,2:before:1"
			}
			if got := gateScalar(t, f.app, rows); got != want {
				t.Errorf("rows %s, want %s", got, want)
			}
			if audit := bulkAuditRows(t, f.app, "notes"); len(audit) != 1 || audit[0].Action != tc.action || audit[0].RowID != "2" || audit[0].UserID != f.uid {
				t.Errorf("audit %+v", audit)
			}
			f.published(t, tc.action)
		})
	}
}

// newAdminPanelFixture is the notes app with its writer an admin.
func newAdminPanelFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	f := newNoteMutationFixture(t)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='admin' WHERE id=?", f.uid)
	RegisterAdminRoutes(f.mux, f.app)
	// A connection ends with the role it was opened under.
	f.writer = subscribeFlowRealtime(t, f.app, f.sid)
	return f
}

// The Tools page runs an admin's flow. A request without its token, or from
// anyone but a full admin, runs nothing; a flow that fails partway leaves
// nothing and publishes nothing. The admin sees the flow's own error, as on
// the flow's route (TestAdminToolsRunnerRedactsFlowError covers its secrets).
func TestAdminToolRouteContract(t *testing.T) {
	f := newAdminPanelFixture(t)
	f.app.Flows = append(f.app.Flows, Flow{Name: "stamp", Role: "admin", Transaction: true, Trigger: FlowTrigger{Type: "http", Method: "POST", Path: "/api/admin/stamp"},
		Steps: []FlowStep{
			{Name: "add", Type: "sql", SQL: "INSERT INTO notes (user_id, title) VALUES (:user_id, 'stamp')"},
			{Name: "log", Type: "sql", SQL: "INSERT INTO stamps (note) VALUES ('stamp')"},
		}})
	mustExec(t, f.app.DB, "CREATE TABLE stamps (note TEXT)")
	run := func(sid, csrf, bearer string) (int, string) {
		form := url.Values{"_flow_path": {"/api/admin/stamp"}, "_csrf": {csrf}}
		r := httptest.NewRequest("POST", "/_admin/tools/run", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		} else {
			r.AddCookie(sessionCookie(sid, false, time.Hour))
		}
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, r)
		return w.Code, w.Header().Get("Location")
	}
	unchanged := func(when string) {
		t.Helper()
		if n := gateScalar(t, f.app, "SELECT count(*) FROM notes"); n != "0" {
			t.Errorf("%s: %s notes", when, n)
		}
		f.silent(t, when)
	}
	if code, loc := run(f.sid, "", ""); code != http.StatusSeeOther || !strings.Contains(loc, "error=Invalid+CSRF") {
		t.Errorf("without a CSRF token: %d %s", code, loc)
	}
	unchanged("without a CSRF token")
	if code, _ := run(f.peerSID, authMintCSRFToken(f.peerSID), ""); code != http.StatusForbidden {
		t.Errorf("as an ordinary account: %d", code)
	}
	unchanged("as an ordinary account")
	if code, _ := run("", "", f.readOnly); code != http.StatusForbidden {
		t.Errorf("with a scoped credential of the admin: %d", code)
	}
	unchanged("with a scoped credential")
	mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE INSERT ON stamps BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
	if _, loc := run(f.sid, authMintCSRFToken(f.sid), ""); !strings.Contains(loc, "error=") {
		t.Errorf("a flow that fails: %s", loc)
	}
	unchanged("after a flow that fails")
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	if _, loc := run(f.sid, authMintCSRFToken(f.sid), ""); !strings.Contains(loc, "msg=") {
		t.Errorf("the flow: %s", loc)
	}
	if n := gateScalar(t, f.app, "SELECT count(*) FROM notes WHERE user_id=?", f.uid); n != "1" {
		t.Errorf("%s notes by the admin", n)
	}
	sse, ws := realtimeFullEvent("notes", "insert")
	realtimeExpect(t, "admin", f.writer, []string{sse}, []string{ws})
	realtimeExpect(t, "unrelated", f.unrelated, nil, nil)
}
