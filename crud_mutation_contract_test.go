//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCRUDCreateContract(t *testing.T) {
	checkCRUDMutation(t, "POST", "/api/notes", `{"title":"after"}`, "insert")
}

func TestCRUDSingletonContract(t *testing.T) {
	for _, action := range []string{"insert", "update"} {
		t.Run(action, func(t *testing.T) {
			checkCRUDMutation(t, "PATCH", "/api/notes", `{"title":"after"}`, action)
		})
	}
}

func TestCRUDUpdateContract(t *testing.T) {
	checkCRUDMutation(t, "PATCH", "/api/notes/2", `{"title":"after"}`, "update")
}

func TestCRUDDeleteContract(t *testing.T) {
	checkCRUDMutation(t, "DELETE", "/api/notes/2", "", "delete")
}

func TestCRUDRestoreContract(t *testing.T) {
	checkCRUDMutation(t, "POST", "/api/notes/2/restore", `{}`, "update")
}

func TestCRUDBatchCreateContract(t *testing.T) {
	checkCRUDMutation(t, "POST", "/api/notes/batch", `[{"title":"after"}]`, "insert")
}

func TestCRUDBatchUpdateContract(t *testing.T) {
	checkCRUDMutation(t, "PATCH", "/api/notes/batch", `{"ids":[2],"fields":{"title":"after"}}`, "update")
}

func TestCRUDBatchDeleteContract(t *testing.T) {
	checkCRUDMutation(t, "DELETE", "/api/notes/batch", `{"ids":[2]}`, "delete")
}

func TestCRUDIngestContract(t *testing.T) {
	checkCRUDMutation(t, "POST", "/api/notes/ingest", `{"title":"after"}`+"\n", "insert")
}

func TestCRUDTransactionContract(t *testing.T) {
	checkCRUDMutation(t, "POST", "/api/_transaction",
		`{"operations":[{"table":"notes","action":"update","id":2,"data":{"title":"after"}}]}`, "update")
}

type noteMutationFixture struct {
	app                     *App
	mux                     *http.ServeMux
	uid, peerID             int64
	sid, peerSID, readOnly  string
	writer, peer, unrelated *flowRealtimeSubscriber
}

func newNoteMutationFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	app := newGateApp(t, `CREATE TABLE notes (
		id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER UNIQUE, title TEXT, deleted_at TEXT)`)
	app.Stop = make(chan struct{})
	EnsureAPITokensTable(app.DB)
	EnsureJobsTable(app.DB)
	EnsureWebhooksTable(app.DB)
	EnsureIdempotencyTable(app.DB)
	app.Access = &AccessConfig{rules: map[string]map[AccessOp]string{"notes": {"all": "self"}}}
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)

	uid, sid := gateUser(t, app, "writer@example.com")
	peerID, peerSID := gateUser(t, app, "peer@example.com")
	readOnly := auditToken(t, app, sid, "notes:read")
	writer := subscribeFlowRealtime(t, app, sid)
	peer := subscribeFlowRealtime(t, app, peerSID)
	unrelated := subscribeFlowRealtime(t, app, auditToken(t, app, peerSID, "other:read"))

	return &noteMutationFixture{
		app: app, mux: mux, uid: uid, peerID: peerID, sid: sid, peerSID: peerSID, readOnly: readOnly,
		writer: writer, peer: peer, unrelated: unrelated,
	}
}

const failNoteAudit = `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_audit_log
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`

func (f *noteMutationFixture) sendMutation(method, path, body, bearer, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if strings.HasSuffix(path, "/ingest") {
		r.Header.Set("Content-Type", "application/x-ndjson")
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	} else {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: f.sid})
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// Run the same request through both refusals, a storage failure and a successful
// retry. The caller supplies the failing operation and checks its own state.
func (f *noteMutationFixture) exercise(t *testing.T, method, path, body, trigger string, unchanged func(string)) {
	t.Helper()
	f.exerciseRefusing(t, "scope", method, path, body, trigger, unchanged)
}

// exerciseRefusing is exercise for a route that refuses the read-only token
// in words of its own.
func (f *noteMutationFixture) exerciseRefusing(t *testing.T, refusal, method, path, body, trigger string, unchanged func(string)) {
	t.Helper()
	for _, tc := range []struct{ bearer, reason string }{{"", "csrf"}, {f.readOnly, refusal}} {
		w := f.sendMutation(method, path, body, tc.bearer, "")
		if w.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(w.Body.String()), tc.reason) {
			t.Fatalf("%s %s: want %s refusal, got %d %s", method, path, tc.reason, w.Code, w.Body.String())
		}
		unchanged(tc.reason)
	}

	// Force a failure after authorization, then retry with working storage.
	csrf := authMintCSRFToken(f.sid)
	mustExec(t, f.app.DB, trigger)
	w := f.sendMutation(method, path, body, "", csrf)
	var failure struct {
		Error string `json:"error"`
		ID    string `json:"request_id"`
	}
	if w.Code != http.StatusInternalServerError || json.Unmarshal(w.Body.Bytes(), &failure) != nil ||
		failure.Error == "" || failure.ID == "" || failure.ID != w.Header().Get("X-Request-Id") ||
		strings.Contains(w.Body.String(), "fixture storage detail") {
		t.Fatalf("%s %s: want redacted server error with request ID, got %d %s", method, path, w.Code, w.Body.String())
	}
	unchanged("storage failure")
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")

	w = f.sendMutation(method, path, body, "", csrf)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("authorized write: %d %s", w.Code, w.Body.String())
	}
}

func (f *noteMutationFixture) silent(t *testing.T, reason string) {
	t.Helper()
	realtimeExpect(t, reason+" writer", f.writer, nil, nil)
	realtimeExpect(t, reason+" peer", f.peer, nil, nil)
	realtimeExpect(t, reason+" unrelated", f.unrelated, nil, nil)
}

func (f *noteMutationFixture) published(t *testing.T, action string) {
	t.Helper()
	sse, ws := realtimeFullEvent("notes", action)
	realtimeExpect(t, "writer", f.writer, []string{sse}, []string{ws})
	realtimeExpect(t, "peer", f.peer, []string{realtimeGenericSSE}, []string{realtimeGenericWS})
	realtimeExpect(t, "unrelated", f.unrelated, nil, nil)
}

// Exercise the same request through the registered route for each decision.
// Keep another user's row first so a singleton must select by owner.
func checkCRUDMutation(t *testing.T, method, path, body, action string) {
	t.Helper()
	f := newNoteMutationFixture(t)
	app, uid, peerID := f.app, f.uid, f.peerID
	mustExecArgs(t, app.DB, "INSERT INTO notes (id,user_id,title) VALUES (1,?,'peer')", peerID)
	restoring := strings.HasSuffix(path, "/restore")
	if action != "insert" {
		mustExecArgs(t, app.DB, `INSERT INTO notes (id,user_id,title,deleted_at)
			VALUES (2,?,'before',CASE WHEN ? THEN '2026-01-01 00:00:00' END)`, uid, restoring)
	}

	checkRows := func(title string, deleted bool) {
		t.Helper()
		want := "2"
		if title == "" {
			want = "1"
		}
		if n := gateScalar(t, app, "SELECT COUNT(*) FROM notes"); n != want {
			t.Fatalf("got %s notes, want %s", n, want)
		}
		if gateScalar(t, app, "SELECT COUNT(*) FROM notes WHERE id=1 AND user_id=? AND title='peer' AND deleted_at IS NULL", peerID) != "1" {
			t.Fatal("peer row changed")
		}
		if title != "" && gateScalar(t, app, `SELECT COUNT(*) FROM notes
			WHERE id=2 AND user_id=? AND title=? AND (deleted_at IS NOT NULL)=?`, uid, title, deleted) != "1" {
			t.Fatalf("expected writer row with title %q and deleted=%t", title, deleted)
		}
	}
	unchanged := func(reason string) {
		t.Helper()
		if action == "insert" {
			checkRows("", false)
		} else {
			checkRows("before", restoring)
		}
		if rows := bulkAuditRows(t, app, "notes"); len(rows) != 0 {
			t.Fatalf("%s left audit rows: %+v", reason, rows)
		}
		f.silent(t, reason)
	}
	f.exercise(t, method, path, body, failNoteAudit, unchanged)
	title := "after"
	if restoring || action == "delete" {
		title = "before"
	}
	checkRows(title, action == "delete")
	rows := bulkAuditRows(t, app, "notes")
	if len(rows) != 1 || rows[0].Action != action || rows[0].RowID != "2" || rows[0].UserID != uid {
		t.Fatalf("want one %s by writer on row 2, got %+v", action, rows)
	}
	f.published(t, action)
}
