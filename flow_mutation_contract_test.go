//go:build !cli

package main

import (
	"net/http"
	"strings"
	"testing"
)

// The owner can move a draft to published once. The queued hook belongs to
// that transition. Neither an aborted transaction nor a retry may add a job.
func TestWorkflowTransitionContract(t *testing.T) {
	f := newRecordFixture(t)
	mustExec(t, f.app.DB, "ALTER TABLE notes ADD COLUMN status TEXT NOT NULL DEFAULT 'draft'")
	reloadGateSchema(t, f.app)
	EnsureNotificationsTable(f.app.DB)
	f.app.Workflows = &WorkflowConfig{Workflows: map[string]*Workflow{
		"publish": {
			Name: "publish", Table: "notes", Field: "status", Initial: "draft",
			States:       []string{"draft", "published"},
			Transitions:  map[string]map[string]Transition{"draft": {"published": {}}},
			OnTransition: map[string][]Hook{"published": {{Notify: &NotifyHook{UserID: "{{old_user_id}}", Title: "Published"}}}},
		},
	}}
	RegisterWorkflows(f.mux, f.app)
	const path = "/api/notes/1/transition"
	const body = `{"to":"published","comment":"ready"}`
	draft := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT status FROM notes WHERE id=1") != "draft" || countJobs(t, f.app.DB) != 0 {
			t.Fatalf("%s changed the draft or queued a job", why)
		}
		f.audits(t)
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "POST", path, f.peerSID, map[string]any{"to": "published"}, http.StatusNotFound)
	draft("other user")
	f.exercise(t, "POST", path, body, failNoteAudit, draft)
	published := func() {
		t.Helper()
		if gateScalar(t, f.app, "SELECT status FROM notes WHERE id=1 AND user_id=?", f.uid) != "published" ||
			countJobs(t, f.app.DB) != 1 || gateScalar(t, f.app, "SELECT count(*) FROM _benmore_jobs WHERE job_type='hook' AND status='pending'") != "1" {
			t.Fatal("expected the published note and one pending hook")
		}
		audit := f.audits(t, "transition")[0]
		if audit.New["status"] != "published" || audit.New["comment"] != "ready" ||
			gateScalar(t, f.app, `SELECT json_extract(old_values,'$.status') FROM _benmore_audit_log WHERE action='transition' AND table_name='notes'`) != "draft" {
			t.Fatalf("wrong transition audit: %+v", audit)
		}
	}
	published()
	f.published(t, "update")
	w := f.sendMutation("POST", path, body, "", authMintCSRFToken(f.sid))
	if w.Code != http.StatusConflict {
		t.Fatalf("repeated transition: %d %s", w.Code, w.Body.String())
	}
	published()
	f.silent(t, "repeated transition")
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications") != "0" {
		t.Fatal("notification appeared before the worker ran")
	}
	runQueuedJobs(t, f.app)
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications") != "1" ||
		gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE title='Published' AND user_id=?", f.uid) != "1" {
		t.Fatal("expected one notification for the owner")
	}
	realtimeExpect(t, "recipient", f.writer, []string{notifyEventSSE}, []string{notifyEventWS})
	realtimeExpect(t, "other user", f.peer, nil, nil)
	realtimeExpect(t, "unrelated", f.unrelated, nil, nil)
}

// The owner predicate and change history here are part of the authored flow.
// A late history failure must roll back both the update and the queued work.
func TestHTTPFlowMutationContract(t *testing.T) {
	f := newRecordFixture(t)
	mustExecArgs(t, f.app.DB, "INSERT INTO notes (id,user_id,title) VALUES (2,?,'peer')", f.peerID)
	realtimeAddTable(t, f.app, `CREATE TABLE note_changes (
		id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL, actor INTEGER NOT NULL, title TEXT NOT NULL)`, "note_changes")
	f.app.Access.rules["note_changes"] = map[AccessOp]string{"all": "admin"}
	realtimeAddTable(t, f.app, "CREATE TABLE note_index (id INTEGER PRIMARY KEY, title TEXT)", "note_index")
	f.app.Access.rules["note_index"] = map[AccessOp]string{"all": "admin"}
	const source = `on:
  request:
    method: POST
    path: /api/rename/:note_id
    auth: required
    permissions: [notes:write]
    transaction: true
    strict_json: true
jobs:
  rename:
    steps:
      - id: rename_note
        run: sql
        with:
          query: "UPDATE notes SET title = :title WHERE id = :note_id AND user_id = :user_id"
        expect_rows: "=1"
      - run: enqueue
        with:
          flow: index_note
          with: {note_id: "${{ params.note_id }}"}
      - id: history
        run: sql
        with:
          query: "INSERT INTO note_changes (note_id,actor,title) VALUES (:note_id,:user_id,:title)"
        expect_rows: "=1"
      - run: respond
        with: {status: 200, json: {ok: true}}
`
	f.app.Flows = notifyFlows(t, "flows/rename.yaml", source)
	// The worker fixture has no HTTP trigger. It indexes only the queued note.
	f.app.Flows = append(f.app.Flows, Flow{Name: "index_note", Transaction: true, Steps: []FlowStep{{
		Type: "sql", SQL: "INSERT INTO note_index (id,title) SELECT id,title FROM notes WHERE id=:note_id",
	}}})
	if routes := RegisterFlows(f.mux, f.app, f.app.Flows); len(routes) != 1 {
		t.Fatalf("expected one registered flow, got %v", routes)
	}
	const path = "/api/rename/1"
	const body = `{"title":"revised","note_id":"2"}`
	unchanged := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT title FROM notes WHERE id=1") != "original" ||
			gateScalar(t, f.app, "SELECT title FROM notes WHERE id=2") != "peer" ||
			gateScalar(t, f.app, "SELECT count(*) FROM note_changes") != "0" || countJobs(t, f.app.DB) != 0 {
			t.Fatalf("%s left a row change, history or job", why)
		}
		f.silent(t, why)
	}
	csrf := authMintCSRFToken(f.sid)
	for _, tc := range []struct {
		reason, url, bearer, token, message string
		status                              int
	}{
		{"missing CSRF", path, "", "", "Invalid CSRF token", http.StatusForbidden},
		{"read scope", path, f.readOnly, "", "Forbidden", http.StatusForbidden},
		{"path conflict", path + "?note_id=2", "", csrf, "Conflicting flow path parameter", http.StatusBadRequest},
		{"other owner", path, f.peerSID, "", "flow_no_response", http.StatusInternalServerError},
	} {
		w := f.sendMutation("POST", tc.url, body, tc.bearer, tc.token)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.message) {
			t.Fatalf("%s: %d %s", tc.reason, w.Code, w.Body.String())
		}
		if tc.status == http.StatusInternalServerError {
			if _, diag := flowFailureAnswer(t, w); diag["failed_step"] != "rename_note" {
				t.Fatalf("expected the owner predicate to stop the flow: %v", diag)
			}
		}
		unchanged(tc.reason)
	}
	mustExec(t, f.app.DB, `CREATE TRIGGER refuse_history BEFORE INSERT ON note_changes
		BEGIN SELECT RAISE(ABORT,'fixture history detail'); END`)
	w := f.sendMutation("POST", path, body, "", csrf)
	_, diag := flowFailureAnswer(t, w)
	id := w.Header().Get("X-Request-Id")
	if w.Code != http.StatusInternalServerError || diag["failed_step"] != "history" ||
		diag["error"] != "flow_no_response" || id == "" || diag["request_id"] != id ||
		diag["step_error"] != nil || strings.Contains(w.Body.String(), "fixture history detail") {
		t.Fatalf("expected a redacted history failure with a request ID: %d %s", w.Code, w.Body.String())
	}
	unchanged("failed history")
	mustExec(t, f.app.DB, "DROP TRIGGER refuse_history")
	w = f.sendMutation("POST", path, body, "", csrf)
	if w.Code != http.StatusOK {
		t.Fatalf("authorized rename: %d %s", w.Code, w.Body.String())
	}
	if gateScalar(t, f.app, "SELECT title FROM notes WHERE id=1 AND user_id=?", f.uid) != "revised" ||
		gateScalar(t, f.app, "SELECT title FROM notes WHERE id=2 AND user_id=?", f.peerID) != "peer" {
		t.Fatal("only the owner's path-selected note should change")
	}
	if gateScalar(t, f.app, "SELECT count(*) FROM note_changes") != "1" ||
		gateScalar(t, f.app, "SELECT count(*) FROM note_changes WHERE note_id=1 AND actor=? AND title='revised'", f.uid) != "1" {
		t.Fatal("expected one authored change record for the writer and path-selected note")
	}
	if countJobs(t, f.app.DB) != 1 || gateScalar(t, f.app, `SELECT json_extract(payload,'$.note_id')
		FROM _benmore_jobs WHERE status='pending' AND job_type='flow' AND flow_name='index_note'`) != "1" {
		t.Fatal("expected one pending job for the path-selected note")
	}
	f.published(t, "update")
	if gateScalar(t, f.app, "SELECT count(*) FROM note_index") != "0" {
		t.Fatal("index changed before the worker ran")
	}
	runQueuedJobs(t, f.app)
	if gateScalar(t, f.app, "SELECT count(*) FROM note_index") != "1" ||
		gateScalar(t, f.app, "SELECT title FROM note_index WHERE id=1") != "revised" {
		t.Fatal("worker did not index the committed note")
	}
	f.silent(t, "admin-only index")
}
