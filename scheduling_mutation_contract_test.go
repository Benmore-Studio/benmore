//go:build !cli

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func newSchedulingFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	f := newRecordFixture(t)
	EnsureNotificationsTable(f.app.DB)
	EnsureSchedulingTables(f.app.DB)
	registerSchedulingAPI(f.mux, f.app)
	return f
}

const failNotification = `CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_notifications
	BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`

// notified checks that exactly one notification exists and that only its
// recipient hears about it.
func (f *noteMutationFixture) notified(t *testing.T, uid int64, title string) {
	t.Helper()
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications") != "1" ||
		gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE user_id=? AND title=?", uid, title) != "1" {
		t.Fatalf("expected one %q notification for user %d", title, uid)
	}
	for _, s := range []struct {
		id  int64
		sub *flowRealtimeSubscriber
	}{{f.uid, f.writer}, {f.peerID, f.peer}} {
		if s.id == uid {
			realtimeExpect(t, "recipient", s.sub, []string{notifyEventSSE}, []string{notifyEventWS})
		} else {
			realtimeExpect(t, "other user", s.sub, nil, nil)
		}
	}
}

// The request, its approver and the approver's notification are one write.
func TestApprovalRequestContract(t *testing.T) {
	f := newSchedulingFixture(t)
	none := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT (SELECT count(*) FROM _benmore_approvals) + (SELECT count(*) FROM _benmore_notifications)") != "0" {
			t.Fatalf("%s stored a request or a notification", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "POST", "/api/_approvals", f.peerSID,
		map[string]any{"table": "notes", "row_id": 1, "approver_email": "writer@example.com"}, http.StatusNotFound)
	none("request on an unreadable record")
	f.exercise(t, "POST", "/api/_approvals", `{"table":"notes","row_id":1,"approver_email":"peer@example.com","title":"Publish"}`, failNotification, none)
	if gateScalar(t, f.app, `SELECT count(*) FROM _benmore_approvals WHERE table_name='notes' AND row_id='1'
		AND requested_by=? AND approver_id=? AND status='pending'`, f.uid, f.peerID) != "1" {
		t.Fatal("expected one pending request bound to the approver")
	}
	f.notified(t, f.peerID, approvalNoticeTitle)
}

// A decision and the requester's notification are one write: a decision that
// answers 5xx left the request pending, so the approver can decide again.
func TestApprovalDecisionContract(t *testing.T) {
	f := newSchedulingFixture(t)
	mustExecArgs(t, f.app.DB, `INSERT INTO _benmore_approvals (id,table_name,row_id,requested_by,requested_email,approver_email,title)
		VALUES (1,'notes','2',?,'peer@example.com','writer@example.com','Publish')`, f.peerID)
	const path = "/api/_approvals/1/decide"
	pending := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_approvals WHERE status='pending' AND decided_at IS NULL AND decided_by IS NULL AND decided_email=''") != "1" ||
			gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications") != "0" {
			t.Fatalf("%s decided the request or told the requester", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "POST", path, f.peerSID, map[string]any{"decision": "approved"}, http.StatusForbidden)
	pending("requester")
	f.exercise(t, "POST", path, `{"decision":"approved","note":"ok"}`, failNotification, pending)
	approved := func() {
		t.Helper()
		if gateScalar(t, f.app, `SELECT count(*) FROM _benmore_approvals WHERE status='approved' AND note='ok' AND decided_at IS NOT NULL
			AND decided_by=? AND decided_email='writer@example.com'`, f.uid) != "1" {
			t.Fatal("expected the decision and who made it")
		}
	}
	approved()
	f.notified(t, f.peerID, "Approval approved")

	assertStatus(t, f.mux, "POST", path, f.sid, map[string]any{"decision": "approved"}, http.StatusOK)
	assertStatus(t, f.mux, "POST", path, f.sid, map[string]any{"decision": "rejected"}, http.StatusConflict)
	approved()
	f.silent(t, "repeated decision")
}

// The decision applies the approver's bound to the record as it is when the
// decision is stored. A record that moves to another tenant while the request
// is in flight takes its approval with it.
func TestApprovalDecisionUsesTheRecordsCurrentTenant(t *testing.T) {
	app, mux, tokens := approvalsTenantApp(t)
	code, _, id := approvalRequest(t, mux, tokens["areq"], "purchase_requests", "1", "aappr@example.com", "Forklift")
	if code != http.StatusOK || id == 0 {
		t.Fatalf("request: %d id=%d", code, id)
	}
	// A first request settles what a new session stores about itself.
	assertStatus(t, mux, "GET", "/api/_approvals?mine=1", tokens["aappr"], nil, http.StatusOK)
	// This transaction holds the write lock, so the decision passes its reads
	// on the old tenant and then waits to write.
	tx, err := app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE purchase_requests SET org_id='org-b' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- approvalDecide(t, mux, tokens["aappr"], id, "approved") }()
	select {
	case rec := <-answered:
		t.Fatalf("the decision did not wait for the write lock: %d %s", rec.Code, rec.Body.String())
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rec := <-answered; rec.Code != http.StatusForbidden || approvalStatus(t, app, id) != "pending" {
		t.Fatalf("an approver outside the record's tenant decided: %d %s, status %s", rec.Code, rec.Body.String(), approvalStatus(t, app, id))
	}
	if n := approvalNotifications(t, app, "areq@example.com"); n != 0 {
		t.Fatalf("a refused decision notified the requester %d time(s)", n)
	}
	// An admin on an unscoped credential still decides it, and the request
	// names the admin rather than the approver they stood in for.
	if rec := approvalDecide(t, mux, tokens["boss"], id, "rejected"); rec.Code != http.StatusOK || approvalStatus(t, app, id) != "rejected" {
		t.Fatalf("admin decision: %d %s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Approvals []struct {
			ApproverEmail string `json:"approver_email"`
			DecidedBy     int64  `json:"decided_by"`
			DecidedEmail  string `json:"decided_email"`
		}
	}
	rec := crudScopeRequest(t, mux, "GET", "/api/_approvals", tokens["boss"], nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed.Approvals) != 1 {
		t.Fatalf("list: %v %s", err, rec.Body.String())
	}
	if a := listed.Approvals[0]; a.ApproverEmail != "aappr@example.com" || a.DecidedBy != 4 || a.DecidedEmail != "boss@example.com" {
		t.Fatalf("wrong decider: %+v", a)
	}
}

// A task belongs to the account that scheduled it: only that account is told,
// and naming a record says nothing about whether the record exists.
func TestScheduledTaskContract(t *testing.T) {
	f := newSchedulingFixture(t)
	none := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_scheduled_tasks") != "0" {
			t.Fatalf("%s stored a task", why)
		}
		f.silent(t, why)
	}
	f.exercise(t, "POST", "/api/_scheduled", `{"title":"Call back","table":"notes","row_id":1,"run_at":"2000-01-01T00:00:00Z"}`,
		`CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_scheduled_tasks
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, none)
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_scheduled_tasks WHERE user_id=? AND status='pending'", f.uid) != "1" {
		t.Fatal("expected one pending task owned by the caller")
	}
	f.silent(t, "scheduled")
	sweepScheduledTasks(f.app)
	sweepScheduledTasks(f.app)
	if gateScalar(t, f.app, "SELECT status FROM _benmore_scheduled_tasks") != "done" {
		t.Fatal("due task did not finish")
	}
	f.notified(t, f.uid, "Call back")

	// Note 1 is the writer's and note 99 does not exist.
	var answers []string
	for _, row := range []int{1, 99} {
		rec := crudScopeRequest(t, f.mux, "POST", "/api/_scheduled", f.peerSID, map[string]any{"table": "notes", "row_id": row, "run_at": "2999-01-01T00:00:00Z"})
		answers = append(answers, strings.Replace(rec.Body.String(), fmt.Sprintf(`"id":%d`, responseID(t, rec)), `"id":0`, 1))
	}
	if answers[0] != answers[1] {
		t.Fatalf("scheduling tells an unreadable record from a missing one: %q", answers)
	}
}

func TestScheduledCancelContract(t *testing.T) {
	f := newSchedulingFixture(t)
	mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_scheduled_tasks (id,user_id,title,run_at) VALUES (1,?,'Call back','2000-01-01T00:00:00Z')", f.uid)
	pending := func(why string) {
		t.Helper()
		if scheduledCancelStatus(t, f.app, 1) != "pending" {
			t.Fatalf("%s changed the task", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "DELETE", "/api/_scheduled/1", f.peerSID, nil, http.StatusNotFound)
	pending("other user")
	f.exercise(t, "DELETE", "/api/_scheduled/1", "", `CREATE TRIGGER fail_write BEFORE UPDATE ON _benmore_scheduled_tasks
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, pending)
	sweepScheduledTasks(f.app)
	if scheduledCancelStatus(t, f.app, 1) != "cancelled" || countRows(t, f.app, "_benmore_notifications") != 0 {
		t.Fatal("a cancelled task fired")
	}
	f.silent(t, "cancelled")
}

// Cancellation and execution both claim the row. Whichever wins, the answer
// and the effect agree: 200 means it never fires, 409 means it did.
func TestScheduledCancelRacesTheSweep(t *testing.T) {
	f := newSchedulingFixture(t)
	const tasks = 20
	for id := 1; id <= tasks; id++ {
		mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_scheduled_tasks (id,user_id,title,run_at) VALUES (?,?,?,'2000-01-01T00:00:00Z')", id, f.uid, fmt.Sprint(id))
	}
	codes := make([]int, tasks+1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); sweepScheduledTasks(f.app) }()
	go func() {
		defer wg.Done()
		// From the end, so the two meet in the middle.
		for id := tasks; id > 0; id-- {
			codes[id] = crudScopeRequest(t, f.mux, "DELETE", fmt.Sprintf("/api/_scheduled/%d", id), f.sid, nil).Code
		}
	}()
	wg.Wait()
	for id := 1; id <= tasks; id++ {
		status, told := scheduledCancelStatus(t, f.app, int64(id)), gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE title=?", fmt.Sprint(id))
		cancelled := codes[id] == http.StatusOK && status == "cancelled" && told == "0"
		fired := codes[id] == http.StatusConflict && status == "done" && told == "1"
		if !cancelled && !fired {
			t.Errorf("task %d answered %d, is %s and sent %s notification(s)", id, codes[id], status, told)
		}
	}
}

// A held flow task runs when its flow or its owner's authority returns, but
// not once it has been held for schedTaskBlockedMax.
func TestScheduledTaskHoldExpires(t *testing.T) {
	f := newSchedulingFixture(t)
	add := func(id int, status string, held any) {
		t.Helper()
		mustExecArgs(t, f.app.DB, `INSERT INTO _benmore_scheduled_tasks (id,user_id,kind,flow,title,run_at,status,blocked_at,last_error)
			VALUES (?,?,'flow','back','Back','2000-01-01T00:00:00Z',?,?,'scheduled flow no longer exists')`, id, f.uid, status, held)
	}
	ago := func(d time.Duration) string { return time.Now().UTC().Add(-d).Format(schedTaskStampLayout) }
	long, recent := ago(schedTaskBlockedMax+time.Hour), ago(schedTaskBlockedMax-time.Hour)
	add(1, "blocked", long)
	add(2, "blocked", recent)
	add(3, "blocked", nil) // held by a build that kept no time
	add(4, "pending", nil) // long overdue, never held

	// The hold's start survives rechecks, and one starts where none was kept.
	mustExec(t, f.app.DB, `CREATE TRIGGER fail_expiry BEFORE UPDATE OF status ON _benmore_scheduled_tasks WHEN NEW.status='failed'
		BEGIN SELECT RAISE(ABORT, 'fixture'); END`)
	sweepScheduledTasks(f.app)
	sweepScheduledTasks(f.app)
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_scheduled_tasks WHERE status='blocked'") != "4" ||
		gateScalar(t, f.app, "SELECT CAST(blocked_at AS TEXT) FROM _benmore_scheduled_tasks WHERE id=2") != recent ||
		gateScalar(t, f.app, "SELECT count(*) FROM _benmore_scheduled_tasks WHERE id>2 AND blocked_at>?", recent) != "2" {
		t.Fatal("a recheck should keep each hold's start and give a missing one the present")
	}

	// The flow is back. Even while the expiry cannot be stored, the task held
	// too long does not run.
	f.app.Flows = []Flow{{Name: "back", Trigger: FlowTrigger{Type: "http", Method: "POST"}, Steps: []FlowStep{{Type: "sql", SQL: "UPDATE notes SET title = title || '+'"}}}}
	sweepScheduledTasks(f.app)
	if scheduledCancelStatus(t, f.app, 1) != "blocked" {
		t.Fatal("fixture: the expiry was stored")
	}
	mustExec(t, f.app.DB, "DROP TRIGGER fail_expiry")
	sweepScheduledTasks(f.app)
	if reason := gateScalar(t, f.app, "SELECT last_error FROM _benmore_scheduled_tasks WHERE id=1 AND status='failed' AND fired_at IS NOT NULL"); reason != "not run: held for 30 days (scheduled flow no longer exists)" {
		t.Fatalf("expired task: %q", reason)
	}
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_scheduled_tasks WHERE id>1 AND status='done' AND blocked_at IS NULL") != "3" ||
		gateScalar(t, f.app, "SELECT title FROM notes WHERE id=1") != "original+++" {
		t.Fatal("the other three tasks should each have run once")
	}
}
