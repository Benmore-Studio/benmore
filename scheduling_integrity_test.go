//go:build !cli

package main

import (
	"fmt"
	"testing"
)

func TestScheduledReminderCommit(t *testing.T) {
	for _, tc := range []struct{ name, trigger string }{
		{"notification refused", "BEFORE INSERT ON _benmore_notifications BEGIN SELECT RAISE(ABORT,'fixture'); END"},
		{"task finish refused", "BEFORE UPDATE OF status ON _benmore_scheduled_tasks WHEN NEW.status='done' BEGIN SELECT RAISE(ABORT,'fixture'); END"},
		{"task finish skipped", "BEFORE UPDATE OF status ON _benmore_scheduled_tasks WHEN NEW.status='done' BEGIN SELECT RAISE(IGNORE); END"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, _ := auditApp(t)
			sid := createCrudScopeSession(t, app, "owner@example.invalid", "user", "", "")
			uid := GetSessionFromDB(app.DB, sid).UserID
			auditExec(t, app.DB, `INSERT INTO _benmore_scheduled_tasks(id,user_id,kind,title,run_at) VALUES(1,?,'reminder','fixture','2000-01-01T00:00:00Z')`, uid)
			mustExec(t, app.DB, "CREATE TRIGGER refuse "+tc.trigger)
			sweepScheduledTasks(app)
			if got := scheduledCancelStatus(t, app, 1); got == "done" {
				t.Errorf("lost reminder marked done")
			}
			if n := countRows(t, app, "_benmore_notifications"); n != 0 {
				t.Errorf("%d notifications persisted before task completion", n)
			}
			mustExec(t, app.DB, "DROP TRIGGER refuse")
			mustExec(t, app.DB, "UPDATE _benmore_scheduled_tasks SET claimed_at='2000-01-01T00:00:00Z' WHERE status='running'")
			sweepScheduledTasks(app)
			sweepScheduledTasks(app)
			if got := scheduledCancelStatus(t, app, 1); got != "done" || countRows(t, app, "_benmore_notifications") != 1 {
				t.Errorf("after recovery: status=%s notifications=%d", got, countRows(t, app, "_benmore_notifications"))
			}
		})
	}
}

func TestScheduledRequestIntegrity(t *testing.T) {
	app, mux := auditApp(t)
	sid := createCrudScopeSession(t, app, "writer@example.invalid", "user", "", "")
	for _, body := range []string{`{"run_at":"1h"}{}`, `{"kind":"flwo","run_at":"1h"}`} {
		if rec := auditPost(mux, sid, "/api/_scheduled", "", body, true); rec.Code != 400 {
			t.Errorf("invalid request returned %d", rec.Code)
		}
	}
	mustExec(t, app.DB, "CREATE TRIGGER ignore_task BEFORE INSERT ON _benmore_scheduled_tasks BEGIN SELECT RAISE(IGNORE); END")
	if rec := auditPost(mux, sid, "/api/_scheduled", "", `{"run_at":"1h"}`, true); rec.Code != 500 {
		t.Errorf("ignored task returned %d", rec.Code)
	}
	if n := countRows(t, app, "_benmore_scheduled_tasks"); n != 0 {
		t.Fatalf("wrote %d invalid tasks", n)
	}
}

func TestApprovalDecisionRequestIntegrity(t *testing.T) {
	app, mux, tokens := approvalsTenantApp(t)
	code, _, id := approvalRequest(t, mux, tokens["areq"], "purchase_requests", "1", "aappr@example.com", "review")
	if code != 200 || id == 0 {
		t.Fatalf("create approval: %d, id=%d", code, id)
	}
	path := fmt.Sprintf("/api/_approvals/%d/decide", id)
	for _, body := range []string{`{"decision":"approved","note":7}`, `{"decision":"approved"}{}`} {
		rec := auditPost(mux, tokens["aappr"], path, "", body, true)
		if rec.Code != 400 || approvalStatus(t, app, id) != "pending" {
			t.Errorf("invalid decision: %d, status %s", rec.Code, approvalStatus(t, app, id))
		}
	}
	if r := approvalDecide(t, mux, tokens["aappr"], id, "approved"); r.Code != 200 || approvalStatus(t, app, id) != "approved" {
		t.Errorf("valid decision failed: %d", r.Code)
	}
}

func TestScheduledUnknownClaimAndStaleFinisher(t *testing.T) {
	app, _ := auditApp(t)
	sid := createCrudScopeSession(t, app, "owner@example.invalid", "user", "", "")
	uid := GetSessionFromDB(app.DB, sid).UserID
	auditExec(t, app.DB, `INSERT INTO _benmore_scheduled_tasks(id,user_id,status,kind,run_at,claimed_at) VALUES
 (1,?,'running','reminder','2000-01-01T00:00:00Z',NULL),
 (2,?,'running','reminder','2000-01-01T00:00:00Z',?)`, uid, uid, schedTaskStamp())
	sweepScheduledTasks(app)
	if got := scheduledCancelStatus(t, app, 1); got != "failed" {
		t.Errorf("unknown claim is %s", got)
	}
	if err := commitTaskNotification(app.DB, int64(2), "obsolete", "reminder", uid, "stale", ""); err == nil {
		t.Fatal("stale worker completed a reminder")
	}
	if n := countRows(t, app, "_benmore_notifications"); n != 0 {
		t.Fatalf("unowned reminders delivered: %d", n)
	}
	if got := scheduledCancelStatus(t, app, 2); got != "running" {
		t.Fatalf("live task changed: %s", got)
	}
}
