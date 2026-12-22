//go:build !cli

package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// newConsoleFixture makes the fixture's writer an admin. The peer stays an
// ordinary user and the read-only token stays scoped.
func newConsoleFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	oldKey, oldEphemeral := appEncryptionKey, appEncryptionKeyEphemeral
	appEncryptionKey, appEncryptionKeyEphemeral = make([]byte, 32), false
	t.Cleanup(func() { appEncryptionKey, appEncryptionKeyEphemeral = oldKey, oldEphemeral })
	f := newNoteMutationFixture(t)
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='admin' WHERE id=?", f.uid)
	f.writer = subscribeFlowRealtime(t, f.app, f.sid) // the earlier one listens as an ordinary user
	RegisterJobsAPI(f.mux, f.app)
	RegisterWebhookRoutes(f.mux, f.app)
	return f
}

// recorded checks for exactly one audit row, naming the admin and the row.
func (f *noteMutationFixture) recorded(t *testing.T, action, table, rowID string) {
	t.Helper()
	rows := bulkAuditRows(t, f.app, table)
	if len(rows) != 1 || rows[0].Action != action || rows[0].RowID != rowID || rows[0].UserID != f.uid {
		t.Fatalf("want one %s by the admin on %s %s, got %+v", action, table, rowID, rows)
	}
}

const testSubscription = `{"url":"https://user:pw@example.com/hook?key=url-credential","secret":"signing-credential","tables":"notes","events":"insert"}`

// A subscription sends every tenant's rows to an outside address, so none is
// stored without a record of who added it and where it points.
func TestWebhookCreateContract(t *testing.T) {
	f := newConsoleFixture(t)
	none := func(why string) {
		t.Helper()
		if countRows(t, f.app, "_benmore_webhooks") != 0 || len(bulkAuditRows(t, f.app, "_benmore_webhooks")) != 0 {
			t.Fatalf("%s stored a subscription or an audit row", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "POST", "/api/_webhooks", f.peerSID, map[string]any{"url": "https://example.com/hook", "secret": "s"}, http.StatusForbidden)
	none("ordinary user")
	f.exerciseRefusing(t, "only app admins", "POST", "/api/_webhooks", testSubscription, failNoteAudit, none)
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_webhooks WHERE id=1 AND user_id=? AND tables='notes' AND events='insert' AND active=1", f.uid) != "1" {
		t.Fatal("expected one active subscription owned by the admin")
	}
	f.recorded(t, "webhook_created", "_benmore_webhooks", "1")
	values := gateScalar(t, f.app, "SELECT json_extract(new_values,'$.host') || ' ' || json_extract(new_values,'$.tables') || ' ' || new_values FROM _benmore_audit_log WHERE action='webhook_created'")
	if !strings.Contains(values, `example.com notes `) || strings.Contains(values, "credential") || strings.Contains(values, "pw") {
		t.Fatalf("audit values should name the destination and no credential: %s", values)
	}
	f.silent(t, "created")
}

// Removing a subscription leaves its record behind.
func TestWebhookDeleteContract(t *testing.T) {
	f := newConsoleFixture(t)
	mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_webhooks (id,user_id,url,secret,tables) VALUES (1,?,'https://example.com/hook?key=url-credential','s','notes')", f.uid)
	kept := func(why string) {
		t.Helper()
		if countRows(t, f.app, "_benmore_webhooks") != 1 || len(bulkAuditRows(t, f.app, "_benmore_webhooks")) != 0 {
			t.Fatalf("%s removed the subscription or wrote an audit row", why)
		}
		f.silent(t, why)
	}
	// Someone else's subscription and a missing one get the same answer.
	for _, id := range []string{"1", "99"} {
		assertStatus(t, f.mux, "DELETE", "/api/_webhooks/"+id, f.peerSID, nil, http.StatusNotFound)
	}
	kept("other user")
	f.exercise(t, "DELETE", "/api/_webhooks/1", "", failNoteAudit, kept)
	if countRows(t, f.app, "_benmore_webhooks") != 0 {
		t.Fatal("the subscription is still there")
	}
	f.recorded(t, "webhook_deleted", "_benmore_webhooks", "1")
	values := gateScalar(t, f.app, "SELECT json_extract(old_values,'$.host') || ' ' || json_extract(old_values,'$.tables') || ' ' || old_values FROM _benmore_audit_log WHERE action='webhook_deleted'")
	if !strings.Contains(values, `example.com notes `) || strings.Contains(values, "credential") {
		t.Fatalf("audit values should name the destination and no credential: %s", values)
	}
	f.silent(t, "deleted")
}

// The limit holds for requests that arrive together.
func TestWebhookLimitHoldsForConcurrentCreates(t *testing.T) {
	f := newConsoleFixture(t)
	for i := 0; i < 9; i++ {
		mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_webhooks (user_id,url,secret) VALUES (?,'https://example.com/hook','s')", f.uid)
	}
	assertStatus(t, f.mux, "GET", "/api/_webhooks", f.sid, nil, http.StatusOK)
	// This transaction holds the write lock while every request reads.
	tx, err := f.app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	const requests = 4
	codes := make(chan int, requests)
	for i := 0; i < requests; i++ {
		go func() {
			codes <- crudScopeRequest(t, f.mux, "POST", "/api/_webhooks", f.sid, map[string]any{"url": "https://example.com/hook", "secret": "s"}).Code
		}()
	}
	select {
	case code := <-codes:
		t.Fatalf("a request did not wait for the write lock: %d", code)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	got := map[int]int{}
	for i := 0; i < requests; i++ {
		got[<-codes]++
	}
	if n := countRows(t, f.app, "_benmore_webhooks"); n != 10 || got[http.StatusCreated] != 1 || got[http.StatusTooManyRequests] != requests-1 {
		t.Fatalf("%d subscriptions after answers %v, want 10 with one created", n, got)
	}
}

// Retrying repeats a job's effects and deleting one drops them, so each
// commits with a record of who did it.
func TestJobRetryContract(t *testing.T) {
	checkJobAdminWrite(t, "POST", "/api/_jobs/1/retry", "job_retried")
}

func TestJobDeleteContract(t *testing.T) {
	checkJobAdminWrite(t, "DELETE", "/api/_jobs/1", "job_deleted")
}

func checkJobAdminWrite(t *testing.T, method, path, action string) {
	t.Helper()
	f := newConsoleFixture(t)
	mustExec(t, f.app.DB, `INSERT INTO _benmore_jobs (id,job_type,flow_name,status,error,payload) VALUES (1,'flow','back','failed','boom','{"note":"payload-value"}')`)
	failed := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_jobs WHERE id=1 AND status='failed' AND error='boom'") != "1" || len(bulkAuditRows(t, f.app, "_benmore_jobs")) != 0 {
			t.Fatalf("%s changed the job or wrote an audit row", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, method, path, f.peerSID, nil, http.StatusForbidden)
	failed("ordinary user")
	f.exerciseRefusing(t, "admin required", method, path, "", failNoteAudit, failed)
	left := "0"
	if method == "POST" {
		left = "1"
	}
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_jobs WHERE status='pending' AND error IS NULL") != left || countRows(t, f.app, "_benmore_jobs") != int(left[0]-'0') {
		t.Fatal("wrong job state after the authorized request")
	}
	f.recorded(t, action, "_benmore_jobs", "1")
	if values := gateScalar(t, f.app, "SELECT json_extract(old_values,'$.job_type') || ' ' || json_extract(old_values,'$.flow_name') || ' ' || old_values FROM _benmore_audit_log WHERE action=?", action); !strings.Contains(values, `flow back `) || strings.Contains(values, "payload-value") {
		t.Fatalf("audit values should name the job and leave out its payload: %s", values)
	}
	// The same request again finds nothing to change and records nothing.
	assertStatus(t, f.mux, method, path, f.sid, nil, http.StatusNotFound)
	f.recorded(t, action, "_benmore_jobs", "1")
	f.silent(t, action)
}
