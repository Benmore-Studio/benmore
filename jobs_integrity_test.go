//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestJobIntegrityNullableClaim(t *testing.T) {
	app := newJobsTestApp(t)
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs (payload, attempts, max_attempts, unique_key) VALUES (NULL,NULL,NULL,'held')`)
	if !processNextJob(app) {
		t.Fatal("nullable job left unprocessed")
	}
	var count int
	if err := app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_jobs WHERE status='failed' AND attempts=1 AND error LIKE '%invalid job payload%' AND lease_expires_at IS NULL`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one terminal invalid payload, got %d: %v", count, err)
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs (payload, unique_key) VALUES ('{}','held')`)
}

func TestJobIntegrityIgnoredInsert(t *testing.T) {
	app := newJobsTestApp(t)
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs(payload) VALUES ('{}')`)
	mustExec(t, app.DB, `CREATE TRIGGER skip_job BEFORE INSERT ON _benmore_jobs BEGIN SELECT RAISE(IGNORE); END`)
	id, token, err := EnqueueJob(app.DB, "fixture", nil, nil)
	if err == nil || id != 0 || token != "" || countJobs(t, app.DB) != 1 {
		t.Fatalf("unwritten job reported as queued: id=%d err=%v", id, err)
	}
}

func TestJobIntegrityRecoveryRollback(t *testing.T) {
	app := newJobsTestApp(t)
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs (job_type, payload, status, attempts, max_attempts, lease_expires_at) VALUES
 ('webhook_subscription','{}','running',1,3,datetime('now','-1 hour')),
 ('cron','{}','running',1,3,datetime('now','-1 hour')),
 ('hook','{}','running',1,1,datetime('now','-1 hour'))`)
	mustExec(t, app.DB, `CREATE TRIGGER reject_cron BEFORE UPDATE OF status ON _benmore_jobs WHEN NEW.status='pending' AND NEW.job_type='cron' BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	check := func(status string, want int) {
		t.Helper()
		var n int
		if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_jobs WHERE status=?", status).Scan(&n); err != nil || n != want {
			t.Errorf("%s=%d want %d: %v", status, n, want, err)
		}
	}
	jobsRecoverOrphanedJobs(app)
	check("running", 3)
	mustExec(t, app.DB, "DROP TRIGGER reject_cron")
	jobsRecoverOrphanedJobs(app)
	check("pending", 2)
	check("failed", 1)
}

func TestJobIntegrityAdminTransitions(t *testing.T) {
	app := newJobsTestApp(t)
	db := app.DB
	EnsureUsersTable(db)
	EnsureSessionsTable(db)
	mustExec(t, db, `INSERT INTO _benmore_users (id, username, email, role) VALUES (1, 'admin', 'admin@example.invalid', 'admin')`)
	sid := CreateSession(db, 1, "admin@example.invalid", "", time.Hour)
	if _, err := db.Exec(`INSERT INTO _benmore_jobs(id,job_type,status,payload) VALUES
 (1,'flow','running','{}'), (2,'hook','failed','{"_mcp_effect":{}}'),
 (3,'webhook_subscription','pending','{"_mcp_effect":{}}'),(4,?,'failed','{}'),
 (5,'flow','failed','{}'),(6,'flow','completed','{}')`, appMCPTransferJobType); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `UPDATE _benmore_jobs SET started_at=datetime('now'), completed_at=datetime('now'),lease_expires_at=datetime('now'), attempts=2 WHERE id=5`)
	mux := http.NewServeMux()
	RegisterJobsAPI(mux, app)
	call := func(method, path string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/_jobs/"+path, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		req.Header.Set("X-CSRF-Token", authMintCSRFToken(sid))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("%s %s returned %d want %d", method, path, rec.Code, want)
		}
	}
	call("POST", "4/retry", 409)
	for _, id := range []string{"1", "2", "3", "4"} {
		call("DELETE", id, 409)
	}
	call("DELETE", "99", 404)
	call("DELETE", "6", 200)
	call("POST", "5/retry", 200)
	var clean bool
	if err := db.QueryRow(`SELECT status='pending' AND attempts=2 AND started_at IS NULL AND completed_at IS NULL AND lease_expires_at IS NULL FROM _benmore_jobs WHERE id=5`).Scan(&clean); err != nil || !clean {
		t.Errorf("retry retained stale state: %v", err)
	}
	call("DELETE", "5", 200)
	if n := countJobs(t, db); n != 4 {
		t.Errorf("retained %d rows, want 4", n)
	}
}

func TestJobIntegrityHeartbeatOwnsAttempt(t *testing.T) {
	app := newJobsTestApp(t)
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs(id,status,attempts,lease_expires_at) VALUES (1,'running',2,datetime('now','-1 day'))`)
	for _, attempt := range []int{1, 2} {
		ok, err := extendJobLease(app.DB, 1, attempt)
		var fresh bool
		if err != nil {
			t.Fatal(err)
		}
		if err := app.DB.QueryRow("SELECT lease_expires_at >= datetime('now') FROM _benmore_jobs WHERE id=1").Scan(&fresh); err != nil {
			t.Fatal(err)
		}
		if ok != (attempt == 2) || fresh != ok {
			t.Fatalf("attempt=%d, extended=%v, fresh=%v", attempt, ok, fresh)
		}
	}
	t.Setenv("BENMORE_JOB_LEASE_SECONDS", "9223372037")
	if jobsLeaseTTL() != defaultJobsLeaseTTL {
		t.Fatal("overflowing lease was accepted")
	}
}

// Block each worker turn so no idle iteration can run between the two
// claims. A recovery tick during the first body must precede the second.
func TestJobIntegrityBusyRecovery(t *testing.T) {
	t.Setenv("BENMORE_JOB_LEASE_SECONDS", "2")
	app := newJobsTestApp(t)
	first, releaseFirst := blockingJobType(t, "fixture_busy_first")
	second, releaseSecond := blockingJobType(t, "fixture_busy_second")
	defer releaseFirst()
	defer releaseSecond()
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs(job_type,payload) VALUES ('fixture_busy_first','{}'),('fixture_busy_second','{}')`)
	StartJobWorker(app)
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("no first claim")
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_jobs(id,job_type,payload,status,lease_expires_at) VALUES (3,'hook','{}','running',datetime('now','-1 hour'))`)
	time.Sleep(jobsHeartbeatInterval() + 250*time.Millisecond)
	releaseFirst()
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("no second claim")
	}
	if got := jobStatus(t, app.DB, 3); got != "failed" {
		t.Fatalf("orphan during backlog: %s", got)
	}
}
