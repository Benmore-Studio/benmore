//go:build !cli

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// writeInstanceEnv writes dir's router-owned environment file the way the
// router does: a new file renamed into place, with the pause key present
// only while the app is paused.
func writeInstanceEnv(t *testing.T, dir string, paused bool) {
	t.Helper()
	envDir := filepath.Join(dir, ".benmore")
	if err := os.MkdirAll(envDir, 0700); err != nil {
		t.Fatal(err)
	}
	content := "BENMORE_APP_NAME=\"fixture\"\n"
	if paused {
		content += appPausedEnvKey + "=\"1\"\n"
	}
	staged := filepath.Join(envDir, ".env-staged-test")
	if err := os.WriteFile(staged, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, filepath.Join(envDir, "env")); err != nil {
		t.Fatal(err)
	}
}

// hostedPauseTimings makes this test process a hosted app process and
// shortens the waits of the loops under test.
func hostedPauseTimings(t *testing.T) {
	t.Helper()
	t.Setenv("BENMORE_BIND_LOOPBACK", "1")
	t.Cleanup(appPauseRecheck.set(5 * time.Millisecond))
	t.Cleanup(appPauseIdleWait.set(5 * time.Millisecond))
	t.Cleanup(cronTickInterval.set(20 * time.Millisecond))
}

func pauseCount(t *testing.T, app *App, query string, args ...any) int {
	t.Helper()
	var n int
	if err := app.DB.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// An app started while paused fires no due cron job and delivers no queued
// job; both happen once the pause is cleared, in the same process, and the
// queued job is neither lost nor failed in between.
func TestPausedAppHoldsCronAndQueuedJobsUntilResumed(t *testing.T) {
	hostedPauseTimings(t)
	app := newJobsTestApp(t)
	mustExec(t, app.DB, `CREATE TABLE pings (id INTEGER PRIMARY KEY, at TEXT)`)
	app.Cron = &CronConfig{Jobs: []CronJob{{
		ID:       "uptime",
		Schedule: "every 1h", // due at once: it has never fired
		Steps:    []FlowStep{{Type: "sql", SQL: "INSERT INTO pings (at) VALUES (datetime('now'))"}},
	}}}
	var delivered atomic.Int64
	testJobExecutors["test_paused_delivery"] = func(*App, string, map[string]any) error {
		delivered.Add(1)
		return nil
	}
	t.Cleanup(func() { delete(testJobExecutors, "test_paused_delivery") })
	queued, _, err := enqueueTypedJob(app.DB, "test_paused_delivery", "", "delivery", map[string]any{"to": "someone"}, nil, jobEnqueueOpts{})
	if err != nil {
		t.Fatal(err)
	}

	writeInstanceEnv(t, app.Dir, true)
	StartJobWorker(app)
	StartCronScheduler(app)

	// Dozens of scheduler ticks and worker polls pass.
	time.Sleep(400 * time.Millisecond)
	if n := delivered.Load(); n != 0 {
		t.Fatalf("a paused app delivered its queued job %d time(s)", n)
	}
	if got := jobStatus(t, app.DB, queued); got != "pending" {
		t.Fatalf("the queued job is %q while paused, want pending", got)
	}
	if n := pauseCount(t, app, "SELECT attempts FROM _benmore_jobs WHERE id = ?", queued); n != 0 {
		t.Fatalf("the queued job was claimed %d time(s) while paused", n)
	}
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM _benmore_jobs WHERE job_type = 'cron'"); n != 0 {
		t.Fatalf("a paused app queued %d cron fire(s)", n)
	}
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM _benmore_cron_state"); n != 0 {
		t.Fatalf("a paused app recorded %d cron fire(s)", n)
	}
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM pings"); n != 0 {
		t.Fatalf("a paused app ran its cron job %d time(s)", n)
	}

	writeInstanceEnv(t, app.Dir, false)
	deadline := time.Now().Add(10 * time.Second)
	for delivered.Load() == 0 || pauseCount(t, app, "SELECT COUNT(*) FROM pings") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("after resume: delivered=%d, cron runs=%d; want both", delivered.Load(), pauseCount(t, app, "SELECT COUNT(*) FROM pings"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := jobStatus(t, app.DB, queued); got != "completed" {
		t.Fatalf("the queued job is %q after resume, want completed", got)
	}
	if n := delivered.Load(); n != 1 {
		t.Fatalf("the queued job was delivered %d times, want once", n)
	}
	// The schedule missed while paused is not made up: one fire, not one per
	// interval or per tick.
	time.Sleep(150 * time.Millisecond)
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM _benmore_jobs WHERE job_type = 'cron'"); n != 1 {
		t.Fatalf("resume queued %d cron fires, want 1", n)
	}

	// Pausing again holds what is queued next, without a restart.
	writeInstanceEnv(t, app.Dir, true)
	time.Sleep(50 * time.Millisecond) // past the recheck and a job in flight
	again, _, err := enqueueTypedJob(app.DB, "test_paused_delivery", "", "delivery-2", map[string]any{}, nil, jobEnqueueOpts{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if got := jobStatus(t, app.DB, again); got != "pending" || delivered.Load() != 1 {
		t.Fatalf("a job queued after a second pause: status %q, deliveries %d; want pending and 1", got, delivered.Load())
	}
}

// A workflow timeout is work the app starts by itself (the transition runs
// hooks): a paused app leaves the row where it is, and the first sweep after
// resume times it out.
func TestPausedAppHoldsWorkflowTimeouts(t *testing.T) {
	hostedPauseTimings(t)
	old := workflowTimeoutInterval
	workflowTimeoutInterval = 10 * time.Millisecond
	t.Cleanup(func() { workflowTimeoutInterval = old })

	app, wf := newWorkflowTimeoutApp(t)
	mustExec(t, app.DB, "INSERT INTO orders (status, updated_at) VALUES ('shipped', datetime('now', '-1 hour'))")
	writeInstanceEnv(t, app.Dir, true)
	startWorkflowTimeoutChecker(app, wf)

	status := func() string {
		t.Helper()
		var s string
		if err := app.DB.QueryRow("SELECT status FROM orders").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	time.Sleep(200 * time.Millisecond)
	if got := status(); got != "shipped" {
		t.Fatalf("a paused app timed the row out to %q", got)
	}
	writeInstanceEnv(t, app.Dir, false)
	deadline := time.Now().Add(5 * time.Second)
	for status() != "delivered" {
		if time.Now().After(deadline) {
			t.Fatalf("the row is still %q after resume", status())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Only the router's environment file pauses an app, and only in a hosted
// app process: nothing the app itself can write does, and a self-hosted
// server never pauses.
func TestPauseComesOnlyFromTheRouterFile(t *testing.T) {
	t.Cleanup(appPauseRecheck.set(0))
	newApp := func(t *testing.T) *App { return &App{Dir: t.TempDir()} }

	t.Run("self-hosted serve ignores the key", func(t *testing.T) {
		t.Setenv("BENMORE_BIND_LOOPBACK", "")
		app := newApp(t)
		writeInstanceEnv(t, app.Dir, true)
		t.Setenv(appPausedEnvKey, "1")
		if backgroundWorkPaused(app) || backgroundWorkPausedNow(app) {
			t.Fatal("a self-hosted app paused its background work")
		}
	})
	t.Run("the process environment does not pause", func(t *testing.T) {
		t.Setenv("BENMORE_BIND_LOOPBACK", "1")
		t.Setenv(appPausedEnvKey, "1")
		app := newApp(t)
		if backgroundWorkPaused(app) {
			t.Fatal("paused with no environment file")
		}
		writeInstanceEnv(t, app.Dir, false)
		if backgroundWorkPaused(app) {
			t.Fatal("paused by the process environment while the instance environment file says running")
		}
	})
	t.Run("the app's own env.yaml does not pause", func(t *testing.T) {
		t.Setenv("BENMORE_BIND_LOOPBACK", "1")
		app := newApp(t)
		writeInstanceEnv(t, app.Dir, false)
		if err := os.WriteFile(filepath.Join(app.Dir, "env.yaml"), []byte(appPausedEnvKey+": \"1\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := LoadEnv(app.Dir); err != nil {
			t.Fatal(err)
		}
		if backgroundWorkPaused(app) {
			t.Fatal("an app paused itself from env.yaml")
		}
	})
	t.Run("only the value 1 pauses", func(t *testing.T) {
		t.Setenv("BENMORE_BIND_LOOPBACK", "1")
		app := newApp(t)
		envDir := filepath.Join(app.Dir, ".benmore")
		if err := os.MkdirAll(envDir, 0700); err != nil {
			t.Fatal(err)
		}
		for value, want := range map[string]bool{"1": true, "0": false, "true": false, "": false} {
			// A new file each time, as the router's rename gives.
			os.Remove(filepath.Join(envDir, "env"))
			if err := os.WriteFile(filepath.Join(envDir, "env"), []byte(appPausedEnvKey+"=\""+value+"\"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if got := backgroundWorkPausedNow(app); got != want {
				t.Fatalf("value %q: paused = %v, want %v", value, got, want)
			}
		}
	})
	t.Run("an unreadable file keeps the last answer", func(t *testing.T) {
		t.Setenv("BENMORE_BIND_LOOPBACK", "1")
		app := newApp(t)
		writeInstanceEnv(t, app.Dir, true)
		if !backgroundWorkPaused(app) {
			t.Fatal("not paused by the router's file")
		}
		path := filepath.Join(app.Dir, ".benmore", "env")
		os.Remove(path)
		if err := os.WriteFile(path, []byte("this is not an environment file\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if !backgroundWorkPaused(app) {
			t.Fatal("a malformed environment file resumed a paused app")
		}
		os.Remove(path)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if !backgroundWorkPaused(app) {
			t.Fatal("an environment path that is not a file resumed a paused app")
		}
	})
}

// A paused app still answers its health check as healthy (a rollout checks
// each app process directly) and names the pause, which is how the router
// confirms it.
func TestPausedAppIsHealthyAndSaysSo(t *testing.T) {
	hostedPauseTimings(t)
	app := newJobsTestApp(t)
	health := func() (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		healthHandler(app)(rec, httptest.NewRequest("GET", "/health", nil))
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("health body %q: %v", rec.Body.String(), err)
		}
		return rec.Code, body
	}
	writeInstanceEnv(t, app.Dir, true)
	code, body := health()
	if code != 200 || body["status"] != "healthy" {
		t.Fatalf("paused app health = %d %v, want 200 healthy", code, body)
	}
	if body["background_work"] != "paused" {
		t.Fatalf("paused app health does not name the pause: %v", body)
	}
	writeInstanceEnv(t, app.Dir, false)
	if _, body := health(); body["background_work"] != nil {
		t.Fatalf("resumed app still reports %v", body["background_work"])
	}
}

// Web push is delivery the app starts by itself (at start, and on retry
// timers): a paused app sends none, keeps what is queued, and sends it after
// resume.
func TestPausedAppSendsNoWebPushUntilResumed(t *testing.T) {
	p := newPushApp(t, "true")
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	p.subscribe(t, token, newPushDevice(t, p.svc, "ada-phone"))

	hostedPauseTimings(t)
	old := webPushPausedRecheck
	webPushPausedRecheck = 20 * time.Millisecond
	t.Cleanup(func() { webPushPausedRecheck = old })

	writeInstanceEnv(t, p.app.Dir, true)
	if got := p.notify(t, userID, "Held while paused", "", ""); len(got) != 0 {
		t.Fatalf("a paused app sent %d push message(s)", len(got))
	}
	time.Sleep(150 * time.Millisecond) // several rechecks
	if got := p.svc.take(); len(got) != 0 {
		t.Fatalf("a paused app sent %d push message(s) on a recheck", len(got))
	}
	if n := pauseCount(t, p.app, "SELECT COUNT(*) FROM _benmore_push_outbox"); n != 1 {
		t.Fatalf("the outbox holds %d message(s) while paused, want the 1 queued", n)
	}

	writeInstanceEnv(t, p.app.Dir, false)
	deadline := time.Now().Add(5 * time.Second)
	var sent int
	for sent == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the queued push was not sent after resume")
		}
		time.Sleep(10 * time.Millisecond)
		sent += len(p.svc.take())
	}
	waitWebPushDeliveries(p.app.DB)
	if sent += len(p.svc.take()); sent != 1 {
		t.Fatalf("the queued push was sent %d times, want once", sent)
	}
}

// A scheduled task is work the app starts by itself: a paused app fires
// none, and a task that came due meanwhile fires once after resume.
func TestPausedAppHoldsScheduledTasks(t *testing.T) {
	hostedPauseTimings(t)
	t.Cleanup(schedulerSweepInterval.set(10 * time.Millisecond))

	app, _ := auditApp(t)
	t.Cleanup(app.Shutdown)
	EnsureSchedulingTables(app.DB)
	// Paused before the due task exists: the fixture's routes may already
	// have a sweeper running (RegisterSchedulingAPI starts one), and it must
	// have read the pause before there is anything for it to fire.
	writeInstanceEnv(t, app.Dir, true)
	time.Sleep(10 * appPauseRecheck.get())
	_, _, userID := loginTestUserAs(app, "ada@example.com", "user", false)
	auditExec(t, app.DB, "INSERT INTO _benmore_scheduled_tasks(id,user_id,kind,title,message,run_at,status) VALUES (1,?,'reminder','Call back','Due yesterday','2000-01-01T00:00:00Z','pending')", userID)
	status := func() string {
		t.Helper()
		var s string
		if err := app.DB.QueryRow("SELECT status FROM _benmore_scheduled_tasks WHERE id = 1").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	StartSchedulerSweeper(app)
	time.Sleep(200 * time.Millisecond)
	if got := status(); got != "pending" {
		t.Fatalf("a paused app fired its due task: status %q", got)
	}
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM _benmore_notifications"); n != 0 {
		t.Fatalf("a paused app posted %d reminder notification(s)", n)
	}

	writeInstanceEnv(t, app.Dir, false)
	deadline := time.Now().Add(5 * time.Second)
	for status() != scheduledTaskDone {
		if time.Now().After(deadline) {
			t.Fatalf("the due task is still %q after resume", status())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM _benmore_notifications"); n != 1 {
		t.Fatalf("the reminder posted %d notification(s) after resume, want 1", n)
	}
}

// The retention sweep deletes the app's own rows: a paused app deletes
// none, and the sweep runs after resume.
func TestPausedAppHoldsTheRetentionSweep(t *testing.T) {
	hostedPauseTimings(t)
	t.Cleanup(retentionFirstSweep.set(10 * time.Millisecond))
	t.Cleanup(retentionPausedRecheck.set(10 * time.Millisecond))

	app := newJobsTestApp(t)
	EnsureAuditLogTable(app.DB)
	mustExec(t, app.DB, `CREATE TABLE codes (id INTEGER PRIMARY KEY, created_at TEXT)`)
	mustExec(t, app.DB, `INSERT INTO codes (created_at) VALUES ('2000-01-01 00:00:00'), ('2999-01-01 00:00:00')`)

	writeInstanceEnv(t, app.Dir, true)
	StartRetentionWorker(app, []RetentionPolicy{{Table: "codes", Column: "created_at", TTL: time.Hour}})
	time.Sleep(200 * time.Millisecond)
	if n := pauseCount(t, app, "SELECT COUNT(*) FROM codes"); n != 2 {
		t.Fatalf("a paused app's retention sweep left %d of 2 rows", n)
	}

	writeInstanceEnv(t, app.Dir, false)
	deadline := time.Now().Add(5 * time.Second)
	for pauseCount(t, app, "SELECT COUNT(*) FROM codes") != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the expired row was not deleted after resume")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
