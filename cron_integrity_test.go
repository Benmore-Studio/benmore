//go:build !cli

package main

import (
	"testing"
	"time"
)

func TestCronFireCommitsWithQueue(t *testing.T) {
	for _, tc := range []struct{ name, trigger string }{
		{"checkpoint refused", "BEFORE INSERT ON _benmore_cron_state BEGIN SELECT RAISE(ABORT,'fixture'); END"},
		{"checkpoint skipped", "BEFORE INSERT ON _benmore_cron_state BEGIN SELECT RAISE(IGNORE); END"},
		{"job refused", "BEFORE INSERT ON _benmore_jobs BEGIN SELECT RAISE(ABORT,'fixture'); END"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := newJobsTestApp(t)
			app.Cron = &CronConfig{Jobs: []CronJob{{ID: "digest", Schedule: "every 15m", Flow: "send"}}}
			if err := ensureCronStateTable(app); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 10, 11, 20, 0, 0, time.UTC)
			state := newCronState(app)
			mustExec(t, app.DB, "CREATE TRIGGER refuse "+tc.trigger)
			state.tick(app, clockAt(now))
			var checkpoints int
			if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_cron_state").Scan(&checkpoints); err != nil {
				t.Fatal(err)
			}
			if n := countJobs(t, app.DB); n != 0 || checkpoints != 0 || !state.lastFire["digest"].IsZero() {
				t.Errorf("after refusal jobs=%d checkpoints=%d cached=%v", n, checkpoints, state.lastFire)
			}
			mustExec(t, app.DB, "DROP TRIGGER refuse")
			state.tick(app, clockAt(now.Add(time.Minute)))
			newCronState(app).tick(app, clockAt(now.Add(2*time.Minute)))
			if n := countJobs(t, app.DB); n != 1 {
				t.Fatalf("expected one successful retry, got %d", n)
			}
		})
	}
}

func TestCronUnreadableCheckpointHoldsOnlyItsJob(t *testing.T) {
	app := newJobsTestApp(t)
	app.Cron = &CronConfig{Jobs: []CronJob{{ID: "held", Schedule: "every 15m", Flow: "send"}, {ID: "other", Schedule: "every 15m", Flow: "send"}}}
	if err := ensureCronStateTable(app); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, "INSERT INTO _benmore_cron_state(job_id,last_fire) VALUES ('held','broken')")
	state := newCronState(app)
	if state.hydrateErr == nil {
		t.Error("malformed checkpoint silently ignored")
	}
	now := time.Date(2026, 12, 10, 11, 20, 0, 0, time.UTC)
	state.tick(app, clockAt(now))
	var name string
	if err := app.DB.QueryRow("SELECT flow_name FROM _benmore_jobs").Scan(&name); err != nil || name != "other" || countJobs(t, app.DB) != 1 {
		t.Errorf("wanted only independent job, got %q: %v", name, err)
	}
	mustExec(t, app.DB, "UPDATE _benmore_cron_state SET last_fire='2026-12-10T11:02:00Z' WHERE job_id='held'")
	state.tick(app, clockAt(now.Add(time.Minute)))
	if n := countJobs(t, app.DB); n != 2 {
		t.Fatalf("jobs after repair=%d", n)
	}
}

func TestCronExistingCheckpointRollsBack(t *testing.T) {
	app := newJobsTestApp(t)
	if err := ensureCronStateTable(app); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 11, 20, 0, 0, time.UTC)
	j := CronJob{ID: "daily", Schedule: "every 15m", Flow: "send"}
	if _, err := queueDueCron(app.DB, j, time.Time{}, clockAt(now)); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, "CREATE TRIGGER skip_queue BEFORE INSERT ON _benmore_jobs BEGIN SELECT RAISE(IGNORE); END")
	later := now.Add(15 * time.Minute)
	if _, err := queueDueCron(app.DB, j, time.Time{}, clockAt(later)); err == nil {
		t.Fatal("skipped job advanced its checkpoint")
	}
	mustExec(t, app.DB, "DROP TRIGGER skip_queue")
	if _, err := queueDueCron(app.DB, j, time.Time{}, clockAt(later)); err != nil {
		t.Fatal(err)
	}
	if n := countJobs(t, app.DB); n != 2 {
		t.Fatalf("want 2 jobs after retry, got %d", n)
	}
}

func TestCronOverlapAcrossMinutes(t *testing.T) {
	app := newJobsTestApp(t)
	if err := ensureCronStateTable(app); err != nil {
		t.Fatal(err)
	}
	j := CronJob{ID: "interval", Schedule: "every 15m", Flow: "send"}
	now := time.Date(2026, 12, 10, 11, 20, 0, 0, time.UTC)
	start := make(chan struct{})
	errs := make(chan error, 6)
	for i := range 6 {
		go func() {
			<-start
			_, err := queueDueCron(app.DB, j, time.Time{}, clockAt(now.Add(time.Duration(i)*time.Minute)))
			errs <- err
		}()
	}
	close(start)
	for range 6 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := countJobs(t, app.DB); n != 1 {
		t.Fatalf("overlapping interval jobs=%d", n)
	}
}
