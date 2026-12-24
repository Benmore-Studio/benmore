//go:build !cli

package main

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// clockAt is a scheduler clock that stands still at t.
func clockAt(t time.Time) func() time.Time { return func() time.Time { return t } }

func cronLateApp(t *testing.T, jobs ...CronJob) *App {
	t.Helper()
	app := newJobsTestApp(t)
	app.Cron = &CronConfig{Jobs: jobs}
	if err := ensureCronStateTable(app); err != nil {
		t.Fatal(err)
	}
	return app
}

// cronFires are the queued runs of a job, as the minutes they are for.
func cronFires(t *testing.T, app *App, id string) []string {
	t.Helper()
	rows, err := app.DB.Query("SELECT substr(unique_key, -4) FROM _benmore_jobs WHERE flow_name = ? ORDER BY id", id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var minute string
		if err := rows.Scan(&minute); err != nil {
			t.Fatal(err)
		}
		out = append(out, minute)
	}
	return out
}

// A tick that waits minutes for the database's writer, and the tick that was
// buffered behind it: each occurrence is queued once, and a fixed time that
// passed meanwhile still runs.
func TestCronTickThatWaitedForTheWriterFiresEachOccurrenceOnce(t *testing.T) {
	app := cronLateApp(t,
		CronJob{ID: "minutely", Schedule: "* * * * *", Flow: "f"},
		CronJob{ID: "interval", Schedule: "every 1m", Flow: "f"},
		CronJob{ID: "noon", Schedule: "0 12 * * *", Flow: "f", Zone: time.UTC},
		CronJob{ID: "missed", Schedule: "2 12 * * *", Flow: "f", Zone: time.UTC},
	)
	noon := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var elapsed atomic.Int64
	asked := make(chan struct{}, 64)
	clock := func() time.Time {
		select {
		case asked <- struct{}{}:
		default:
		}
		return noon.Add(time.Duration(elapsed.Load()))
	}
	holder, err := app.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	elapsed.Store(int64(5 * time.Second))
	state := newCronState(app)
	done := make(chan struct{})
	go func() { defer close(done); state.tick(app, clock) }()
	<-asked // the tick's own reading
	<-asked // the first job's: it is due, and next waits for the writer
	time.Sleep(100 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("the tick did not wait for the held writer")
	default:
	}
	elapsed.Store(int64(4*time.Minute + 50*time.Second))
	if _, err := holder.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	<-done
	elapsed.Add(int64(time.Second))
	state.tick(app, clock) // the tick buffered behind it
	want := map[string][]string{"minutely": {"1204"}, "interval": {"1204"}, "noon": {"1200"}, "missed": {"1202"}}
	for id, minutes := range want {
		if got := cronFires(t, app, id); !slices.Equal(got, minutes) {
			t.Errorf("after the wait %s fired for %v, want %v", id, got, minutes)
		}
	}
	elapsed.Store(int64(5*time.Minute + 5*time.Second))
	state.tick(app, clock)
	want["minutely"], want["interval"] = []string{"1204", "1205"}, []string{"1204", "1205"}
	for id, minutes := range want {
		if got := cronFires(t, app, id); !slices.Equal(got, minutes) {
			t.Errorf("a minute later %s fired for %v, want %v", id, got, minutes)
		}
	}
}

// An occurrence whose write is refused is owed: a later tick runs it once,
// within cronLateLimit, and a hot reload keeps it. A start, a pause and a
// longer outage owe nothing.
func TestCronOwedOccurrence(t *testing.T) {
	noon := time.Date(2026, 12, 10, 12, 0, 5, 0, time.UTC)
	job := CronJob{ID: "noon", Schedule: "0 12 * * *", Flow: "f", Zone: time.UTC}
	refuse := "CREATE TRIGGER refuse BEFORE INSERT ON _benmore_jobs BEGIN SELECT RAISE(ABORT,'database is locked'); END"
	for _, c := range []struct {
		name    string
		reload  bool
		resumes time.Duration
		want    []string
	}{
		{"three minutes late", false, 3 * time.Minute, []string{"1200"}},
		{"across a reload", true, 3 * time.Minute, []string{"1200"}},
		{"past the limit", false, 11 * time.Minute, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			app := cronLateApp(t, job)
			state := newCronState(app)
			mustExec(t, app.DB, refuse)
			state.tick(app, clockAt(noon))
			state.tick(app, clockAt(noon.Add(time.Minute)))
			if got := cronFires(t, app, "noon"); len(got) != 0 {
				t.Fatalf("a refused write queued %v", got)
			}
			mustExec(t, app.DB, "DROP TRIGGER refuse")
			if c.reload {
				next := newCronState(app)
				next.inherit(state)
				state = next
			}
			logged := captureLog(t, func() {
				state.tick(app, clockAt(noon.Add(c.resumes)))
				state.tick(app, clockAt(noon.Add(c.resumes+time.Minute)))
			})
			if got := cronFires(t, app, "noon"); !slices.Equal(got, c.want) {
				t.Errorf("fired for %v, want %v", got, c.want)
			}
			if missed := strings.Count(logged, "CRON [noon] missed its 2026-12-10T12:00:00Z run"); missed != 1-len(c.want) {
				t.Errorf("the log says %d time(s) that the run was missed:\n%s", missed, logged)
			}
		})
	}
	t.Run("a start owes nothing", func(t *testing.T) {
		app := cronLateApp(t, job)
		newCronState(app).tick(app, clockAt(noon.Add(3*time.Minute)))
		if got := cronFires(t, app, "noon"); len(got) != 0 {
			t.Errorf("fired for %v", got)
		}
	})
	t.Run("a pause owes nothing", func(t *testing.T) {
		hostedPauseTimings(t)
		app := cronLateApp(t, job)
		state := newCronState(app)
		writeInstanceEnv(t, app.Dir, true)
		state.tick(app, clockAt(noon))
		writeInstanceEnv(t, app.Dir, false)
		time.Sleep(20 * time.Millisecond) // past appPauseRecheck
		state.tick(app, clockAt(noon.Add(time.Minute)))
		if got := cronFires(t, app, "noon"); len(got) != 0 {
			t.Errorf("fired for %v", got)
		}
	})
}

// A schedule's clock fields are read in its zone, through clock changes.
func TestCronScheduleTimezone(t *testing.T) {
	cfg, err := parseCronYAML([]byte("digest:\n  schedule: \"30 1 * * *\"\n  sql: \"SELECT 1\"\n  timezone: America/New_York\nskipped:\n  schedule: \"30 2 * * *\"\n  sql: \"SELECT 1\"\n  timezone: America/New_York\nhourly:\n  schedule: \"@hourly\"\n  sql: \"SELECT 1\"\n  timezone: America/New_York\nserver:\n  schedule: \"@daily\"\n  sql: \"SELECT 1\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	jobs := map[string]CronJob{}
	for _, j := range cfg.Jobs {
		jobs[j.ID] = j
	}
	if jobs["server"].Zone != nil {
		t.Errorf("a job without timezone: got zone %v", jobs["server"].Zone)
	}
	due := func(id string, from, to time.Time) (out []string) {
		for m := from; m.Before(to); m = m.Add(time.Minute) {
			if at, ok := cronDue(jobs[id], time.Time{}, m.Add(-time.Minute), m); ok {
				out = append(out, at.UTC().Format("0215:04"))
			}
		}
		return out
	}
	winter := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	spring := time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC)  // 00:00 EST; 02:00 becomes 03:00
	autumn := time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC) // 00:00 EDT; 02:00 becomes 01:00
	for _, c := range []struct {
		id    string
		from  time.Time
		hours int
		want  []string
	}{
		{"digest", winter, 24, []string{"1006:30"}},
		{"skipped", spring, 23, nil},
		{"digest", autumn, 25, []string{"0105:30"}}, // 01:30 happens twice and runs once
		{"hourly", autumn, 4, []string{"0104:00", "0105:00", "0106:00", "0107:00"}},
	} {
		if got := due(c.id, c.from, c.from.Add(time.Duration(c.hours)*time.Hour)); !slices.Equal(got, c.want) {
			t.Errorf("%s from %s fired at %v, want %v", c.id, c.from, got, c.want)
		}
	}
}

// One journal line per run that did something; the rest are counted.
func TestCronRunLogLines(t *testing.T) {
	var l cronRunLog
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		after time.Duration
		took  time.Duration
		rows  int64
		want  string
	}{
		{0, 120 * time.Millisecond, 3, "CRON [sync] completed in 120ms (rows written: 3)"},
		{0, 6200 * time.Millisecond, 0, "CRON [sync] completed in 6.2s (rows written: 0)"},
		{0, time.Millisecond, 0, "CRON [sync] ran 1 time, no rows written"},
		{time.Minute, time.Millisecond, 0, ""},
		{2 * time.Minute, time.Millisecond, 0, ""},
		{time.Hour, time.Millisecond, 0, "CRON [sync] ran 3 times, no rows written"},
		{61 * time.Minute, time.Millisecond, 0, ""},
	} {
		if got := l.line("sync", c.took, c.rows, at.Add(c.after)); got != c.want {
			t.Errorf("after %s: %q, want %q", c.after, got, c.want)
		}
	}
}

// A completed cron or flow run's job row holds how many rows its SQL wrote;
// a failed run's holds none.
func TestJobRowsWritten(t *testing.T) {
	app := cronLateApp(t,
		CronJob{ID: "writes", Schedule: "@daily", Flow: "write"},
		CronJob{ID: "nothing", Schedule: "@daily", Steps: []FlowStep{{Type: "sql", SQL: "UPDATE marks SET n = 1 WHERE n = 99"}}},
		CronJob{ID: "fails", Schedule: "@daily", Steps: []FlowStep{{Type: "sql", SQL: "INSERT INTO marks (n) VALUES (5)"}, {Type: "sql", SQL: "INSERT INTO absent (n) VALUES (1)"}}},
	)
	mustExec(t, app.DB, "CREATE TABLE marks (id INTEGER PRIMARY KEY, n INTEGER)")
	app.Flows = []Flow{{Name: "write", Transaction: true, Steps: []FlowStep{
		{Type: "sql", SQL: "INSERT INTO marks (n) VALUES (1), (2)"},
		{Name: "bumped", Type: "sql", SQL: "UPDATE marks SET n = n + 1 RETURNING id"},
		{Type: "sql", SQL: "SELECT * FROM marks"},
	}}}
	for _, id := range []string{"writes", "nothing", "fails"} {
		if _, _, err := EnqueueCronJob(app.DB, id, "cron:"+id, nil, nil, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := EnqueueJob(app.DB, "write", nil, nil); err != nil {
		t.Fatal(err)
	}
	for processNextJob(app) {
	}
	rows, err := queryMetadataRows(app.DB, "SELECT job_type, flow_name, status, rows_written FROM _benmore_jobs")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, row := range rows {
		got[valueText(row["job_type"])+" "+valueText(row["flow_name"])+" "+valueText(row["status"])] = row["rows_written"]
	}
	for key, want := range map[string]any{"cron writes completed": int64(4), "cron nothing completed": int64(0), "cron fails failed": nil, "flow write completed": int64(7)} {
		if n, ok := got[key]; !ok || n != want {
			t.Errorf("%s: rows_written %v (listed %v), want %v; jobs %v", key, n, ok, want, got)
		}
	}
}

// `benmore serve --no-cron` starts no scheduler and stops a running one.
func TestCronOff(t *testing.T) {
	t.Cleanup(cronTickInterval.set(10 * time.Millisecond))
	app := cronLateApp(t, CronJob{ID: "tick", Schedule: "every 1h", Flow: "f"})
	app.CronOff = true
	StartCronScheduler(app)
	time.Sleep(50 * time.Millisecond)
	if n := countJobs(t, app.DB); n != 0 || app.CronStop != nil {
		t.Fatalf("with cron off: %d job(s) queued, scheduler running: %v", n, app.CronStop != nil)
	}
}
