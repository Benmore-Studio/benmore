//go:build !cli

package main

// User-facing cron. Apps declare scheduled jobs in cron.yaml; the
// framework runs them in-process on the same scheduler that powers
// backups and prerender refresh. No external scheduler service
// required.
//
// Two YAML shapes are accepted - pick whichever feels natural:
//
//   1. Array shape (explicit jobs: list):
//
//      jobs:
//        - id: daily_digest
//          schedule: "0 9 * * 1"
//          run:
//            - sql: "SELECT id FROM contacts WHERE digest_enabled = 1"
//              name: targets
//            - for_each: targets
//              as: t
//              steps:
//                - email: { to: "{{t.email}}", template: "digest" }
//        - id: expire_holds
//          schedule: "every 15m"
//          sql: "UPDATE holds SET expired = 1 WHERE until < datetime('now')"
//
//   2. Map shape (job-name → config, like flows.yaml top-level):
//
//      daily_digest:
//        schedule: "0 9 * * 1"
//        run:
//          - sql: "..."
//      sync_orders:
//        schedule: "every 15m"
//        flow: sync_all         # reference a flow by name from flows.yaml
//
// Each job does exactly one of: `flow:` (a flow by name), `sql:` (one
// statement, shorthand for a one-step `run:`), or an inline step list
// (`run:`, or its alias `steps:`). Both shapes take the same keys; the
// jobs list adds `id:`.
//
// The `flow: <name>` form looks up a named flow at execution time and
// runs its steps. Eliminates step duplication between cron.yaml and
// flows.yaml. The flow's HTTP/async wrapping is bypassed - only the
// step bodies execute, same as if the cron entry inlined them.
//
// Schedule supports cron's standard 5-field syntax plus the common
// "@hourly", "@daily", "@weekly", "@monthly" shortcuts and "every <N>m"
// duration form. Step shape mirrors flows.yaml - same step types
// (sql/api/email/webhook/ws/respond/for_each/if/set) work here.
//
// Jobs run with no session, so SQL has no {{user_id}}. Use the row
// context from a previous step instead.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CronJob is one scheduled job. Mirrors flow shape so step execution
// reuses execStep / interpolateCtx. Either Steps OR Flow is set; when
// Flow is non-empty, the runner resolves it against app.Flows at
// execution time and runs that flow's steps.
type CronJob struct {
	ID       string
	Schedule string
	Steps    []FlowStep
	Flow     string // optional: name of a flow from flows.yaml to run instead of Steps
	// MaxAttempts is the per-cron retry budget on the durable queue.
	// Zero means "use the default" (see cronMaxAttempts), which is 1 -
	// at-most-once: a cron fire runs once and is not retried. Authors opt
	// into at-least-once retries by setting `max_attempts: N` (N>1) in
	// cron.yaml. This keeps non-idempotent schedules (external syncs,
	// outbound email, billing) safe by default while letting idempotent
	// work request retries.
	MaxAttempts int
	Monitor     *CronMonitor
	// Zone is the zone the schedule's clock fields are read in (timezone:);
	// nil is the server process's own zone.
	Zone *time.Location
}

// CronConfig holds an app's parsed cron.yaml. Stored on App so the
// scheduler can iterate without re-parsing on every tick.
type CronConfig struct {
	Jobs []CronJob
}

// cronJobYAML mirrors the YAML shape; converted to CronJob via
// convertSteps (already used by flows).
//
// Both `run:` and `steps:` are accepted as the step list, so cron.yaml
// takes the GitHub Actions vocabulary of flows.yaml (`steps:`) as well.
// When BOTH keys are present the file is rejected at write time by
// the cross-file validator.
type cronJobYAML struct {
	ID          string         `yaml:"id"`
	Schedule    string         `yaml:"schedule"`
	Run         []FlowStepYAML `yaml:"run"`
	Steps       []FlowStepYAML `yaml:"steps"`
	Flow        string         `yaml:"flow"`         // optional: reference a named flow from flows.yaml
	SQL         string         `yaml:"sql"`          // one-liner shortcut, as in the map shape
	MaxAttempts int            `yaml:"max_attempts"` // optional: opt into at-least-once retries (>1); default 1 = at-most-once
	Monitor     *CronMonitor   `yaml:"monitor"`
	Timezone    string         `yaml:"timezone"`
}

type cronConfigYAML struct {
	Jobs []cronJobYAML `yaml:"jobs"`
}

// cronMapEntry is the map-shape entry: cron.yaml as a top-level map of
// job_name → config. Matches what the agent's intuition produces.
//
// Three ways to express what the job DOES (pick one):
//   - flow:  name of a flow from flows.yaml (resolved at fire time)
//   - sql:   one-liner SQL string - sugar for run: [{sql: "..."}]
//   - run:   inline step list (or `steps:` as an alias)
type cronMapEntry struct {
	Schedule    string         `yaml:"schedule"`
	Run         []FlowStepYAML `yaml:"run"`
	Steps       []FlowStepYAML `yaml:"steps"`
	Flow        string         `yaml:"flow"`
	SQL         string         `yaml:"sql"`          // one-liner shortcut
	MaxAttempts int            `yaml:"max_attempts"` // optional: opt into at-least-once retries (>1); default 1 = at-most-once
	Monitor     *CronMonitor   `yaml:"monitor"`
	Timezone    string         `yaml:"timezone"`
}

func parseCronYAML(data []byte) (*CronConfig, error) {
	var shape map[string]any
	if err := decodeConfigYAML(data, &shape); err != nil {
		return nil, fmt.Errorf("cron.yaml: %w", err)
	}
	if len(shape) == 0 {
		return nil, nil
	}
	if err := validateCronMonitorShape(shape); err != nil {
		return nil, err
	}
	var jobs []cronJobYAML
	if _, array := shape["jobs"]; array {
		if len(shape) != 1 {
			return nil, fmt.Errorf("cron.yaml: cannot mix jobs list with named jobs")
		}
		if _, ok := shape["jobs"].([]any); !ok {
			return nil, fmt.Errorf("cron.yaml: jobs must be a list")
		}
		var config cronConfigYAML
		if err := decodeConfigYAML(data, &config); err != nil {
			return nil, fmt.Errorf("cron.yaml: %w", err)
		}
		jobs = config.Jobs
	} else {
		var config map[string]cronMapEntry
		if err := decodeConfigYAML(data, &config); err != nil {
			return nil, fmt.Errorf("cron.yaml: %w", err)
		}
		names := make([]string, 0, len(config))
		for name := range config {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			entry := config[name]
			jobs = append(jobs, cronJobYAML{ID: name, Schedule: entry.Schedule, Run: entry.Run, Steps: entry.Steps, Flow: entry.Flow, SQL: entry.SQL, MaxAttempts: entry.MaxAttempts, Monitor: entry.Monitor, Timezone: entry.Timezone})
		}
	}
	if len(jobs) == 0 {
		return nil, nil
	}
	out := &CronConfig{}
	seen := map[string]bool{}
	for _, j := range jobs {
		if j.ID == "" || j.Schedule == "" {
			return nil, fmt.Errorf("cron.yaml: each job requires id and schedule")
		}
		if err := validateCronSchedule(j.Schedule); err != nil {
			return nil, fmt.Errorf("cron.yaml: %s: %w", j.ID, err)
		}
		if seen[j.ID] {
			return nil, fmt.Errorf("cron.yaml: duplicate job %q", j.ID)
		}
		seen[j.ID] = true
		if len(j.Run) > 0 && len(j.Steps) > 0 {
			return nil, fmt.Errorf("cron.yaml: %s uses both run and steps", j.ID)
		}
		steps := j.Run
		if len(steps) == 0 {
			steps = j.Steps
		}
		if j.SQL != "" {
			if len(steps) > 0 || j.Flow != "" {
				return nil, fmt.Errorf("cron.yaml: %s mixes sql with another action", j.ID)
			}
			steps = []FlowStepYAML{{SQL: j.SQL}}
		}
		if (j.Flow == "") == (len(steps) == 0) {
			if j.Flow != "" {
				return nil, fmt.Errorf("cron.yaml: %s mixes flow with inline steps; use one", j.ID)
			}
			return nil, fmt.Errorf("cron.yaml: %s has nothing to run: give it one of flow: <flow name>, sql: \"<statement>\", or run: [steps]", j.ID)
		}
		if j.MaxAttempts < 0 {
			return nil, fmt.Errorf("cron.yaml: %s max_attempts must not be negative", j.ID)
		}
		converted := convertSteps(steps)
		if err := checkConvertedSteps(converted); err != nil {
			return nil, fmt.Errorf("cron.yaml: %s: %w", j.ID, err)
		}
		out.Jobs = append(out.Jobs, CronJob{ID: j.ID, Schedule: j.Schedule, Steps: converted, Flow: j.Flow, MaxAttempts: j.MaxAttempts, Monitor: j.Monitor.enabled(), Zone: cronZone(j.Timezone)})
	}
	return out, nil
}

// Validate exactly the vocabulary cronDue/cronMatch can execute.
func validateCronSchedule(expr string) error {
	expr = strings.TrimSpace(expr)
	switch expr {
	case "@hourly", "@daily", "@midnight", "@weekly", "@monthly", "@yearly", "@annually":
		return nil
	}
	if strings.HasPrefix(expr, "every ") {
		if d, err := time.ParseDuration(strings.TrimPrefix(expr, "every ")); err == nil && d > 0 {
			return nil
		}
		return fmt.Errorf("invalid interval schedule %q", expr)
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return fmt.Errorf("schedule must have five cron fields or a supported shortcut")
	}
	bounds := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 6}}
	for i, field := range fields {
		if field == "*" {
			continue
		}
		if strings.HasPrefix(field, "*/") {
			if n, err := strconv.Atoi(field[2:]); err == nil && n > 0 {
				continue
			}
			return fmt.Errorf("invalid cron step %q", field)
		}
		for _, part := range strings.Split(field, ",") {
			values := strings.Split(part, "-")
			if len(values) > 2 {
				return fmt.Errorf("invalid cron field %q", field)
			}
			previous := -1
			for _, value := range values {
				n, err := strconv.Atoi(value)
				if err != nil || n < bounds[i][0] || n > bounds[i][1] || n < previous {
					return fmt.Errorf("invalid cron field %q", field)
				}
				previous = n
			}
		}
	}
	return nil
}

// StartCronScheduler launches a single ticker that checks every job
// every minute. Due fires are persisted to _benmore_jobs first, then
// last-fire times are persisted to _benmore_cron_state so process
// restarts don't re-fire jobs that already queued in the current
// schedule window. Without persistence, every restart would re-fire
// each job whose schedule matched the current minute.
//
// SIGHUP-safe: called from both first-boot AND every
// hot reload (server.go reloadAppConfig). On reload, it closes the
// previous instance's CronStop channel before spawning a fresh
// goroutine, so a retired goroutine cannot keep ticking with its own
// stale lastFire snapshot and each job has exactly one ticker. The new
// scheduler takes over what the old one still owed (cronState.settled).
func StartCronScheduler(app *App) {
	// Cancel any prior scheduler goroutine BEFORE checking the new
	// config - even if the new cron.yaml is empty (the agent removed
	// all jobs), we still want to retire the old goroutine.
	if app != nil && app.CronStop != nil {
		select {
		case <-app.CronStop:
			// already closed (idempotent - repeated calls from buggy
			// callers don't double-close)
		default:
			close(app.CronStop)
		}
		app.CronStop = nil
	}
	if app == nil {
		return
	}
	previous := app.cronSchedule
	app.cronSchedule = nil
	if app.CronOff {
		log.Print("  cron: off for this process (--no-cron)")
		return
	}
	// Merge flow-level `trigger.cron` declarations into app.Cron.Jobs
	// so they get the same persistent lastFire treatment as cron.yaml
	// entries. Routing through app.Cron means the persistent
	// _benmore_cron_state table is the source of truth - SIGHUP can't
	// reset the schedule window.
	mergeFlowCronsIntoConfig(app)
	if app.Cron == nil || len(app.Cron.Jobs) == 0 {
		return
	}
	app.mu.RLock()
	warnCronFlowRefs(app)
	app.mu.RUnlock()
	// A missing checkpoint table must not turn scheduled work into
	// untracked work. Retry initialization on the next tick.
	if err := ensureCronStateTable(app); err != nil {
		log.Print("cron: checkpoint table unavailable; will retry before scheduling")
	}
	EnsureJobsTable(app.DB)
	state := newCronState(app)
	if state.hydrateErr != nil {
		log.Print("cron: incomplete checkpoint cache; each due job will check its durable state")
	}
	state.inherit(previous)
	app.cronSchedule = state
	cronStop := make(chan struct{})
	app.CronStop = cronStop
	appStop := app.workerStopGeneration()
	safeLoop("cron.scheduler", appStop, func() {
		t := time.NewTicker(cronTickInterval.get())
		defer t.Stop()
		// First tick: run any job that was scheduled in the last minute
		// so a deploy doesn't miss a job that should have just fired.
		// Persisted last-fire prevents this from re-firing jobs that
		// already ran in their current schedule window.
		state.tick(app, time.Now)
		for {
			select {
			case <-t.C:
				// The tick's own time is not used: it can be minutes old
				// when the previous pass waited for the database.
				state.tick(app, time.Now)
			case <-cronStop:
				// Hot reload retired this scheduler instance - a fresh
				// one is already running with the latest cron.yaml.
				return
			case <-appStop:
				// Process shutdown.
				return
			}
		}
	})
	log.Printf("  cron: %d job(s) scheduled", len(app.Cron.Jobs))
}

// cronTickInterval is how often the scheduler looks for due jobs. Schedules
// have minute resolution; a variable for tests.
var cronTickInterval = newTunableDuration(60 * time.Second)

// cronLateLimit is how late a missed occurrence may still run.
const cronLateLimit = 10 * time.Minute

// cronState is one scheduler's view of its jobs. Each occurrence (a job and
// a minute its schedule names) is in one state:
//
//	settled  at or before settled[job] or lastFire[job]: queued, not due,
//	         passed over for a later one, or given up. Terminal.
//	owed     due after that point and not queued yet, because the database
//	         refused or delayed the write.
//	future   later than now.
//
//	future -> owed     its minute begins
//	owed   -> settled  queueDueCron commits it (or a later occurrence of the
//	                   same job: several missed ones run once), a sibling
//	                   scheduler queued it, the app is paused, or
//	                   cronLateLimit passes (logged)
//
// Never twice: queueDueCron chooses the occurrence and moves the durable
// last_fire past it in one transaction, with a clock read after that
// transaction holds the writer, so neither a buffered tick nor a sibling can
// choose it again. Never lost silently: a failed write leaves settled where
// it was, so the next tick finds the occurrence again until cronLateLimit.
// Nothing extra after a start or a long stop: a job's first tick settles
// every minute before the current one, and the window never reaches further
// back than cronLateLimit. An `every` job is level-triggered on last_fire and
// owes at most one run.
type cronState struct {
	mu         sync.Mutex
	lastFire   map[string]time.Time
	settled    map[string]time.Time
	jobs       []CronJob
	hydrateErr error // non-nil if last_fire could not be read at startup
}

// inherit keeps what the scheduler this one replaces (hot reload) still owed,
// for each job whose schedule did not change.
func (s *cronState) inherit(previous *cronState) {
	if previous == nil {
		return
	}
	previous.mu.Lock()
	defer previous.mu.Unlock()
	for _, j := range s.jobs {
		for _, old := range previous.jobs {
			at, ticked := previous.settled[j.ID]
			if ticked && old.ID == j.ID && old.Schedule == j.Schedule && cronZoneName(old.Zone) == cronZoneName(j.Zone) {
				s.settled[j.ID] = at
			}
		}
	}
}

func newCronState(app *App) *cronState {
	s := &cronState{settled: map[string]time.Time{}, jobs: app.Cron.Jobs}
	// Hydrate from persisted table on startup so restart-loops can't
	// re-fire `every 15m` jobs every 5 seconds. A hydration failure is
	// recorded (not swallowed) so the caller can warn - an empty map
	// would otherwise silently weaken the same-minute dedup guard.
	s.lastFire, s.hydrateErr = readCronLastFires(app.DB)
	return s
}

// readCronLastFires reads when each job last fired. With an error the map
// holds the rows that could be read.
func readCronLastFires(db *sql.DB) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	rows, err := db.Query(`SELECT job_id, last_fire FROM _benmore_cron_state`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var bad error
	for rows.Next() {
		var id, ts string
		if err := rows.Scan(&id, &ts); err != nil {
			bad = err
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			bad = fmt.Errorf("invalid last_fire for job %q", id)
			continue
		}
		out[id] = t
	}
	if err := rows.Err(); err != nil {
		bad = err
	}
	return out, bad
}

// mergeFlowCronsIntoConfig promotes flows declared with
// `trigger.cron: …` into entries on app.Cron.Jobs so the persistent
// scheduler in StartCronScheduler picks them up alongside cron.yaml
// jobs. The synthesized job's ID is the flow name; its Schedule is
// the trigger.cron expression; its Flow field points back at the
// flow so runCron resolves steps at fire time (same path
// cron.yaml entries with `flow:` use). Idempotent - if a CronJob
// with the same ID already exists (the agent put the cron in BOTH
// flows.yaml AND cron.yaml, or this is the second call from a hot
// reload), the existing entry wins.
func mergeFlowCronsIntoConfig(app *App) {
	if app == nil {
		return
	}
	// Mutates app.Cron.Jobs (append) and reads app.Flows; both are read
	// concurrently by the job worker, so do the whole merge under app.mu
	// to avoid a data race with a hot reload.
	app.mu.Lock()
	defer app.mu.Unlock()
	if len(app.Flows) == 0 {
		return
	}
	if app.Cron == nil {
		app.Cron = &CronConfig{}
	}
	have := map[string]bool{}
	for _, j := range app.Cron.Jobs {
		have[j.ID] = true
	}
	for i := range app.Flows {
		f := &app.Flows[i]
		if f.Trigger.Type != "cron" || strings.TrimSpace(f.Trigger.Cron) == "" {
			continue
		}
		if have[f.Name] {
			continue
		}
		app.Cron.Jobs = append(app.Cron.Jobs, CronJob{
			ID:       f.Name,
			Schedule: strings.TrimSpace(f.Trigger.Cron),
			Flow:     f.Name,
			Zone:     cronZone(f.Trigger.Timezone),
		})
	}
}

// ensureCronStateTable creates _benmore_cron_state if missing.
// One row per cron job_id. The whole table is at most O(jobs) rows -
// small and fast to scan on every startup.
func ensureCronStateTable(app *App) error {
	_, err := app.DB.Exec(`
		CREATE TABLE IF NOT EXISTS _benmore_cron_state (
			job_id     TEXT PRIMARY KEY,
			last_fire  TEXT NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)
	`)
	return err
}

// persistCronFire only moves last_fire forward. Framework timestamps
// use fixed-width UTC RFC3339. A skipped write is not a recorded fire.
func persistCronFire(db jobEnqueueExecer, jobID string, t time.Time) (bool, error) {
	result, err := db.Exec(`
  INSERT INTO _benmore_cron_state (job_id,last_fire,updated_at)
  VALUES (?,?,CURRENT_TIMESTAMP)
  ON CONFLICT(job_id) DO UPDATE SET last_fire=excluded.last_fire, updated_at=CURRENT_TIMESTAMP
  WHERE excluded.last_fire > _benmore_cron_state.last_fire
 `, jobID, t.UTC().Format(time.RFC3339))
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// queueDueCron queues j's latest occurrence after `after` that has not run,
// and records it as the job's last fire, in one transaction: a failed write
// leaves neither a job with no checkpoint nor a checkpoint with no job. It
// returns the job's recorded last fire.
//
// The write waits for the database's writer, for minutes under load. The
// clock and the checkpoint are therefore both read after the writer is held:
// the occurrence is chosen as of that moment, and one that another scheduler
// fired meanwhile is not chosen again.
func queueDueCron(db *sql.DB, j CronJob, after time.Time, clock func() time.Time) (time.Time, error) {
	tx, err := db.Begin()
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback()
	// App databases use BEGIN IMMEDIATE. This takes the writer on a deferred
	// connection too; upgrading a read snapshot could fail the write.
	if _, err := tx.Exec("UPDATE _benmore_cron_state SET updated_at=updated_at WHERE job_id=?", j.ID); err != nil {
		return time.Time{}, err
	}
	var last time.Time
	var raw string
	switch err := tx.QueryRow("SELECT last_fire FROM _benmore_cron_state WHERE job_id=?", j.ID).Scan(&raw); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return time.Time{}, err
	default:
		if last, err = time.Parse(time.RFC3339, raw); err != nil {
			return time.Time{}, fmt.Errorf("invalid cron checkpoint")
		}
	}
	at, due := cronDue(j, last, after, clock())
	if !due {
		return last, nil
	}
	saved, err := persistCronFire(tx, j.ID, at)
	if err != nil {
		return time.Time{}, err
	}
	if !saved {
		return time.Time{}, fmt.Errorf("cron checkpoint was not saved")
	}
	if _, _, err := EnqueueCronJob(tx, j.ID, cronUniqueKey(j.ID, at), cronPayload(j, at), &at, cronMaxAttempts(j)); err != nil {
		return time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

func (s *cronState) tick(app *App, clock func() time.Time) {
	// A paused app fires nothing (app_pause.go) and owes nothing for the
	// pause: every minute up to now is settled. No fire is recorded, so after
	// resume an `every` job whose interval has passed fires once on the next
	// tick, and a five-field or @named schedule waits for its next matching
	// minute.
	paused := backgroundWorkPaused(app)
	now := clock()
	s.mu.Lock()
	jobs := s.jobs
	for _, j := range jobs {
		if _, ticked := s.settled[j.ID]; paused {
			s.settled[j.ID] = now.Truncate(time.Minute)
		} else if !ticked {
			s.settled[j.ID] = now.Truncate(time.Minute).Add(-time.Minute)
		}
	}
	retryInit := s.hydrateErr != nil
	s.mu.Unlock()
	if paused {
		return
	}
	if retryInit {
		if err := ensureCronStateTable(app); err != nil {
			log.Print("cron: checkpoint table unavailable; scheduling held until the next tick")
			return
		}
		s.mu.Lock()
		s.hydrateErr = nil
		s.mu.Unlock()
	}
	for _, j := range jobs {
		now := clock()
		s.mu.Lock()
		last, after := s.lastFire[j.ID], s.settled[j.ID]
		s.mu.Unlock()
		if limit := now.Add(-cronLateLimit); after.Before(limit) {
			if at, missed := cronOccurrence(j, laterTime(after, last), limit); missed {
				log.Printf("CRON [%s] missed its %s run: it could not be queued within %s", j.ID, at.UTC().Format(time.RFC3339), cronLateLimit)
			}
			after = limit
		}
		recorded := last
		if _, due := cronDue(j, last, after, now); due {
			var err error
			if recorded, err = queueDueCron(app.DB, j, after, clock); err != nil {
				log.Printf("cron: could not queue %s and record its checkpoint: %s", j.ID, jobErrorText(app, err.Error()))
				reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_enqueue", Message: jobErrorText(app, err.Error()), Handled: true, Tags: map[string]string{"cron": j.ID}})
				continue
			}
		}
		s.mu.Lock()
		s.lastFire[j.ID] = laterTime(recorded, s.lastFire[j.ID])
		s.settled[j.ID] = now.Truncate(time.Minute)
		s.mu.Unlock()
	}
}

func laterTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// cronMaxAttempts resolves a cron job's retry budget. Default is 1 -
// at-most-once, so non-idempotent schedules (external syncs, outbound
// email, billing) run exactly once and are not retried on failure. A job
// opts into at-least-once retries by setting `max_attempts: N` (N>1) in
// cron.yaml (the worker would otherwise silently retry every cron up to
// the queue default of 3, duplicating side effects for non-idempotent
// work).
func cronMaxAttempts(j CronJob) int {
	if j.MaxAttempts > 0 {
		return j.MaxAttempts
	}
	return 1
}

// cronUniqueKey is intentionally UTC-normalized (firedAt.UTC()), so the
// same wall-clock minute maps to one stable key regardless of the
// scheduler's local timezone or a DST shift, and a reload/restart within
// that minute collapses to the same key. The string omits an explicit
// `Z`; the UTC() call is what makes it timezone-stable, not a format
// marker.
func cronUniqueKey(jobID string, firedAt time.Time) string {
	return "cron:" + jobID + ":" + firedAt.UTC().Format("20060102T1504")
}

func cronPayload(j CronJob, firedAt time.Time) map[string]any {
	return map[string]any{
		"job_id":   j.ID,
		"fired_at": firedAt.UTC().Format(time.RFC3339),
		// schedule is informational only:
		// runQueuedCron/runCron always re-resolve steps from the live
		// definition (so an edited schedule or flow takes effect), never
		// from this payload field.
		"schedule": j.Schedule,
	}
}

// runQueuedCron runs a claimed cron job and returns how many rows its SQL
// wrote (flowWriteLog.rowsWritten).
func runQueuedCron(app *App, cronID string, data map[string]any) (int64, error) {
	j, ok := findCronJob(app, cronID)
	if !ok {
		// The cron definition was removed/renamed (config edit or hot
		// reload) after this row was enqueued. Treat as a terminal no-op:
		// log and complete the job rather than returning an error, which
		// would retry max_attempts times and leave a spurious `failed` row
		// for work that simply no longer exists.
		log.Printf("CRON [%s] definition not found (removed/renamed) - completing as no-op", cronID)
		reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "warning", Type: "cron_missing", Message: "cron definition not found", Handled: true, Tags: map[string]string{"cron": cronID}})
		return 0, nil
	}
	return runCron(app, j, data)
}

// findCronJob snapshots the cron definition under app.mu so a concurrent
// hot reload reassigning app.Cron (server.go reloadAppConfig) doesn't
// race the worker reading app.Cron.Jobs.
func findCronJob(app *App, cronID string) (CronJob, bool) {
	if app == nil {
		return CronJob{}, false
	}
	app.mu.RLock()
	cron := app.Cron
	app.mu.RUnlock()
	if cron == nil {
		return CronJob{}, false
	}
	for _, j := range cron.Jobs {
		if j.ID == cronID {
			return j, true
		}
	}
	return CronJob{}, false
}

// culprit names a failed run for its error group: the flow the job runs, or
// the job itself for inline steps.
func (j CronJob) culprit(step string) string {
	if j.Flow != "" {
		return flowCulprit(j.Flow, step)
	}
	return "cron " + j.ID + " / step " + step
}

func runCron(app *App, j CronJob, data map[string]any) (rows int64, err error) {
	started := time.Now()
	finishMonitor := beginCronMonitor(app, j)
	defer func() { finishMonitor(err) }()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("CRON [%s] panic: %v", j.ID, r)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "fatal", Type: "cron_panic", Message: jobErrorText(app, fmt.Sprint(r)), Mechanism: "panic", Frames: goFrames(1), Tags: map[string]string{"cron": j.ID}})
			err = fmt.Errorf("cron %s panic: %v", j.ID, r)
		}
	}()

	// Resolve the step list. If the job was authored as `flow: <name>`,
	// look up that flow at execution time so authors can edit the flow
	// without restarting the scheduler. We bypass the flow's async/HTTP
	// wrapping - the cron tick runs the step bodies directly, same as
	// if the cron entry had inlined them.
	steps := j.Steps
	// wantTx records whether the resolved flow declared `transaction: true`.
	// The HTTP and async paths run such a flow atomically; in autocommit, a
	// cron whose transactional flow failed mid-run would keep its earlier
	// statements committed, and the next tick would repeat their writes.
	// Honor the flag here, mirroring runFlowJob (jobs.go).
	wantTx := false
	var target *Flow
	if j.Flow != "" {
		// Snapshot app.Flows under app.mu so a concurrent hot reload
		// reassigning the slice (server.go reloadAppConfig) doesn't race
		// the worker resolving the flow.
		app.mu.RLock()
		flows := app.Flows
		app.mu.RUnlock()
		var found *Flow
		for i := range flows {
			if flows[i].Name == j.Flow {
				found = &flows[i]
				break
			}
		}
		if found == nil {
			log.Printf("CRON [%s] flow %q not found in flows.yaml - skipping fire", j.ID, j.Flow)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_flow_missing", Message: "cron flow not found", Handled: true, Tags: map[string]string{"cron": j.ID, "flow": j.Flow}})
			return 0, fmt.Errorf("flow not found: %s", j.Flow)
		}
		if len(found.Steps) == 0 {
			log.Printf("CRON [%s] flow %q has zero steps - skipping fire", j.ID, j.Flow)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_flow_empty", Message: "cron flow has zero steps", Handled: true, Tags: map[string]string{"cron": j.ID, "flow": j.Flow}})
			return 0, fmt.Errorf("flow %s has zero steps", j.Flow)
		}
		if found.asksStepUp() {
			log.Printf("CRON [%s] flow %q: %s - skipping fire", j.ID, j.Flow, errFlowStepUpUnattended)
			return 0, errFlowStepUpUnattended
		}
		steps = found.Steps
		wantTx = found.Transaction
		target = found
	}

	// Initialize both maps - flow steps freely assign to ctx.Params (path
	// param binding) AND ctx.Data (step outputs), and a nil Params from
	// an HTTP-less cron path panics on first assignment.
	ctxData := map[string]any{"job_id": j.ID, "fired_at": time.Now().UTC().Format(time.RFC3339)}
	for k, v := range data {
		ctxData[k] = v
	}
	ctx := &FlowContext{
		App:           app,
		Data:          ctxData,
		Params:        map[string]string{},
		Writes:        newFlowWriteLog(),
		backgroundRun: true,
		runLog:        &flowRunLog{flow: j.ID},
	}
	if target != nil {
		if err := bindQueueFlowInputs(ctx, target, data); err != nil {
			log.Printf("CRON [%s] flow %q: %s", j.ID, j.Flow, err)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_flow_inputs", Message: err.Error(), Handled: true, Tags: map[string]string{"cron": j.ID, "flow": j.Flow}})
			return 0, err
		}
	}

	// Begin a transaction when the resolved flow asked for one, so SQL steps
	// resolve ctx.Tx via flowDB and the whole run commits or rolls back
	// atomically - identical to runFlowJob's transaction handling.
	//
	// guard (txCommitGuard, defined in jobs.go) guarantees the *sql.Tx is
	// finalized exactly once on every path - success (commit), step failure
	// (rollback), AND a panic inside executeSteps. Without it, a panic would
	// unwind straight past the commit/rollback logic below to the recover()
	// deferred above (registered first, so it runs LAST), leaking the
	// *sql.Tx: its connection would not return to the pool, and under
	// SQLite WAL an unreturned write-tx holds the app's write lock until
	// restart. The guard's defer is registered here,
	// immediately after Begin() and before executeSteps, so it unwinds (and
	// rolls back) BEFORE the outer recover() defer runs.
	var guard *txCommitGuard
	if wantTx {
		tx, txErr := app.DB.BeginTx(withWriteTxLabel(context.Background(), "cron:"+j.ID), nil)
		if txErr != nil {
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_transaction", Message: jobErrorText(app, txErr.Error()), Handled: true, Tags: map[string]string{"cron": j.ID}})
			return 0, fmt.Errorf("cron %s: begin transaction: %w", j.ID, txErr)
		}
		ctx.Tx = tx
		guard = &txCommitGuard{tx: tx}
		defer guard.rollbackUnlessHandled()
	}

	// executeSteps (not a manual executeStep loop) so the cron path honors
	// step.Retry, step.OnError, and ctx.Stopped exactly like every other
	// step-running surface. ctx.Error carries the first step failure.
	executeSteps(ctx, steps)
	sealFlowTxReadAudit(ctx)

	if ctx.Tx != nil {
		if ctx.Error != nil {
			rbErr := ctx.Tx.Rollback()
			guard.MarkHandled()
			if rbErr != nil && rbErr != sql.ErrTxDone {
				log.Printf("CRON [%s] tx rollback error: %s", j.ID, rbErr)
			}
			failure := flowRunFailure(ctx, ctx.Error)
			log.Printf("CRON [%s] rolled back (step %q failed): %s", j.ID, ctx.FailedStep, failure)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_step", Message: failure.Error(), Culprit: j.culprit(ctx.FailedStep), Handled: true, Tags: map[string]string{"cron": j.ID, "step": ctx.FailedStep}})
			announceFlowWrites(ctx, false)
			return 0, failure
		}
		commitErr := ctx.Tx.Commit()
		// Whether Commit succeeded or failed, the tx is done from
		// database/sql's perspective - mark handled either way so the
		// deferred guard never double-calls Rollback/Commit.
		guard.MarkHandled()
		announceFlowWrites(ctx, commitErr == nil)
		if commitErr != nil {
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_transaction", Message: jobErrorText(app, commitErr.Error()), Handled: true, Tags: map[string]string{"cron": j.ID}})
			return 0, fmt.Errorf("cron %s: commit transaction: %w", j.ID, commitErr)
		}
		rows = ctx.Writes.rowsWritten()
		app.cronLog.finished(j.ID, time.Since(started), rows)
		return rows, nil
	}

	announceFlowWrites(ctx, false)
	// Logged, reported and returned (then stored on the job) redacted, as
	// the synchronous path logs a flow failure.
	rows = ctx.Writes.rowsWritten()
	failure := flowRunFailure(ctx, ctx.Error)
	if failure != nil {
		log.Printf("CRON [%s] step %q failed: %s", j.ID, ctx.FailedStep, failure)
		reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_step", Message: failure.Error(), Culprit: j.culprit(ctx.FailedStep), Handled: true, Tags: map[string]string{"cron": j.ID, "step": ctx.FailedStep}})
		return rows, failure
	}
	app.cronLog.finished(j.ID, time.Since(started), rows)
	return rows, nil
}

// cronRunLog writes the one journal line of a successful run. A run that
// wrote rows or took longer than cronSlowRun has its own line; the others,
// which an every-minute job makes 1,440 times a day, are counted and reported
// together at most once an hour per job. A failed run has its failure line
// (runCron), and the job list keeps every run.
type cronRunLog struct {
	mu    sync.Mutex
	quiet map[string]cronQuietRuns
}

type cronQuietRuns struct {
	runs     int
	reported time.Time
}

const (
	cronSlowRun       = 5 * time.Second
	cronQuietLogEvery = time.Hour
)

func (l *cronRunLog) finished(id string, took time.Duration, rows int64) {
	if line := l.line(id, took, rows, time.Now()); line != "" {
		log.Print(line)
	}
}

func (l *cronRunLog) line(id string, took time.Duration, rows int64, now time.Time) string {
	if rows > 0 || took > cronSlowRun {
		return fmt.Sprintf("CRON [%s] completed in %s (rows written: %d)", id, took.Round(time.Millisecond), rows)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	q := l.quiet[id]
	q.runs++
	line := ""
	if now.Sub(q.reported) >= cronQuietLogEvery {
		noun := "times"
		if q.runs == 1 {
			noun = "time"
		}
		line = fmt.Sprintf("CRON [%s] ran %d %s, no rows written", id, q.runs, noun)
		q = cronQuietRuns{reported: now}
	}
	if l.quiet == nil {
		l.quiet = map[string]cronQuietRuns{}
	}
	l.quiet[id] = q
	return line
}

// cronNamed are the shortcuts, as the five fields they stand for.
var cronNamed = map[string]string{
	"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0",
	"@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *",
}

// cronDue reports whether j has a run to queue at now and the minute that run
// is for. last is the job's last fire and after its last settled minute. An
// `every <duration>` job is due once the duration has passed since last (or
// it never ran); any other schedule is due for its latest matching minute
// that is later than both.
func cronDue(j CronJob, last, after, now time.Time) (time.Time, bool) {
	interval, ok := strings.CutPrefix(strings.TrimSpace(j.Schedule), "every ")
	if !ok {
		return cronOccurrence(j, laterTime(after, last), now)
	}
	minute := now.Truncate(time.Minute)
	dur, err := time.ParseDuration(interval)
	if err != nil || dur <= 0 {
		return time.Time{}, false
	}
	if last.IsZero() {
		return minute, true
	}
	// Never twice in one minute, whatever the interval.
	return minute, minute.After(last) && now.Sub(last) >= dur
}

// cronOccurrence is the latest minute in (after, upto] that j's five-field or
// @named schedule matches, read in the job's zone. A local time a clock change
// skips has no minute and does not run that day. A local time that a clock
// change repeats belongs to its first pass, unless the schedule runs every
// hour (`*` hours): those hours are both real.
func cronOccurrence(j CronJob, after, upto time.Time) (time.Time, bool) {
	fields, zone, ok := cronFields(j)
	if !ok {
		return time.Time{}, false
	}
	for m := upto.Truncate(time.Minute); m.After(after); m = m.Add(-time.Minute) {
		local := m.In(zone)
		if cronMatch(fields[0], local.Minute(), 0, 59) && cronMatch(fields[1], local.Hour(), 0, 23) &&
			cronMatch(fields[2], local.Day(), 1, 31) && cronMatch(fields[3], int(local.Month()), 1, 12) &&
			cronMatch(fields[4], int(local.Weekday()), 0, 6) && (fields[1] == "*" || !repeatedLocalTime(local)) {
			return m, true
		}
	}
	return time.Time{}, false
}

// cronFields is j's schedule as five fields and the zone they are read in;
// false for an interval and for text that is no schedule.
func cronFields(j CronJob) ([]string, *time.Location, bool) {
	expr := strings.TrimSpace(j.Schedule)
	if named, ok := cronNamed[expr]; ok {
		expr = named
	}
	zone := j.Zone
	if zone == nil {
		zone = time.Local
	}
	fields := strings.Fields(expr)
	return fields, zone, len(fields) == 5
}

// repeatedLocalTime reports a wall-clock time that already happened once
// before the clocks were last set back.
func repeatedLocalTime(t time.Time) bool {
	start, _ := t.ZoneBounds()
	if start.IsZero() {
		return false
	}
	_, offset := t.Zone()
	_, before := start.Add(-time.Second).Zone()
	return t.Sub(start) < time.Duration(before-offset)*time.Second
}

// cronZone is the zone a `timezone:` names, nil for none. The write gate and
// `benmore check` refuse an unknown one (cronTimezoneProblem); a deployed file
// that names one keeps the server's zone and logs it.
func cronZone(name string) *time.Location {
	if name == "" || cronTimezoneProblem(name) != "" {
		return nil
	}
	zone, _ := time.LoadLocation(name)
	return zone
}

func cronZoneName(zone *time.Location) string {
	if zone == nil {
		return ""
	}
	return zone.String()
}

// cronNextFire is the next minute j fires after now, given its last fire, or
// the zero time when it has none within five years ("0 0 30 2 *"). The
// scheduler's own cronOccurrence decides; days without a match are skipped
// whole.
func cronNextFire(j CronJob, now, lastFire time.Time) time.Time {
	t := now.Truncate(time.Minute).Add(time.Minute)
	if interval, ok := strings.CutPrefix(strings.TrimSpace(j.Schedule), "every "); ok {
		dur, err := time.ParseDuration(interval)
		if err != nil || dur <= 0 {
			return time.Time{}
		}
		due := lastFire.Add(dur)
		if lastFire.IsZero() || !due.After(t) {
			return t
		}
		if up := due.Truncate(time.Minute); up.Before(due) {
			return up.Add(time.Minute)
		}
		return due
	}
	fields, zone, ok := cronFields(j)
	if !ok {
		return time.Time{}
	}
	for end := t.AddDate(5, 0, 0); t.Before(end); {
		local := t.In(zone)
		if !cronMatch(fields[2], local.Day(), 1, 31) || !cronMatch(fields[3], int(local.Month()), 1, 12) || !cronMatch(fields[4], int(local.Weekday()), 0, 6) {
			y, m, d := local.Date()
			// Midnight may not exist on the day the clocks go forward.
			t = laterTime(time.Date(y, m, d+1, 0, 0, 0, 0, zone), t.Add(time.Minute))
			continue
		}
		if at, fires := cronOccurrence(j, t.Add(-time.Minute), t); fires {
			return at
		}
		t = t.Add(time.Minute)
	}
	return time.Time{}
}

// cronMatch handles a single field - "*", "*/N", "N", "N,M", "N-M".
// Good enough for ~all practical schedules; not a full cron spec.
func cronMatch(field string, val, min, max int) bool {
	if field == "*" {
		return true
	}
	// */N
	if strings.HasPrefix(field, "*/") {
		n, err := strconv.Atoi(field[2:])
		if err != nil || n == 0 {
			return false
		}
		return (val-min)%n == 0
	}
	// Comma list
	for _, part := range strings.Split(field, ",") {
		// Range a-b
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			a, e1 := strconv.Atoi(ab[0])
			b, e2 := strconv.Atoi(ab[1])
			if e1 == nil && e2 == nil && val >= a && val <= b {
				return true
			}
			continue
		}
		// Literal
		n, err := strconv.Atoi(part)
		if err == nil && n == val {
			return true
		}
	}
	return false
}
