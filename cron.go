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
//      sync_carriers:
//        schedule: "every 15m"
//        flow: sync_all         # reference a flow by name from flows.yaml
//
// Each job does exactly one of: `flow:` (a flow by name), `sql:` (one
// statement, shorthand for a one-step `run:`), or an inline step list
// (`run:`, or its alias `steps:`). Both shapes take the same keys; the
// jobs list adds `id:`. (`sql:` used to work in the map shape only: in a
// jobs list it was dropped and the job was refused as having no action.)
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
	// at-most-once, matching the pre-durable-queue behavior where a cron
	// fire ran once and was never retried. Authors opt into at-least-once
	// retries by setting `max_attempts: N` (N>1) in cron.yaml. This keeps
	// non-idempotent schedules (carrier syncs, outbound email, billing)
	// safe by default while letting idempotent work request retries
	// (review finding #2).
	MaxAttempts int
	Monitor     *CronMonitor
}

// CronConfig holds an app's parsed cron.yaml. Stored on App so the
// scheduler can iterate without re-parsing on every tick.
type CronConfig struct {
	Jobs []CronJob
}

// cronJobYAML mirrors the YAML shape; converted to CronJob via
// convertSteps (already used by flows).
//
// Both `run:` and `steps:` are accepted as the step list to match the
// GitHub Actions vocabulary the agent already knows from flows.yaml.
// Originally cron.yaml only supported `run:`; that inconsistency with
// flows.yaml (`steps:`) routinely tripped agents writing both files.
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
			jobs = append(jobs, cronJobYAML{ID: name, Schedule: entry.Schedule, Run: entry.Run, Steps: entry.Steps, Flow: entry.Flow, SQL: entry.SQL, MaxAttempts: entry.MaxAttempts, Monitor: entry.Monitor})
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
		out.Jobs = append(out.Jobs, CronJob{ID: j.ID, Schedule: j.Schedule, Steps: converted, Flow: j.Flow, MaxAttempts: j.MaxAttempts, Monitor: j.Monitor.enabled()})
	}
	return out, nil
}

// Validate exactly the vocabulary cronShouldFire/cronMatch can execute.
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
// schedule window. Before persistence, restart loops would re-fire
// every job whose schedule matched the current minute, on EVERY restart
// - during a write-burst that meant the same `every 15m` sync ran every
// 5 seconds, hammering upstream APIs.
//
// SIGHUP-safe (v2.7.40 fix): called from both first-boot AND every
// hot reload (server.go reloadAppConfig). On reload, it closes the
// previous instance's CronStop channel before spawning a fresh
// goroutine. Pre-fix, the prior goroutine listened only on app.Stop
// (process exit) and kept ticking with its own stale lastFire
// snapshot - so a flurry of edits left N tickers all racing to
// re-fire `every 15m` jobs every minute. The visible symptom was
// "cron jobs reset / re-fire on every edit."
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
	// Merge flow-level `trigger.cron` declarations into app.Cron.Jobs
	// so they get the same persistent lastFire treatment as cron.yaml
	// entries. v2.7.41 fix: pre-fix, trigger.cron flows ran via a
	// legacy `for { time.Sleep(interval); ... }` goroutine spawned
	// from RegisterFlows on every hot reload - each SIGHUP started a
	// FRESH 15m sleep from now, so the agent-visible symptom was
	// "every time I edit a file, the cron timer resets" (the
	// most-recent goroutine was the one the agent was watching, and
	// it always started counting from the edit). Routing through
	// app.Cron means the persistent _benmore_cron_state table is the
	// source of truth - SIGHUP can't reset the schedule window.
	mergeFlowCronsIntoConfig(app)
	if app.Cron == nil || len(app.Cron.Jobs) == 0 {
		return
	}
	app.mu.RLock()
	warnCronFlowRefs(app)
	app.mu.RUnlock()
	// Ensure the persistence table exists. Best-effort - if it fails
	// (read-only DB, weird perms) we fall back to in-memory and just
	// lose the restart-survival guarantee. Cron still fires.
	if err := ensureCronStateTable(app); err != nil {
		log.Printf("cron: state table init failed (%s) - falling back to in-memory last-fire", err)
	}
	EnsureJobsTable(app.DB)
	state := newCronState(app)
	// Surface a hydration failure loudly. last_fire is the authoritative
	// same-minute dedup guard (review finding #1): if we could not read
	// _benmore_cron_state, an empty in-memory map can let a just-completed
	// schedule minute re-fire after a restart. We do not hard-fail (cron
	// still ticks), and the durable unique_key dedup (which now also
	// matches completed rows) remains as the backstop.
	if state.hydrateErr != nil {
		log.Printf("cron: WARN last_fire hydration failed (%s) - relying on durable unique_key dedup to prevent same-minute double fires", state.hydrateErr)
	}
	cronStop := make(chan struct{})
	app.CronStop = cronStop
	appStop := app.workerStopGeneration()
	safeGo("cron.scheduler", func() {
		t := time.NewTicker(cronTickInterval.get())
		defer t.Stop()
		// First tick: run any job that was scheduled in the last minute
		// so a deploy doesn't miss a job that should have just fired.
		// Persisted last-fire prevents this from re-firing jobs that
		// already ran in their current schedule window - covered by
		// cronShouldFire's lastFire arg below.
		state.tick(app, time.Now())
		for {
			select {
			case now := <-t.C:
				state.tick(app, now)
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

type cronState struct {
	mu         sync.Mutex
	lastFire   map[string]time.Time
	jobs       []CronJob
	app        *App
	hydrateErr error // non-nil if last_fire could not be read at startup
}

func newCronState(app *App) *cronState {
	s := &cronState{
		lastFire: map[string]time.Time{},
		jobs:     app.Cron.Jobs,
		app:      app,
	}
	// Hydrate from persisted table on startup so restart-loops can't
	// re-fire `every 15m` jobs every 5 seconds. A hydration failure is
	// recorded (not swallowed) so the caller can warn - an empty map
	// would otherwise silently weaken the same-minute dedup guard.
	rows, err := app.DB.Query(`SELECT job_id, last_fire FROM _benmore_cron_state`)
	if err != nil {
		s.hydrateErr = err
		return s
	}
	defer rows.Close()
	for rows.Next() {
		var id, ts string
		if rows.Scan(&id, &ts) == nil {
			if t, perr := time.Parse(time.RFC3339, ts); perr == nil {
				s.lastFire[id] = t
			}
		}
	}
	if err := rows.Err(); err != nil {
		s.hydrateErr = err
	}
	return s
}

// mergeFlowCronsIntoConfig promotes flows declared with
// `trigger.cron: …` into entries on app.Cron.Jobs so the persistent
// scheduler in StartCronScheduler picks them up alongside cron.yaml
// jobs. The synthesized job's ID is the flow name; its Schedule is
// the trigger.cron expression; its Flow field points back at the
// flow so runCronJob resolves steps at fire time (same path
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
	// to avoid a data race with a hot reload (review finding #4).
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

// persistCronFire upserts the last_fire time for a job. Best-effort:
// failure here just means a future restart might re-fire the job, not
// a runtime crash. Logged but not returned. It only moves last_fire
// forward: a cluster sibling whose clock runs behind would otherwise write
// an older fire over a newer one and re-fire an `every` job early.
// (RFC3339 UTC text is fixed-width, so the text comparison is a time one.)
func persistCronFire(app *App, jobID string, t time.Time) {
	if app == nil || app.DB == nil {
		return
	}
	_, err := app.DB.Exec(`
		INSERT INTO _benmore_cron_state (job_id, last_fire, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(job_id) DO UPDATE SET last_fire = excluded.last_fire, updated_at = CURRENT_TIMESTAMP
		WHERE excluded.last_fire > _benmore_cron_state.last_fire
	`, jobID, t.UTC().Format(time.RFC3339))
	if err != nil {
		log.Printf("cron: persist last_fire for %s failed: %s", jobID, err)
	}
}

func (s *cronState) tick(app *App, now time.Time) {
	// A paused hosted app fires nothing (app_pause.go). No fire is recorded,
	// so after resume an `every` job whose interval has passed fires once on
	// the next tick, and a five-field or @named schedule waits for its next
	// matching minute; a schedule missed while paused is not made up.
	if backgroundWorkPaused(app) {
		return
	}
	s.mu.Lock()
	jobs := s.jobs
	s.mu.Unlock()
	for _, j := range jobs {
		s.mu.Lock()
		last := s.lastFire[j.ID]
		s.mu.Unlock()
		// Another scheduler on the same database (a BENMORE_CLUSTER
		// sibling) may have fired since this one hydrated. The minute-
		// scoped unique key only collapses fires in the SAME minute, so an
		// `every 15m` job fired by one process at 12:00:59 was fired again
		// by the other at 12:01:05 from its stale in-memory last_fire.
		if persisted, ok := s.persistedLastFire(j.ID); ok && persisted.After(last) {
			last = persisted
			s.mu.Lock()
			s.lastFire[j.ID] = persisted
			s.mu.Unlock()
		}
		if !cronShouldFire(j.Schedule, now, last) {
			continue
		}
		stamp := now.Truncate(time.Minute)
		if _, _, err := EnqueueCronJob(app.DB, j.ID, cronUniqueKey(j.ID, stamp), cronPayload(j, stamp), &stamp, cronMaxAttempts(j)); err != nil {
			log.Printf("cron: enqueue %s failed: %s", j.ID, err)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_enqueue", Message: jobErrorText(app, err.Error()), Handled: true, Tags: map[string]string{"cron": j.ID}})
			continue
		}
		// Persist AFTER the queue row exists. If the process dies after
		// this point, the job worker lease/retry path owns execution; if
		// it dies before this point, the stable unique key de-dupes a
		// repeated enqueue for the same schedule minute.
		persistCronFire(app, j.ID, stamp)
		s.mu.Lock()
		s.lastFire[j.ID] = stamp
		s.mu.Unlock()
	}
}

// persistedLastFire reads a job's durable last fire time.
func (s *cronState) persistedLastFire(jobID string) (time.Time, bool) {
	if s.app == nil || s.app.DB == nil {
		return time.Time{}, false
	}
	var ts string
	if err := s.app.DB.QueryRow(`SELECT last_fire FROM _benmore_cron_state WHERE job_id = ?`, jobID).Scan(&ts); err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, ts)
	return t, err == nil
}

// cronMaxAttempts resolves a cron job's retry budget. Default is 1 -
// at-most-once, preserving the pre-durable-queue semantics where
// non-idempotent schedules (carrier syncs, outbound email, billing) ran
// exactly once and were never retried on failure. A job opts into
// at-least-once retries by setting `max_attempts: N` (N>1) in cron.yaml
// (review finding #2: routing onto the worker would otherwise silently
// retry every cron up to the queue default of 3, duplicating side
// effects for non-idempotent work).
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
// marker (review finding #7).
func cronUniqueKey(jobID string, firedAt time.Time) string {
	return "cron:" + jobID + ":" + firedAt.UTC().Format("20060102T1504")
}

func cronPayload(j CronJob, firedAt time.Time) map[string]any {
	return map[string]any{
		"job_id":   j.ID,
		"fired_at": firedAt.UTC().Format(time.RFC3339),
		// schedule is informational only (review finding #6):
		// executeCronJob/runCronJob always re-resolve steps from the live
		// definition (so an edited schedule or flow takes effect), never
		// from this payload field.
		"schedule": j.Schedule,
	}
}

func executeCronJob(app *App, cronID string, data map[string]any) error {
	j, ok := findCronJob(app, cronID)
	if !ok {
		// The cron definition was removed/renamed (config edit or hot
		// reload) after this row was enqueued. Treat as a terminal no-op:
		// log and complete the job rather than returning an error, which
		// would retry max_attempts times and leave a spurious `failed` row
		// for work that simply no longer exists - mirroring the original
		// goroutine path's log-and-skip intent (review finding #3).
		log.Printf("CRON [%s] definition not found (removed/renamed) - completing as no-op", cronID)
		reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "warning", Type: "cron_missing", Message: "cron definition not found", Handled: true, Tags: map[string]string{"cron": cronID}})
		return nil
	}
	return runCronJob(app, j, data)
}

// findCronJob snapshots the cron definition under app.mu so a concurrent
// hot reload reassigning app.Cron (server.go reloadAppConfig) doesn't
// race the worker reading app.Cron.Jobs (review finding #4).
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

func runCronJob(app *App, j CronJob, data map[string]any) (err error) {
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
	// The cron path previously ran the step loop in autocommit regardless
	// (review finding #2): apply_facts is a `flow: apply_facts` cron whose
	// flow is transactional, so on the HTTP/async paths its ~30 statements
	// are atomic - but the cron applier (the primary steady-state path) ran
	// them one-by-one, so a mid-run failure left add_tickets/add_deliverables
	// /announce_* committed with facts unapplied, and the next tick re-posted
	// the same client-visible rows. Honor the flag here, mirroring
	// executeFlowJob (jobs.go).
	wantTx := false
	if j.Flow != "" {
		// Snapshot app.Flows under app.mu so a concurrent hot reload
		// reassigning the slice (server.go reloadAppConfig) doesn't race
		// the worker resolving the flow (review finding #4).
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
			return fmt.Errorf("flow not found: %s", j.Flow)
		}
		if len(found.Steps) == 0 {
			log.Printf("CRON [%s] flow %q has zero steps - skipping fire", j.ID, j.Flow)
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_flow_empty", Message: "cron flow has zero steps", Handled: true, Tags: map[string]string{"cron": j.ID, "flow": j.Flow}})
			return fmt.Errorf("flow %s has zero steps", j.Flow)
		}
		steps = found.Steps
		wantTx = found.Transaction
	}

	log.Printf("CRON [%s] firing (steps=%d, flow=%q, tx=%v)", j.ID, len(steps), j.Flow, wantTx)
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
	}

	// Begin a transaction when the resolved flow asked for one, so SQL steps
	// resolve ctx.Tx via flowDB and the whole run commits or rolls back
	// atomically - identical to executeFlowJob's transaction handling.
	//
	// guard (txCommitGuard, defined in jobs.go) guarantees the *sql.Tx is
	// finalized exactly once on every path - success (commit), step failure
	// (rollback), AND a panic inside executeSteps. Pre-fix, a panic unwound
	// straight past the commit/rollback logic below to the recover()
	// deferred above (registered first, so it runs LAST), leaking the
	// *sql.Tx: its connection was never returned to the pool, and under
	// SQLite WAL an unreturned write-tx holds the app's write lock until
	// restart (review finding). The guard's defer is registered here,
	// immediately after Begin() and before executeSteps, so it unwinds (and
	// rolls back) BEFORE the outer recover() defer runs.
	var guard *txCommitGuard
	if wantTx {
		tx, txErr := app.DB.BeginTx(withWriteTxLabel(context.Background(), "cron:"+j.ID), nil)
		if txErr != nil {
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_transaction", Message: jobErrorText(app, txErr.Error()), Handled: true, Tags: map[string]string{"cron": j.ID}})
			return fmt.Errorf("cron %s: begin transaction: %w", j.ID, txErr)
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
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_step", Message: failure.Error(), Handled: true, Tags: map[string]string{"cron": j.ID, "step": ctx.FailedStep}})
			announceFlowWrites(ctx, false)
			return failure
		}
		commitErr := ctx.Tx.Commit()
		// Whether Commit succeeded or failed, the tx is done from
		// database/sql's perspective - mark handled either way so the
		// deferred guard never double-calls Rollback/Commit.
		guard.MarkHandled()
		announceFlowWrites(ctx, commitErr == nil)
		if commitErr != nil {
			reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_transaction", Message: jobErrorText(app, commitErr.Error()), Handled: true, Tags: map[string]string{"cron": j.ID}})
			return fmt.Errorf("cron %s: commit transaction: %w", j.ID, commitErr)
		}
		return nil
	}

	announceFlowWrites(ctx, false)
	// Logged, reported and returned (then stored on the job) redacted, as
	// the synchronous path logs a flow failure.
	failure := flowRunFailure(ctx, ctx.Error)
	if failure != nil {
		log.Printf("CRON [%s] step %q failed: %s", j.ID, ctx.FailedStep, failure)
		reportError(app, errorEvent{Source: "server", Kind: "cron", Level: "error", Type: "cron_step", Message: failure.Error(), Handled: true, Tags: map[string]string{"cron": j.ID, "step": ctx.FailedStep}})
	}
	return failure
}

// cronShouldFire evaluates the schedule expression against `now`.
// Supports:
//   - "@hourly", "@daily", "@weekly", "@monthly", "@yearly"
//   - "every Nm" / "every Nh" (Go time.ParseDuration) - fixed interval since
//     framework start; uses lastFire to decide
//   - Standard 5-field cron: "min hour day month weekday" with
//     "*", "*/N", lists, and ranges
func cronShouldFire(expr string, now, lastFire time.Time) bool {
	expr = strings.TrimSpace(expr)
	// Don't fire twice in the same minute (including :55..:59 after a
	// minute-truncated persisted lastFire).
	if !lastFire.IsZero() && (now.Sub(lastFire) < 55*time.Second || now.UTC().Truncate(time.Minute).Equal(lastFire.UTC().Truncate(time.Minute))) {
		return false
	}

	// Named shortcuts
	switch expr {
	case "@hourly":
		return now.Minute() == 0
	case "@daily", "@midnight":
		return now.Hour() == 0 && now.Minute() == 0
	case "@weekly":
		return now.Weekday() == time.Sunday && now.Hour() == 0 && now.Minute() == 0
	case "@monthly":
		return now.Day() == 1 && now.Hour() == 0 && now.Minute() == 0
	case "@yearly", "@annually":
		return now.Month() == time.January && now.Day() == 1 && now.Hour() == 0 && now.Minute() == 0
	}

	// "every Nm" / "every 2h" / etc.
	if strings.HasPrefix(expr, "every ") {
		dur, err := time.ParseDuration(strings.TrimPrefix(expr, "every "))
		if err == nil && dur > 0 {
			if lastFire.IsZero() {
				return true
			}
			return now.Sub(lastFire) >= dur
		}
	}

	// 5-field cron: min hour day month weekday
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return false
	}
	if !cronMatch(fields[0], now.Minute(), 0, 59) {
		return false
	}
	if !cronMatch(fields[1], now.Hour(), 0, 23) {
		return false
	}
	if !cronMatch(fields[2], now.Day(), 1, 31) {
		return false
	}
	if !cronMatch(fields[3], int(now.Month()), 1, 12) {
		return false
	}
	if !cronMatch(fields[4], int(now.Weekday()), 0, 6) {
		return false
	}
	return true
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
	_ = fmt.Sprint // silence unused import in some builds
	return false
}
