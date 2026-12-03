//go:build !cli

package main

// A paused hosted app does no work of its own.
//
// Pausing an app (app_disable.go, platform edition) makes the router answer
// its visitors with the paused page. The app's process keeps running, so
// without this file its cron schedules, queued jobs, scheduled tasks and
// timers kept firing: a paused app went on sending email, calling webhooks
// and running payment flows.
//
// The app process has no platform database. The router writes
// BENMORE_APP_PAUSED=1 into the instance's environment file (.benmore/env,
// platform_env_materialize.go) while the app is paused, and leaves the key
// out otherwise. The key is platform-reserved (tenantReservedEnvKey): an app
// cannot store it, and a stored value never reaches the file.
//
// The process reads that one key from the file while it runs, not from its
// process environment. systemd reads the file once, when the unit starts, so
// a value read from the process environment would need a restart of both
// instances for every pause and resume; a restart kills the job in progress
// (which recovery then fails), cannot happen while another operation holds
// the app, and does not come back when the pushed source is broken, which
// is one reason to pause an app. Read live, a pause takes effect within
// appPauseRecheck with no restart, the job in progress finishes, and resume
// is as quick.
//
// Only a hosted app process honors the key (hostedTenantProcess). `benmore
// serve` and `benmore host` on someone's own machine never pause.
//
// What stops is decided at each loop, by asking backgroundWorkPaused before
// a unit of work: the cron scheduler, the job worker (hooks, webhook
// subscriptions, event and async flows, cron runs), scheduled tasks,
// workflow timeouts, the retention sweep and web push delivery. Nothing
// queued is dropped or failed: a pending job stays pending and runs after
// resume. Bookkeeping on framework tables (aggregate refresh included: it
// writes only its own cache table and has no outside effect) and the
// platform's safety work (backups, WAL shipping, the database file watch,
// session/lock/role-expiry cleanup, audit shipping, log flushes) keep
// running.

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// appPausedEnvKey is the key the router materializes while an app is paused.
const appPausedEnvKey = "BENMORE_APP_PAUSED"

// tunableDuration is an interval that tests shorten. It is atomic because a
// loop of an app a test has already shut down (the cron scheduler is not
// waited for) may still read it when that test restores the value or the
// next test sets its own; the race detector reports exactly that. Nothing
// outside tests writes one.
type tunableDuration struct{ ns atomic.Int64 }

func newTunableDuration(d time.Duration) *tunableDuration {
	t := &tunableDuration{}
	t.ns.Store(int64(d))
	return t
}

func (t *tunableDuration) get() time.Duration { return time.Duration(t.ns.Load()) }

// set changes the interval and returns the call that puts the old one back.
func (t *tunableDuration) set(d time.Duration) func() {
	old := t.ns.Swap(int64(d))
	return func() { t.ns.Store(old) }
}

// appPauseRecheck is how long one reading of the environment file is used
// before the next loop that asks reads it again.
var appPauseRecheck = newTunableDuration(2 * time.Second)

// appPauseIdleWait is how long a paused loop without a ticker of its own
// waits before it asks again.
var appPauseIdleWait = newTunableDuration(time.Second)

// appPauseFileLimit bounds the environment file read for the pause key.
const appPauseFileLimit = 4 << 20

// appPauseState caches one app's reading of the pause key.
type appPauseState struct {
	mu        sync.Mutex
	checkedAt time.Time
	paused    bool
	readErr   string // the last read failure logged
}

// backgroundWorkPaused reports that the platform paused this app, so its
// process must not start work of its own. False outside a hosted app
// process.
func backgroundWorkPaused(app *App) bool {
	if app == nil || app.Dir == "" || !hostedTenantProcess() {
		return false
	}
	return app.pause.read(app.Dir, false)
}

// backgroundWorkPausedNow is backgroundWorkPaused on a fresh reading of the
// file. /health uses it, so the router can confirm a pause or a resume
// right after it wrote the file.
func backgroundWorkPausedNow(app *App) bool {
	if app == nil || app.Dir == "" || !hostedTenantProcess() {
		return false
	}
	return app.pause.read(app.Dir, true)
}

func (s *appPauseState) read(dir string, fresh bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !fresh && !s.checkedAt.IsZero() && now.Sub(s.checkedAt) < appPauseRecheck.get() {
		return s.paused
	}
	s.checkedAt = now
	paused, err := readAppPauseKey(dir)
	if err != nil {
		// Keep the last answer: an unreadable file must neither resume a
		// paused app nor pause a running one.
		if msg := err.Error(); msg != s.readErr {
			s.readErr = msg
			log.Printf("pause: the environment file could not be read (%s); background work stays %s", msg, pauseWord(s.paused))
		}
		return s.paused
	}
	s.readErr = ""
	if paused != s.paused {
		s.paused = paused
		if paused {
			log.Printf("pause: the platform paused this app; cron, queued jobs, scheduled tasks and timers wait until it is resumed")
		} else {
			log.Printf("pause: the platform resumed this app; background work continues")
		}
	}
	return s.paused
}

func pauseWord(paused bool) string {
	if paused {
		return "paused"
	}
	return "running"
}

// readAppPauseKey reads the pause key from dir's environment file. No file
// means not paused: the router has not materialized this instance.
//
// The file is read every time. An earlier version answered from the last
// reading when the file looked the same (same inode, size and modification
// time), and that was wrong: a file replaced within one clock tick can reuse
// the inode and keep the size, so a changed value went unseen. The file is a
// few kilobytes and one reading serves every loop for appPauseRecheck.
func readAppPauseKey(dir string) (bool, error) {
	path := filepath.Join(dir, ".benmore", "env")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("not a regular file")
	}
	if info.Size() > appPauseFileLimit {
		return false, fmt.Errorf("larger than %d bytes", appPauseFileLimit)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	vars, err := parseAppEnvironmentFile(string(data))
	if err != nil {
		return false, err
	}
	return vars[appPausedEnvKey] == "1", nil
}

// waitWhilePaused is the wait of a paused loop that has no ticker of its
// own. It reports false when stop closed.
func waitWhilePaused(stop <-chan struct{}) bool {
	timer := time.NewTimer(appPauseIdleWait.get())
	defer timer.Stop()
	select {
	case <-stop:
		return false
	case <-timer.C:
		return true
	}
}
