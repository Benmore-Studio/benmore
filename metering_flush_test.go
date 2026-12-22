//go:build !cli

package main

import "testing"

// A flush that cannot write keeps its counts for the next one.
func TestUsageFlushKeepsWhatItCouldNotWrite(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	EnsureUsageTable(app.DB)
	app.usage = &usageBuffer{pending: map[usageKey]int64{}, db: app.DB}
	IncrementN(app, "user:1", "exports", 3)
	mustExec(t, app.DB, `CREATE TRIGGER fail_usage BEFORE INSERT ON _benmore_usage BEGIN SELECT RAISE(ABORT, 'disk fault'); END`)
	FlushUsage(app)
	IncrementN(app, "user:1", "exports", 2)
	mustExec(t, app.DB, `DROP TRIGGER fail_usage`)
	FlushUsage(app)
	FlushUsage(app)
	var n int
	if err := app.DB.QueryRow(`SELECT count FROM _benmore_usage WHERE scope = 'user:1' AND metric = 'exports'`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("counted %d, want 5 (%v)", n, err)
	}
}
