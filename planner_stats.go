//go:build !cli

package main

// Statistics for SQLite's query planner.
//
// Without statistics SQLite takes every index column to be equally selective.
// A list filtered on the tenant and on a more precise column then goes through
// the framework's tenant index (scoping_indexes.go) and reads every row of the
// tenant, although the app's own index finds the few rows at once. On 1.3
// million rows in two tables such a query took 22 ms and 0.3 ms with
// statistics, and collecting them took 16 ms: `analysis_limit` bounds the rows
// read per index, so the time grows with the number of indexes and not with
// the number of rows.
//
// PRAGMA optimize writes sqlite_stat1, row counts per index and no values. It
// runs in the background a while after the start and once a day, never while a
// request waits for it, and takes the write lock only if nobody holds it: a
// restore, an import or a transaction that does makes it wait for the next
// look.

import (
	"context"
	"database/sql"
	"log"
	"time"
)

const (
	plannerStatsFirst = time.Minute
	plannerStatsRetry = 10 * time.Minute // after a look that found the lock held
	plannerStatsEvery = 24 * time.Hour
	plannerStatsLimit = 30 * time.Second
)

// StartPlannerStatsWorker keeps the planner's statistics of app's database.
func StartPlannerStatsWorker(app *App) {
	if app == nil || app.DB == nil {
		return
	}
	app.startLoop("planner.stats", func(stop <-chan struct{}) {
		timer := time.NewTimer(plannerStatsFirst)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
			}
			next := plannerStatsRetry
			if !backgroundWorkPaused(app) {
				err := refreshPlannerStats(app.DB)
				switch {
				case err == nil:
					next = plannerStatsEvery
				case !isDatabaseBusyError(err):
					log.Printf("planner statistics: %v", err)
					next = plannerStatsEvery
				}
			}
			timer.Reset(next)
		}
	})
}

// refreshPlannerStats collects the statistics that are missing or that a table
// has outgrown (0x02 analyze where useful, 0x10000 look at every table). It
// answers a busy error at once when another connection holds the write lock.
func refreshPlannerStats(db *sql.DB) error {
	ctx, cancel := context.WithTimeout(withExpectedBusy(context.Background()), plannerStatsLimit)
	defer cancel()
	conn, release, err := noWaitConn(ctx, db)
	if err != nil {
		return err
	}
	defer release()
	if _, err := conn.ExecContext(ctx, "PRAGMA analysis_limit=400"); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "PRAGMA optimize=0x10002")
	return err
}
