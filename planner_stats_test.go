//go:build !cli

package main

import (
	"context"
	"strings"
	"testing"
)

func TestPlannerStatsPickTheAppIndex(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	for _, ddl := range []string{
		`CREATE TABLE answers (id INTEGER PRIMARY KEY, company_id INTEGER, submission_id INTEGER, body TEXT)`,
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000) INSERT INTO answers SELECT i, i % 4, i / 5, 'b' FROM n`,
		`CREATE INDEX app_answers_submission ON answers (submission_id)`,
		`CREATE INDEX idx_bm_answers_company_id ON answers (company_id)`,
	} {
		mustExec(t, app.DB, ddl)
	}
	plan := func() string {
		var id, parent, unused int
		var detail string
		if err := app.DB.QueryRow(`EXPLAIN QUERY PLAN SELECT id FROM answers WHERE company_id = 1 AND submission_id = 77`).Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		return detail
	}
	if before := plan(); !strings.Contains(before, "idx_bm_answers_company_id") {
		t.Skipf("SQLite picks the right index with no statistics: %s", before)
	}
	conn, err := app.DB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A writer that holds the lock is not waited for, and that is not an error
	// to log.
	logged := captureWriteLockLog(t)
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	if err := refreshPlannerStats(app.DB); !isDatabaseBusyError(err) {
		t.Errorf("with the write lock held: %v, want a busy error", err)
	}
	if strings.Contains(logged.String(), "database is locked") {
		t.Errorf("giving way was logged as a failure: %s", logged)
	}
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := refreshPlannerStats(app.DB); err != nil {
		t.Fatal(err)
	}
	if after := plan(); !strings.Contains(after, "app_answers_submission") {
		t.Errorf("plan with statistics: %s", after)
	}
	var wait int
	if err := app.DB.QueryRow("PRAGMA busy_timeout").Scan(&wait); err != nil || wait == 0 {
		t.Errorf("busy_timeout = %d (%v): the pool kept a connection that does not wait", wait, err)
	}
}
