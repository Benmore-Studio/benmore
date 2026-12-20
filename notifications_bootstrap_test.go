//go:build !cli

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise a fresh schema, a seed and a cleanup referencing framework tables.
const notificationSubscribersMigration = `-- Migration: create_subscribers
-- UP --
CREATE TABLE subscribers (user_id INTEGER PRIMARY KEY, subscribed INTEGER NOT NULL);
-- DOWN --
DROP TABLE subscribers;
`

const notificationCleanupMigration = `-- Migration: remove_unwanted_digests
-- UP --
DELETE FROM _benmore_notifications
 WHERE type = 'digest' AND NOT EXISTS (
    SELECT 1 FROM subscribers s
     WHERE s.user_id = _benmore_notifications.user_id AND s.subscribed = 1
 );
-- DOWN --
SELECT 1;
`

const notificationSeedMigration = `-- Migration: notification_bootstrap_test_seed
-- UP --
INSERT INTO subscribers(user_id, subscribed) VALUES (101, 1), (202, 0);
INSERT INTO _benmore_notifications(user_id,title,type) VALUES
  (101, 'active subscriber', 'digest'),
  (202, 'inactive subscriber', 'digest'),
  (303, 'ordinary user', 'digest'),
  (303, 'unrelated notification', 'info');
-- DOWN --
SELECT 1;
`

func writeNotificationBootstrapMigrations(t *testing.T, dir string) {
	t.Helper()
	writeTestFile(t, dir, "migrations/0001_create_subscribers.sql", notificationSubscribersMigration)
	writeTestFile(t, dir, "migrations/0002_seed.sql", notificationSeedMigration)
	writeTestFile(t, dir, "migrations/0003_filter_digests.sql", notificationCleanupMigration)
}

func assertNotificationBootstrapRows(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, tc := range []struct {
		title string
		want  int
	}{
		{"active subscriber", 1},
		{"inactive subscriber", 0},
		{"ordinary user", 0},
		{"unrelated notification", 1},
	} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM _benmore_notifications WHERE title=?`, tc.title).Scan(&count); err != nil || count != tc.want {
			t.Fatalf("notification %q count=%d err=%v, want %d", tc.title, count, err, tc.want)
		}
	}
}

func TestLoadAppBootstrapsNotificationsBeforeUserMigrations(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "data.db")
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("fixture must start without data.db, stat err=%v", err)
	}
	writeNotificationBootstrapMigrations(t, dir)

	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("fresh load with notification cleanup migration: %v", err)
	}
	assertNotificationBootstrapRows(t, app.DB)
	app.Shutdown()

	app, err = loadApp(dir)
	if err != nil {
		t.Fatalf("repeated load was not idempotent: %v", err)
	}
	defer app.Shutdown()
	assertNotificationBootstrapRows(t, app.DB)
	for _, name := range []string{
		"0001_create_subscribers.sql",
		"0002_seed.sql",
		"0003_filter_digests.sql",
	} {
		var applied int
		if err := app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_migrations WHERE name=?`, name).Scan(&applied); err != nil || applied != 1 {
			t.Fatalf("migration %s ledger count=%d err=%v, want 1", name, applied, err)
		}
	}
}

func TestReloadBootstrapsNotificationsBeforeUserMigrations(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	if _, err := app.DB.Exec(`DROP TABLE IF EXISTS _benmore_notifications`); err != nil {
		t.Fatal(err)
	}
	writeNotificationBootstrapMigrations(t, app.Dir)

	if err := reloadAppConfig(app); err != nil {
		t.Fatalf("reload with notification cleanup migration: %v", err)
	}
	assertNotificationBootstrapRows(t, app.DB)
}

func TestNotificationBootstrapDoesNotHideUnrelatedMigrationFailure(t *testing.T) {
	dir := t.TempDir()
	// On a database that already holds the app's tables: one that is new in
	// the load skips a statement that only names a table the schema lacks
	// (migrate_new_database.go).
	writeTestFile(t, dir, "schema.sql", "CREATE TABLE notes (id INTEGER PRIMARY KEY);")
	first, err := loadApp(dir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if _, err := first.DB.Exec(`DROP TABLE IF EXISTS _benmore_notifications`); err != nil {
		t.Fatal(err)
	}
	first.Shutdown()
	writeTestFile(t, dir, "migrations/0999_missing_dependency.sql", `-- UP --
DELETE FROM unrelated_missing_table;
-- DOWN --
SELECT 1;
`)
	if app, err := loadApp(dir); err == nil {
		app.Shutdown()
		t.Fatal("migration against an unrelated missing table was accepted")
	} else if !strings.Contains(err.Error(), "unrelated_missing_table") {
		t.Fatalf("unexpected migration failure: %v", err)
	}

	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if exists, err := tableExists(db, notificationsTable); err != nil || !exists {
		t.Fatalf("notifications bootstrap missing after unrelated migration failure: exists=%v err=%v", exists, err)
	}
}
