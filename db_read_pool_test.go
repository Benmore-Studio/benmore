//go:build !cli

package main

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readPoolTestApp is a served-shaped app: the framework driver and DSN, its
// read pool registered as openDBChecked does, and the auth tables.
func readPoolTestApp(t *testing.T) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	dsn := sqliteAppDSN(filepath.Join(dir, "data.db"), dir)
	db, err := sql.Open("sqlite3_benmore", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeReadPool(db); db.Close() })
	if err := EnsureUsersTable(db); err != nil {
		t.Fatal(err)
	}
	EnsureSessionsTable(db)
	EnsureAPITokensTable(db)
	mustExec(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT)`)
	registerReadPool(db, "sqlite3_benmore", dsn)
	app := &App{Dir: dir, DB: db, SessionDuration: time.Hour}
	res, err := db.Exec("INSERT INTO _benmore_users (username, email, password_hash, role, verified) VALUES ('r', 'r@example.com', 'x', 'user', 1)")
	if err != nil {
		t.Fatal(err)
	}
	userID, _ := res.LastInsertId()
	return app, CreateSession(db, userID, "r@example.com", "", time.Hour)
}

// Liveness: with every main-pool connection taken by a writer holding or
// waiting for the write lock, a request's session lookup still answers at
// once. Safety: a read on the read pool sees only committed rows, and the
// read pool cannot write.
func TestReadPoolServesReadsWhileWritersHoldThePool(t *testing.T) {
	app, sid := readPoolTestApp(t)
	read := readPoolFor(app.DB)
	if read == app.DB {
		t.Fatal("a registered served pool has no read pool")
	}

	// The read pool refuses writes.
	if _, err := read.Exec("INSERT INTO notes (title) VALUES ('nope')"); err == nil {
		t.Fatal("the read pool wrote a row")
	}

	// Two main-pool connections: one holds the write lock with an
	// uncommitted row, one waits for the lock.
	app.DB.SetMaxOpenConns(2)
	holder, err := app.DB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec("INSERT INTO notes (title) VALUES ('uncommitted')"); err != nil {
		t.Fatal(err)
	}
	waiterCtx, stopWaiter := context.WithCancel(context.Background())
	waiterDone := make(chan struct{})
	go func() {
		defer close(waiterDone)
		if tx, err := app.DB.BeginTx(waiterCtx, nil); err == nil {
			tx.Rollback()
		}
	}()
	// The waiter has its connection once the pool reports both in use.
	deadline := time.Now().Add(5 * time.Second)
	for app.DB.Stats().InUse < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if app.DB.Stats().InUse < 2 {
		t.Fatal("the waiting writer never took the second connection")
	}

	// The main pool has nothing left; the session lookup answers anyway.
	r := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	done := make(chan *Session, 1)
	start := time.Now()
	go func() { done <- resolveRequestSession(app, r) }()
	select {
	case s := <-done:
		if s == nil || s.Email != "r@example.com" {
			t.Fatalf("session lookup while writers hold the pool: %+v", s)
		}
		if waited := time.Since(start); waited > 2*time.Second {
			t.Errorf("session lookup took %s while writers held the main pool", waited)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session lookup waited behind writers")
	}

	// The uncommitted row is not visible on the read pool.
	var n int
	if err := read.QueryRow("SELECT COUNT(*) FROM notes WHERE title = 'uncommitted'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("read pool saw an uncommitted row: n=%d err=%v", n, err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	stopWaiter()
	<-waiterDone
	if err := read.QueryRow("SELECT COUNT(*) FROM notes WHERE title = 'uncommitted'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("read pool missed a committed row: n=%d err=%v", n, err)
	}
}

// A pool with no read pool answers itself, and closing the read pool sends
// reads back to the main pool.
func TestReadPoolFallsBackToTheMainPool(t *testing.T) {
	app, _ := readPoolTestApp(t)
	other, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(t.TempDir(), "data.db"), t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if readPoolFor(other) != other {
		t.Error("an unregistered pool did not answer itself")
	}
	if readPoolFor(app.DB) == app.DB {
		t.Fatal("no read pool")
	}
	if err := closeReadPool(app.DB); err != nil {
		t.Fatal(err)
	}
	if readPoolFor(app.DB) != app.DB {
		t.Error("a closed read pool still answered")
	}
}

func TestReadPoolDSN(t *testing.T) {
	dsn, ok := readPoolDSN(sqliteAppDSN("/x/data.db", "/x"), 8000)
	if !ok {
		t.Fatal("not parsed")
	}
	for _, want := range []string{"_query_only=1", "_txlock=deferred", "_cache_size=-8000", "_busy_timeout=10000", "_journal_mode=WAL"} {
		if !containsParam(dsn, want) {
			t.Errorf("read pool DSN %q lacks %s", dsn, want)
		}
	}
	if containsParam(dsn, "_txlock=immediate") {
		t.Errorf("read pool DSN %q keeps _txlock=immediate", dsn)
	}
}

func containsParam(dsn, kv string) bool {
	_, q, _ := strings.Cut(dsn, "?")
	for _, p := range strings.Split(q, "&") {
		if p == kv {
			return true
		}
	}
	return false
}
