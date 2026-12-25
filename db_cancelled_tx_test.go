//go:build !cli

package main

import (
	"context"
	"testing"
	"time"
)

// A transaction whose context ends while query_only is on leaves nothing that
// could switch it off, so the pool must not hand that connection out again.
func TestCancelledTransactionLeavesNoReadOnlyConnection(t *testing.T) {
	t.Parallel()
	db, err := OpenDB(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	mustExec(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)

	ctx, cancel := context.WithCancel(context.Background())
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	cancel()
	wait, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if _, err := db.ExecContext(wait, `INSERT INTO notes DEFAULT VALUES`); err != nil {
		t.Fatalf("a write after a cancelled transaction: %v", err)
	}
}
