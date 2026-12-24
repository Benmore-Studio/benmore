//go:build !cli

package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// A bulk load needs SQLite's one writer from its first statement. Another long
// writer (a backup step, a migration, a second import's commit) makes BEGIN
// fail after the connection's own busy timeout, and a failed load means
// uploading the file again. Nothing has been written at that point, so BEGIN
// is tried again until importBeginWait has passed. The last try with its busy
// timeout ends inside importLeaseTTL, so no status call takes the waiting load
// for one whose process died.
var (
	importBeginWait  = 90 * time.Second
	importBeginPause = 500 * time.Millisecond
)

func beginImportTx(app *App, label string, stop <-chan struct{}) (*sql.Tx, error) {
	deadline := time.Now().Add(importBeginWait)
	for {
		tx, err := app.DB.BeginTx(withLongWriteTx(context.Background(), label), nil)
		if err == nil {
			return tx, nil
		}
		if !isDatabaseBusyError(err) || !time.Now().Before(deadline) {
			return nil, fmt.Errorf("begin: %w", err)
		}
		select {
		case <-stop:
			return nil, fmt.Errorf("app shutting down before the load started: %w", err)
		case <-time.After(importBeginPause):
		}
	}
}

// ---- replace ----
//
// A CSV/NDJSON load may take the place of the table's rows: they are deleted
// in the load's transaction, before the first row of the file is written, so
// readers see the old rows until the new ones commit and a failed load keeps
// the old ones. The delete is one statement, as in a SQL restore: no hooks and
// no audit row per row, one import audit row with the count. A table another
// table references is refused: the delete would fail, or take the other
// table's rows with it (ON DELETE CASCADE).

type importReplaceQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// checkImportReplace refuses to replace the rows of a table another table's
// foreign key points at.
func checkImportReplace(db importReplaceQuerier, table string) error {
	rows, err := db.Query(`SELECT DISTINCT m.name FROM sqlite_master m, pragma_foreign_key_list(m.name) f
		WHERE m.type = 'table' AND f."table" = ? COLLATE NOCASE AND m.name <> ? COLLATE NOCASE ORDER BY m.name`, table, table)
	if err != nil {
		return err
	}
	var children []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		children = append(children, name)
	}
	if err := finishRows(rows); err != nil {
		return err
	}
	if len(children) > 0 {
		return fmt.Errorf("the rows of %s cannot be replaced: %s references it, and deleting a row would fail or delete the rows that point at it. Load a --sql file that updates or replaces both tables", table, strings.Join(children, ", "))
	}
	return nil
}

// replaceImportRows deletes the table's rows inside the load's transaction and
// returns how many there were.
func replaceImportRows(tx *sql.Tx, table string) (int64, error) {
	if err := checkImportReplace(tx, table); err != nil {
		return 0, err
	}
	res, err := tx.Exec("DELETE FROM " + quoteIdent(table))
	if err != nil {
		return 0, fmt.Errorf("delete the rows to replace: %w", err)
	}
	return res.RowsAffected()
}
