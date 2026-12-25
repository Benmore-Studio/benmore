//go:build !cli && !windows

package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
)

// The engine fact the admission answers to: from SQLite 3.54 the authorizer is
// asked about the functions of a column's DEFAULT and generated expressions,
// with the arguments of a call the statement makes. If a later SQLite stops
// asking, sqlColumnExprFunctionAdmitted can go.
func TestSQLiteAsksAboutColumnExpressionFunctions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mustExec(t, db, `CREATE TABLE stamped (id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))), name TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, shout TEXT AS (upper(name)) STORED);
		INSERT INTO stamped (name) VALUES ('a')`)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var asked []string
	if err := conn.Raw(func(raw any) error {
		mustSQLiteConn(raw).RegisterAuthorizer(func(action int, _, name, _ string) int {
			if action == sqlite3.SQLITE_FUNCTION {
				asked = append(asked, sqliteIdentifierFold(name))
			}
			return sqlite3.SQLITE_OK
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer conn.Raw(func(raw any) error { restoreConnAuthorizer(mustSQLiteConn(raw)); return nil })
	for statement, want := range map[string][]string{
		`INSERT INTO stamped (name) VALUES ('b')`: {"randomblob", "current_timestamp"},
		`SELECT created_at FROM stamped`:          {"current_timestamp"},
		`SELECT shout FROM stamped`:               {"upper"},
	} {
		asked = nil
		rows, err := conn.QueryContext(ctx, statement)
		if err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		rows.Close()
		for _, name := range want {
			if !slices.Contains(asked, name) {
				t.Errorf("%s: the authorizer was asked about %v, not %s; SQLite no longer reports column expressions, revisit sql_column_expr_functions.go", statement, asked, name)
			}
		}
	}
}

func TestSQLColumnExprFunctionNames(t *testing.T) {
	t.Parallel()
	got := sqlColumnExprFunctionNames(
		`CREATE TABLE a (id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || "substr"('ab', 1)),
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP, day TEXT DEFAULT current_date,
			n INTEGER DEFAULT -1, t TEXT DEFAULT 'random()',
			up TEXT GENERATED ALWAYS AS (upper(t)) VIRTUAL, h TEXT AS (hex(t)) STORED,
			c TEXT CHECK (length(c) < 9 AND CAST(c AS TEXT) = c), x BLOB DEFAULT (load_extension('evil')))`,
		`CREATE TEMP TABLE b (v TEXT DEFAULT (unixepoch()))`,
		`CREATE VIEW v AS SELECT abs(1) AS one`,
		`CREATE TRIGGER tr AFTER INSERT ON a BEGIN UPDATE a SET t = random(); END`,
	)
	names := make([]string, 0, len(got))
	for name := range got {
		names = append(names, name)
	}
	sort.Strings(names)
	want := []string{"current_date", "current_timestamp", "hex", "lower", "randomblob", "substr", "unixepoch", "upper"}
	if !slices.Equal(names, want) {
		t.Fatalf("column expression functions = %v, want %v (no CHECK, view, trigger or string; never load_extension)", names, want)
	}
}

func TestSQLColumnExprFunctionAdmitted(t *testing.T) {
	t.Parallel()
	columnExpr := sqlColumnExprFunctionNames(`CREATE TABLE a (id TEXT DEFAULT (hex(randomblob(4))), at DATETIME DEFAULT CURRENT_TIMESTAMP)`)
	for _, tc := range []struct {
		name     string
		authored map[string]bool
		want     bool
	}{
		{"randomblob", nil, true}, // framework SQL
		{"RANDOMBLOB", sqlAuthoredWordSet("INSERT INTO a DEFAULT VALUES"), true}, // a default the command does not write
		{"randomblob", sqlAuthoredWordSet("UPDATE a SET id = hex(randomblob(2))"), false},
		{"randomblob", sqlAuthoredWordSet(`UPDATE a SET id = hex("RandomBlob" /* x */ (2))`), false},
		{"randomblob", sqlAuthoredWordSet("SELECT 1", "SELECT randomblob FROM a"), false},   // any word of any statement
		{"randomblob", sqlAuthoredWordSet("UPDATE a SET id = hex(?1randomblob(4))"), false}, // SQLite ends ?1 at its digit
		{"CURRENT_TIMESTAMP", sqlAuthoredWordSet("SELECT at FROM a"), true},
		{"current_timestamp", sqlAuthoredWordSet("SELECT at FROM a WHERE at < CURRENT_TIMESTAMP"), false},
		{"random", nil, false}, // no column expression calls it
		{"load_extension", nil, false},
	} {
		if got := sqlColumnExprFunctionAdmitted(columnExpr, tc.authored, tc.name); got != tc.want {
			t.Errorf("%s with authored %v: admitted=%t, want %t", tc.name, tc.authored, got, tc.want)
		}
	}

	// The command authorizer applies the same decision in every scope.
	guard := &appMCPCommandExecution{phase: "apply", columnExprFunctions: columnExpr,
		authoredSQLWords: sqlAuthoredWordSet("INSERT INTO a (at) VALUES (:at)")}
	if guard.authorize(sqlite3.SQLITE_FUNCTION, "", "randomblob", "") != sqlite3.SQLITE_OK {
		t.Error("a key default was refused to a command that never names randomblob")
	}
	guard.authoredSQLWords = sqlAuthoredWordSet("INSERT INTO a (id) VALUES (hex(randomblob(4)))")
	if guard.authorize(sqlite3.SQLITE_FUNCTION, "", "randomblob", "") != sqlite3.SQLITE_DENY || guard.takeRefusedFunction() != "randomblob" {
		t.Error("command SQL that calls randomblob was admitted")
	}
	guard.internal = true
	if guard.authorize(sqlite3.SQLITE_FUNCTION, "", "CURRENT_TIMESTAMP", "") != sqlite3.SQLITE_OK {
		t.Error("a framework read of a defaulted column was refused")
	}
	guard.internal, guard.metadataOp = false, appMCPCommandMetadataVersionActor
	if guard.authorize(sqlite3.SQLITE_FUNCTION, "", "current_timestamp", "") != sqlite3.SQLITE_OK ||
		guard.authorize(sqlite3.SQLITE_FUNCTION, "", "random", "") != sqlite3.SQLITE_DENY {
		t.Error("the version attribution scope does not admit exactly the column expressions")
	}
	// Without a schema read (no column expressions) nothing is admitted.
	empty := &appMCPCommandExecution{phase: "apply", internal: true}
	if empty.authorize(sqlite3.SQLITE_FUNCTION, "", "randomblob", "") != sqlite3.SQLITE_DENY {
		t.Error("randomblob admitted with no column expression")
	}
}

// Review compiles command SQL against the schema files, whose defaults SQLite
// now reports too: a write into a table with a generated key or a timestamp
// default passes, and command SQL that calls the same functions itself is
// refused as before.
func TestAppMCPCommandSQLFunctionCheckAdmitsColumnExpressions(t *testing.T) {
	read := func(name string) ([]byte, error) {
		if name == "schema.sql" {
			return []byte(`CREATE TABLE tasks (id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))), title TEXT,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP);`), nil
		}
		return nil, os.ErrNotExist
	}
	check := func(steps ...FlowStep) error {
		command := &FlowCommand{Apply: FlowCommandPhase{Steps: steps}}
		if strings.HasPrefix(steps[0].SQL, "SELECT") {
			command = &FlowCommand{Prepare: FlowCommandPhase{Steps: steps}}
		}
		return appMCPCheckCommandSQLFunctions(read, []Flow{{Name: "f", Source: "flows/f.yaml", Command: command}}, nil)
	}
	sqlStep := func(query string) FlowStep { return FlowStep{Name: "s", Type: "sql", SQL: query} }
	for _, tc := range []struct {
		steps   []FlowStep
		refused string
	}{
		{[]FlowStep{sqlStep("INSERT INTO tasks (title) VALUES (:title)")}, ""},
		{[]FlowStep{sqlStep("UPDATE tasks SET title = :title WHERE id = :id")}, ""},
		{[]FlowStep{sqlStep("INSERT INTO tasks (id, title) VALUES (hex(randomblob(4)), :title)")}, "randomblob"},
		// The current-time keywords are on the allowlist in every phase.
		{[]FlowStep{sqlStep("UPDATE tasks SET created_at = CURRENT_TIMESTAMP WHERE id = :id")}, ""},
		{[]FlowStep{sqlStep("SELECT id, created_at FROM tasks WHERE id = :id")}, ""},
		{[]FlowStep{sqlStep("SELECT id FROM tasks WHERE created_at < CURRENT_TIMESTAMP")}, ""},
		{[]FlowStep{sqlStep("SELECT id FROM tasks WHERE id <> hex(randomblob(4))")}, "randomblob"},
		// The command names randomblob in another statement: its defaults are
		// judged as its own call (that statement is refused anyway).
		{[]FlowStep{sqlStep("INSERT INTO tasks (title) VALUES (:title)"), sqlStep("UPDATE tasks SET title = hex(randomblob(2)) WHERE id = :id")}, "randomblob"},
	} {
		err := check(tc.steps...)
		switch {
		case tc.refused == "" && err != nil:
			t.Errorf("%v refused: %v", tc.steps, err)
		case tc.refused != "" && (err == nil || !strings.Contains(err.Error(), `calls function "`+tc.refused+`"`)):
			t.Errorf("%v: %v, want a refusal of %s", tc.steps, err, tc.refused)
		}
	}
}
