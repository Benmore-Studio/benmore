//go:build !cli

package main

import (
	"context"
	"database/sql"
	"math/rand"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
)

// A word inside a single-quoted value is data and replace() is a function, so
// neither refuses a read; the same words as code always do.
func TestReadOnlyGateReadsWordsAsSQLiteDoes(t *testing.T) {
	accepted := []string{
		"SELECT * FROM notes WHERE title LIKE '%update%'",
		"SELECT * FROM notes WHERE title = 'it''s a delete; drop table notes --'",
		"SELECT replace(title, 'insert', 'x') FROM notes",
		"SELECT Replace /* c */ (title, 'a', 'b') FROM notes",
		"SELECT 1 /* delete */ -- drop",
		"WITH x AS (SELECT 'create' AS w) SELECT w FROM x;",
		"SELECT deleted_at, updated_by FROM notes",
	}
	for _, q := range accepted {
		if problem := readOnlyQueryProblem(q, true); problem != "" {
			t.Errorf("%q refused: %s", q, problem)
		}
	}
	refused := map[string]string{
		"DELETE FROM notes": "starts with DELETE", "/* x */ dElEtE FROM notes": "starts with DELETE",
		"PRAGMA table_info(notes)": "starts with PRAGMA", "ATTACH 'x.db' AS x": "starts with ATTACH",
		"EXPLAIN SELECT 1": "starts with EXPLAIN", "BEGIN": "starts with BEGIN", "VACUUM INTO 'x'": "starts with VACUUM",
		"VALUES (1)": "starts with VALUES", "(SELECT 1)": "does not start", "'SELECT' 1": "does not start", "": "no statement", "-- SELECT 1": "no statement",
		"SELECT 1; SELECT 2": "more than one", "SELECT 1; ;": "more than one", ";SELECT 1": "does not start",
		"SELECT '1'; PRAGMA writable_schema=ON":             "more than one",
		"SELECT 'a''; DELETE FROM notes; --'; DROP TABLE x": "more than one",
		"WITH x AS (SELECT 1) DELETE FROM notes":            "word DELETE",
		"WITH x AS (SELECT 1) iNsErT INTO notes SELECT 1":   "word INSERT",
		"WITH x AS (SELECT 1) UPDATE\tnotes SET title='x'":  "word UPDATE",
		"WITH x AS (SELECT 1) REPLACE INTO notes VALUES(1)": "word REPLACE",
		"WITH x AS (SELECT 1) REPLACE /*(*/ INTO notes(id)": "word REPLACE",
		"WITH x AS (SELECT 1) SELECT 1 REPLACE":             "word REPLACE",
		"WITH x AS (SELECT 1)/**/DELETE/**/FROM notes":      "word DELETE",
		"WITH x AS (SELECT ')') DELETE FROM notes":          "word DELETE",
		// A quoted name: refused for the shared gate, though never code.
		`SELECT "update" FROM notes`: "word UPDATE", "SELECT [a delete b]": "word DELETE", "SELECT `drop`": "word DROP",
		// Quotes that are not strings to SQLite: inside a parameter's suffix,
		// a comment, a quoted name, a bracket name.
		"WITH x AS (SELECT $a(')) DELETE FROM notes --'":       "word DELETE",
		"SELECT @b('), 1; DELETE FROM notes --'":               "more than one",
		"WITH x AS (SELECT 1 -- '\n) DELETE FROM notes -- '":   "word DELETE",
		"WITH x AS (SELECT 1 /* ' */) DELETE FROM notes -- '":  "word DELETE",
		`WITH x AS (SELECT 1 AS "'") DELETE FROM notes -- '`:   "word DELETE",
		"WITH x AS (SELECT 1 AS [']) DELETE FROM notes -- '":   "word DELETE",
		"WITH x AS (SELECT 1 AS `'`) DELETE FROM notes -- '":   "word DELETE",
		"WITH x AS (SELECT 1 AS [[a]) DELETE FROM notes -- ]'": "word DELETE",
		"SELECT load_extension('x')":                           "load_extension", "SELECT 'load_extension'": "load_extension", `SELECT "LOAD_extension"('x')`: "load_extension",
		"SELECT 1\x00; DELETE FROM notes": "NUL",
	}
	for q, want := range refused {
		problem := readOnlyQueryProblem(q, true)
		if !strings.Contains(problem, want) {
			t.Errorf("%q: problem = %q, want one holding %q", q, problem, want)
		}
		if isReadOnlyQuery(q) {
			t.Errorf("isReadOnlyQuery accepted %q", q)
		}
	}
}

func TestExplainQueryPlanIsJudgedByItsStatement(t *testing.T) {
	for _, q := range []string{"EXPLAIN QUERY PLAN SELECT * FROM notes", "explain /* a */ query\n plan with x as (select 1) select * from x;"} {
		if refusal := queryDBRefusal(q); refusal != "" {
			t.Errorf("%q refused: %s", q, refusal)
		}
		if _, refusal := sanitizeConsoleQuery(q); refusal != "" {
			t.Errorf("console refused %q: %s", q, refusal)
		}
		if isReadOnlyQuery(q) {
			t.Errorf("the shared gate must not accept %q", q)
		}
	}
	for _, q := range []string{
		"EXPLAIN SELECT 1", "EXPLAIN QUERY PLAN", "EXPLAIN QUERY PLAN DELETE FROM notes", "EXPLAIN QUERY PLAN EXPLAIN QUERY PLAN SELECT 1",
		"EXPLAIN QUERY PLAN SELECT 1; DELETE FROM notes", "EXPLAIN QUERY PLAN PRAGMA table_info(notes)", "EXPLAIN 'QUERY' PLAN SELECT 1",
		"EXPLAIN QUERY PLAN WITH x AS (SELECT 1) DELETE FROM notes", "EXPLAIN QUERY PLAN SELECT load_extension('x')",
	} {
		if queryDBRefusal(q) == "" {
			t.Errorf("query_db accepted %q", q)
		}
		if _, refusal := sanitizeConsoleQuery(q); refusal == "" {
			t.Errorf("the console accepted %q", q)
		}
	}
}

// TestReadOnlyGateNeverAdmitsAnotherAction builds statements out of the pieces
// that could confuse a reader of SQL text, and asks SQLite itself what each
// accepted one does: on a connection with no other guard, its compiler may ask
// only to select, read and call functions.
func TestReadOnlyGateNeverAdmitsAnotherAction(t *testing.T) {
	db, err := sql.Open("sqlite3_benmore", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	mustExec(t, db, "CREATE TABLE notes(id INTEGER PRIMARY KEY, title TEXT)")
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pieces := []string{
		"'", "''", `"`, "`", "[", "]", "--", "\n", "/*", "*/", "/", "*", "(", ")", ",", ";", " ", " ", "$a(", ":b(", "@c(", "::", "?1", "x'", "'41'", "\ufeff", "||", "->",
		"SELECT ", "SELECT 1 ", "WITH x AS (SELECT 1) ", "WITH x AS (", " FROM notes ", " AS ", "1", "title", "'delete'", " DELETE FROM notes ", "; DELETE FROM notes ",
		" REPLACE INTO notes VALUES(1,'x') ", " replace(title,'a','b') ", " UPDATE notes SET title='x' ", "PRAGMA query_only=OFF", "DROP TABLE notes", "EXPLAIN QUERY PLAN ",
	}
	rnd := rand.New(rand.NewSource(1))
	accepted, compiled := 0, 0
	err = conn.Raw(func(raw any) error {
		sqlite := mustSQLiteConn(raw)
		defer restoreConnAuthorizer(sqlite)
		for i := 0; i < 400000; i++ {
			q := []string{"SELECT ", "SELECT 1 ", "WITH x AS (SELECT 1) ", "WITH x AS (SELECT ", "EXPLAIN QUERY PLAN SELECT "}[rnd.Intn(5)]
			for n := 1 + rnd.Intn(8); n > 0; n-- {
				q += pieces[rnd.Intn(len(pieces))]
			}
			_, consoleRefusal := sanitizeConsoleQuery(q)
			if queryDBRefusal(q) != "" && consoleRefusal != "" {
				continue
			}
			accepted++
			asked := false
			sqlite.RegisterAuthorizer(func(action int, a, b, c string) int {
				asked = true
				switch action {
				case sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqliteRecursiveSelect:
					return sqlite3.SQLITE_OK
				}
				t.Errorf("accepted %q asks for action %d (%s %s)", q, action, a, b)
				return sqlite3.SQLITE_DENY
			})
			_, _ = sqlite.Exec(q, nil)
			if asked {
				compiled++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if accepted < 1000 || compiled < 1000 {
		t.Fatalf("only %d statements accepted and %d compiled: the generator proves nothing", accepted, compiled)
	}
}

func TestTenantWriteGateReadsAttachAsCodeOnly(t *testing.T) {
	for _, q := range []string{
		"INSERT INTO notes(title) VALUES ('please attach the file')", "UPDATE notes SET title = 'DETACH' /* attach */ WHERE id = 1",
		`UPDATE notes SET "attach" = 1`, "DELETE FROM notes WHERE title = 'a''b attach'",
	} {
		if err := validateTenantWriteSQL(q); err != nil {
			t.Errorf("%q refused: %v", q, err)
		}
	}
	for _, q := range []string{
		"ATTACH 'x.db' AS x", "aTtAcH DATABASE 'x.db' AS x", "DETACH x", "DELETE FROM notes; ATTACH 'x.db' AS x", "/* a */ATTACH/**/'x' AS x",
		"DELETE FROM notes WHERE title = $a('); ATTACH 'x.db' AS x --')", "DELETE FROM notes -- '\n; ATTACH 'x' AS x", `DELETE FROM notes WHERE "'" = 1; DETACH x --'`,
		"DELETE FROM notes\x00", "INSERT INTO notes(title) VALUES ('load_extension')", "PRAGMA writable_schema=ON", "SELECT 1", "CREATE TRIGGER x", "VACUUM INTO 'x'",
	} {
		if validateTenantWriteSQL(q) == nil {
			t.Errorf("%q accepted", q)
		}
	}
	if err := validateTenantWriteSQL("DELETE FROM a; DELETE FROM b"); err == nil || !strings.Contains(err.Error(), "import <app> --sql") || !strings.Contains(err.Error(), "transaction: true") {
		t.Errorf("the refusal of several statements names no other way: %v", err)
	}
}
