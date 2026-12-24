//go:build !cli

package main

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
)

// A migration stores the text it was given: blank lines, lines that start
// with `--`, a line that ends with `;` and one that ends with "begin" are
// data inside quotes.
func TestMigrationKeepsQuotedText(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	body := "First paragraph; and\n\n-- a dash line\nit''s over;\nlet us begin\n   \nLast."
	script := "-- up\nCREATE TABLE docs (\n  id INTEGER PRIMARY KEY, -- key\n\n  body TEXT\n);\n" +
		"INSERT INTO docs VALUES (1, '" + body + "'); -- seeded\n" +
		"/* a note;\n-- inside */\nINSERT INTO docs VALUES (2, 'two');\n" +
		"CREATE TRIGGER t AFTER INSERT ON docs BEGIN -- guard\n  UPDATE docs SET body = 'x;' WHERE id = 9;\nEND; -- done\n" +
		"INSERT INTO docs VALUES (3, 'three')"
	stmts := splitStatements(script)
	if len(stmts) != 5 {
		t.Fatalf("got %d statements: %q", len(stmts), stmts)
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%v in %q", err, stmt)
		}
	}
	var got string
	if err := db.QueryRow(`SELECT body FROM docs WHERE id = 1`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := strings.ReplaceAll(body, "''", "'"); got != want {
		t.Fatalf("stored text changed:\n got %q\nwant %q", got, want)
	}
}

func TestSplitStatementsDropsOnlyCodeBlankLines(t *testing.T) {
	got := splitStatements("SELECT 1;\n\n-- note\nSELECT 2;\r\nSELECT 3; SELECT 4;\n")
	if want := []string{"SELECT 1;\n", "SELECT 2;\r\n", "SELECT 3; SELECT 4;\n"}; !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}
