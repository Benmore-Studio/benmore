//go:build !cli

package main

import (
	"database/sql"
	"testing"
)

// SQLite reads `@a(')` as one parameter, so the quote in it opens no string.
// A reader that thinks it does takes the code after it for quoted text, and
// every check on words, tables or functions misses that code.
func TestSQLScannerReadsParameterSuffixesAsSQLiteDoes(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, param := range []string{
		`@1(')`, `@a(')`, `:a(')`, `:1(')`, `$a(')`, `#a(')`, `:a::b(')`, `$a::(')`,
		`@a(")`, `@a([)`, "@a(`)", `@a(--)`, `@a(/*)`,
	} {
		query := "SELECT 1 WHERE " + param + " IS NULL AND random() IS NOT NULL"
		statement, err := db.Prepare(query)
		if err != nil {
			t.Fatalf("SQLite does not accept %s, so it proves nothing: %v", query, err)
		}
		statement.Close()
		if !sqlAuthoredWordSet(query)["random"] {
			t.Errorf("%s: the call to random() is not seen", query)
		}
		if at := sqlCodeParameters(query); len(at) == 0 {
			t.Errorf("%s: the parameter is not seen", query)
		}
	}
	// Quoting is unchanged where no suffix is open.
	for _, query := range []string{
		`SELECT :a, 'random()'`, `SELECT ':a(', 'random()'`, `SELECT a$b, 'random()'`,
		`SELECT ${{ x }}, "random()"`, `SELECT (:a), 'random()'`, `SELECT @a(b) -- random()`,
	} {
		for _, token := range sqlTokenize(query) {
			if token.kind == sqlTokWord && token.text == "random" {
				t.Errorf("%s: quoted text or a comment is read as code", query)
			}
		}
	}
}
