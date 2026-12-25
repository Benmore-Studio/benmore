//go:build !cli

package main

// Functions SQLite reports from the schema's own column expressions.
//
// From SQLite 3.54 (go-sqlite3 v1.14.53) the authorizer is asked about every
// function in a column's DEFAULT expression or generated-column (AS)
// expression whenever SQLite codes that expression (sqlite3ColumnExprAuth): an
// INSERT that leaves the column out, an UPDATE, and any read of a column with
// a default (a row stored before an ADD COLUMN has no value for it). Earlier
// versions never asked. The callback receives exactly the arguments of a call
// the statement itself makes (SQLITE_FUNCTION, "", name, ""), so the command
// authorizer's allowlist, which those versions never showed these names, began
// refusing every read of `created_at DEFAULT CURRENT_TIMESTAMP` and every
// insert into a table whose key defaults to SQLiteUUID4Default (randomblob).
//
// The schema's expressions are not the statement's SQL, and SQLite evaluated
// them unasked before. A function off a statement's allowlist is admitted as
// a column expression only when both hold:
//
//   - a DEFAULT or AS expression of the schema calls it, and
//   - the SQL the caller authored never names it (authored text is matched by
//     every word, identifier and string it contains, not only by calls, so no
//     spelling of a call can slip through).
//
// So command SQL that writes randomblob() is refused exactly as before, a
// function only a trigger body calls keeps its runtime check, and the
// functions no SQLite path may run are never admitted this way.

import (
	"context"
	"database/sql"
	"strings"
)

// appMCPCommandColumnExprFunctions reads the column-expression functions of
// every table in main, inside q's transaction.
func appMCPCommandColumnExprFunctions(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT sql FROM main.sqlite_schema WHERE type = 'table' AND sql IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ddl []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		ddl = append(ddl, text)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sqlColumnExprFunctionNames(ddl...), nil
}

// sqlNeverAdmittedFunctions are refused wherever they come from: a schema
// default naming one was evaluated unasked before SQLite 3.54 and is refused
// now, which is the safer of the two.
var sqlNeverAdmittedFunctions = map[string]bool{
	"load_extension": true, "fts3_tokenizer": true, "readfile": true, "writefile": true, "edit": true,
}

// sqlColumnExprFunctionNames returns the folded names of the functions called
// by the DEFAULT and generated-column expressions of the CREATE TABLE
// statements in ddl (any other statement is skipped). CURRENT_TIMESTAMP,
// CURRENT_DATE and CURRENT_TIME count without parentheses, as SQLite reports
// them as functions.
func sqlColumnExprFunctionNames(ddl ...string) map[string]bool {
	names := map[string]bool{}
	for _, text := range ddl {
		for _, stmt := range sqlTokenStatements(sqlTokenize(text)) {
			if !sqlCreatesTable(stmt) {
				continue
			}
			for i := 0; i < len(stmt); i++ {
				t := stmt[i]
				if t.kind != sqlTokWord || !strings.EqualFold(t.text, "DEFAULT") && !strings.EqualFold(t.text, "AS") {
					continue
				}
				if i+1 >= len(stmt) {
					break
				}
				end := i + 2 // DEFAULT <one term>
				if stmt[i+1].kind == sqlTokPunct && stmt[i+1].text == "(" {
					end = sqlMatchingParen(stmt, i+1) + 1
				} else if strings.EqualFold(t.text, "AS") {
					continue // a column alias, not a generated column
				}
				sqlCollectFunctionCalls(stmt[i+1:min(end, len(stmt))], names)
				i = end - 1
			}
		}
	}
	for name := range sqlNeverAdmittedFunctions {
		delete(names, name)
	}
	return names
}

// sqlCreatesTable reports whether a tokenized statement is CREATE [TEMP|TEMPORARY] TABLE.
func sqlCreatesTable(stmt []sqlToken) bool {
	word := func(i int, w string) bool {
		return i < len(stmt) && stmt[i].kind == sqlTokWord && strings.EqualFold(stmt[i].text, w)
	}
	if !word(0, "CREATE") {
		return false
	}
	i := 1
	if word(i, "TEMP") || word(i, "TEMPORARY") {
		i++
	}
	return word(i, "TABLE")
}

// sqlMatchingParen returns the index of the ")" closing the "(" at open, or
// the last index when the text never closes it.
func sqlMatchingParen(toks []sqlToken, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		if toks[i].kind != sqlTokPunct {
			continue
		}
		switch toks[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(toks) - 1
}

func sqlCollectFunctionCalls(toks []sqlToken, into map[string]bool) {
	for i, t := range toks {
		if t.kind != sqlTokWord && t.kind != sqlTokIdent {
			continue
		}
		name := sqliteIdentifierFold(t.text)
		called := i+1 < len(toks) && toks[i+1].kind == sqlTokPunct && toks[i+1].text == "("
		if called || t.kind == sqlTokWord && (name == "current_timestamp" || name == "current_date" || name == "current_time") {
			into[name] = true
		}
	}
}

// sqlAuthoredWordSet returns every word, quoted identifier and string of
// texts, folded: the names an authored statement could call a function by. It
// reads them as sqlAuthoredWords does, so `?1randomblob(4)`, where SQLite ends
// the parameter at its last digit and calls randomblob, names randomblob.
func sqlAuthoredWordSet(texts ...string) map[string]bool {
	set := map[string]bool{}
	for _, text := range texts {
		_, names := sqlAuthoredWords(text)
		for _, name := range names {
			set[sqliteIdentifierFold(name)] = true
		}
	}
	return set
}

// sqlColumnExprFunctionAdmitted is the one decision: name is called by a
// column expression of the schema and, when the statement is authored SQL
// (authored non-nil), that SQL never names it.
func sqlColumnExprFunctionAdmitted(columnExpr, authored map[string]bool, name string) bool {
	folded := sqliteIdentifierFold(name)
	if !columnExpr[folded] || sqlNeverAdmittedFunctions[folded] {
		return false
	}
	return authored == nil || !authored[folded]
}
