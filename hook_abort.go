//go:build !cli

package main

// How a before-hook's SQL refuses a write.
//
// A statement refuses when its first row has a non-empty `error` column.
// SQLite allows RAISE() only inside a trigger, so the trigger idiom
//
//	SELECT CASE WHEN <cond> THEN RAISE(ABORT, 'message') ... END [FROM ..] [WHERE ..]
//
// is rewritten into that shape before it runs. Every branch is kept, in
// order. A RAISE() in a shape this does not know stays as written: SQLite
// refuses it, and a before-hook that cannot run refuses the write.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// hookEmptyAbortMessage stands in for RAISE(ABORT, ”), whose empty message
// would otherwise read as "no error".
const hookEmptyAbortMessage = "'This change is not allowed.'"

// hookSQLStatements splits a hook's SQL at the semicolons between statements.
// The driver returns the rows of the last statement only, so a before-hook
// runs them one by one.
func hookSQLStatements(sqlText string) []string {
	var out []string
	_ = splitSQLStatements(strings.NewReader(sqlText), func(stmt string) error {
		if len(sqlTokenize(stmt)) > 0 { // not a comment on its own
			out = append(out, stmt)
		}
		return nil
	})
	return out
}

// hookSQLTokens tokenizes one statement without the tokens of its `{{ }}`
// placeholders and named binds, which are operands whatever they are called.
func hookSQLTokens(stmt string) []sqlToken {
	var out []sqlToken
	braces := 0
	toks := sqlTokenize(stmt)
	for i, t := range toks {
		if t.kind == sqlTokPunct && (t.text == "{" || t.text == "}") {
			if t.text == "{" {
				braces++
			} else if braces > 0 {
				braces--
			}
			continue
		}
		if braces > 0 || (i > 0 && t.kind == sqlTokWord && toks[i-1].kind == sqlTokPunct && toks[i-1].text == ":") {
			continue
		}
		out = append(out, t)
	}
	return out
}

func sqlTokIs(t sqlToken, word string) bool {
	return t.kind == sqlTokWord && strings.EqualFold(t.text, word)
}

func sqlTokensName(toks []sqlToken, word string) bool {
	return slices.ContainsFunc(toks, func(t sqlToken) bool { return sqlTokIs(t, word) })
}

// raiseAbortMessage reads `RAISE(<action>, 'message')` at the start of toks:
// the message as an SQL literal and the number of tokens it takes.
func raiseAbortMessage(stmt string, toks []sqlToken) (literal string, n int, ok bool) {
	if len(toks) < 6 || !sqlTokIs(toks[0], "RAISE") || toks[1].text != "(" || toks[2].kind != sqlTokWord ||
		toks[3].text != "," || toks[4].kind != sqlTokLiteral || toks[5].text != ")" {
		return "", 0, false
	}
	switch strings.ToUpper(toks[2].text) {
	case "ABORT", "FAIL", "ROLLBACK", "IGNORE":
	default:
		return "", 0, false
	}
	if strings.TrimSpace(toks[4].text) == "" {
		return hookEmptyAbortMessage, 6, true
	}
	return stmt[toks[4].start:toks[4].end], 6, true
}

// raiseCaseValue rewrites one `CASE WHEN .. THEN RAISE(..) .. END` into the
// same CASE whose refusing branches return their message and whose other
// branches return NULL.
func raiseCaseValue(stmt string, toks []sqlToken) (string, bool) {
	if len(toks) < 2 || !sqlTokIs(toks[0], "CASE") || !sqlTokIs(toks[1], "WHEN") {
		return "", false
	}
	var b strings.Builder
	copied := toks[0].start
	raises := false
	// result replaces the tokens of one THEN or ELSE value.
	result := func(from, to int) bool {
		if from >= to {
			return false
		}
		value := "NULL"
		if msg, n, ok := raiseAbortMessage(stmt, toks[from:to]); ok && n == to-from {
			value, raises = msg, true
		} else if sqlTokensName(toks[from:to], "RAISE") {
			return false
		}
		b.WriteString(stmt[copied:toks[from].start])
		b.WriteString(value)
		copied = toks[to-1].end
		return true
	}
	parens, cases := 0, 0
	open := -1         // first token of the THEN or ELSE value being read
	section := "START" // the clause of the outer CASE being read
	for i, t := range toks {
		if t.kind == sqlTokPunct {
			switch t.text {
			case "(":
				parens++
			case ")":
				parens--
			}
			continue
		}
		if parens != 0 || t.kind != sqlTokWord {
			continue
		}
		word := strings.ToUpper(t.text)
		if word == "CASE" {
			cases++
			continue
		}
		if cases != 1 {
			if word == "END" {
				cases--
			}
			continue
		}
		switch word {
		case "WHEN", "ELSE", "END":
			if section == "WHEN" || (section == "ELSE" && word != "END") {
				return "", false
			}
			if open >= 0 && !result(open, i) {
				return "", false
			}
			open = -1
			section = word
			if word == "ELSE" {
				open = i + 1
			}
			if word == "END" {
				if i != len(toks)-1 || !raises {
					return "", false
				}
				b.WriteString(stmt[copied:t.end])
				return b.String(), true
			}
		case "THEN":
			if section != "WHEN" {
				return "", false
			}
			section, open = word, i+1
		}
	}
	return "", false
}

// raiseSelectList returns the length of a SELECT's column list: the index of
// its own FROM or WHERE, or len(toks).
func raiseSelectList(toks []sqlToken) int {
	parens, cases := 0, 0
	for i, t := range toks {
		switch {
		case t.kind == sqlTokPunct && t.text == "(":
			parens++
		case t.kind == sqlTokPunct && t.text == ")":
			parens--
		case parens != 0:
		case sqlTokIs(t, "CASE"):
			cases++
		case sqlTokIs(t, "END"):
			cases--
		case cases == 0 && (sqlTokIs(t, "FROM") || sqlTokIs(t, "WHERE")):
			return i
		}
	}
	return len(toks)
}

// withoutColumnName drops the name after a CASE expression (END AS name).
func withoutColumnName(toks []sqlToken) []sqlToken {
	if n := len(toks); n > 2 && sqlTokIs(toks[n-2], "AS") && sqlTokIs(toks[n-3], "END") {
		return toks[:n-2]
	}
	return toks
}

// translateRaiseAbort rewrites a before-hook statement written as a trigger
// body into one that returns the message in an `error` column. Several CASE
// expressions in one SELECT are read in order, and over a FROM the first row
// that refuses decides, as in a trigger. Any other statement is returned
// unchanged.
func translateRaiseAbort(stmt string) string {
	toks := hookSQLTokens(stmt)
	end := len(stmt)
	if n := len(toks); n > 0 && toks[n-1].kind == sqlTokPunct && toks[n-1].text == ";" {
		end = toks[n-1].start
		toks = toks[:n-1]
	}
	if len(toks) < 2 || !sqlTokIs(toks[0], "SELECT") {
		return stmt
	}
	list := toks[1:]
	rest := ""
	if n := raiseSelectList(list); n < len(list) {
		if sqlTokensName(list[n:], "RAISE") {
			return stmt
		}
		rest = " " + stmt[list[n].start:end]
		list = list[:n]
	}
	// SELECT RAISE(ABORT, 'message') [FROM ..] [WHERE ..]
	if msg, n, ok := raiseAbortMessage(stmt, list); ok {
		if n != len(list) {
			return stmt
		}
		return "SELECT " + msg + " AS error" + rest
	}
	var values []string
	parens, start := 0, 0
	for i := 0; i <= len(list); i++ {
		if i < len(list) {
			switch {
			case list[i].kind != sqlTokPunct:
				continue
			case list[i].text == "(":
				parens++
				continue
			case list[i].text == ")":
				parens--
				continue
			case list[i].text != "," || parens != 0:
				continue
			}
		}
		value, ok := raiseCaseValue(stmt, withoutColumnName(list[start:i]))
		if !ok {
			return stmt
		}
		values = append(values, value)
		start = i + 1
	}
	message := values[0]
	if len(values) > 1 {
		message = "COALESCE(" + strings.Join(values, ", ") + ")"
	}
	if rest == "" {
		return "SELECT " + message + " AS error"
	}
	return "SELECT error FROM (SELECT " + message + " AS error" + rest + "\n) WHERE error IS NOT NULL LIMIT 1"
}

// hookSQLViolation names the first hook statement that can never run as
// written: RAISE() in a before-hook in a shape translateRaiseAbort does not
// read (every write would be refused) or in an after-hook (the write is
// already saved), and an upsert SQLite cannot parse.
func hookSQLViolation(content string) string {
	var file HooksYAML
	if decodeConfigYAML([]byte(content), &file) != nil {
		return ""
	}
	for _, section := range []struct {
		name   string
		before bool
		hooks  map[string][]HookEntryYAML
	}{
		{"before_insert", true, file.BeforeInsert}, {"before_update", true, file.BeforeUpdate}, {"before_delete", true, file.BeforeDelete},
		{"on_insert", false, file.OnInsert}, {"on_update", false, file.OnUpdate}, {"on_delete", false, file.OnDelete},
	} {
		for _, table := range slices.Sorted(maps.Keys(section.hooks)) {
			for i, entry := range section.hooks[table] {
				at := fmt.Sprintf("hooks.yaml: %s.%s[%d]", section.name, table, i)
				if upsertSelectNeedsWhere(entry.SQL) {
					return at + ": INSERT INTO ... SELECT ... ON CONFLICT needs a WHERE clause on the SELECT, or SQLite reads ON as a join condition and fails near DO. Add `WHERE true` before ON CONFLICT."
				}
				for _, stmt := range hookSQLStatements(entry.SQL) {
					if section.before {
						stmt = translateRaiseAbort(stmt)
					}
					if !sqlTokensName(hookSQLTokens(stmt), "RAISE") {
						continue
					}
					if section.before {
						return fmt.Sprintf("%s: SQLite allows RAISE() only inside a trigger, and this statement is not one of the two forms a before-hook reads (SELECT CASE WHEN <condition> THEN RAISE(ABORT, 'message') ... END, or SELECT RAISE(ABORT, 'message') WHERE <condition>, each with a FROM of its own if it needs one), so every such write to %s would be refused. Return the message in an error column instead: SELECT 'message' AS error WHERE <condition>.", at, table)
					}
					return fmt.Sprintf("%s: an %s hook runs after the write is saved, so RAISE() cannot refuse it. Move the rule to before_%s.", at, section.name, strings.TrimPrefix(section.name, "on_"))
				}
			}
		}
	}
	return ""
}
