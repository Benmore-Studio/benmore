//go:build !cli

package main

// What an app's own SQL does outside the generated API's controls, reported
// as warnings by `benmore check` and by the check that follows a write.
//
// The audit log and the encrypted-field masks cover the generated API. Two
// things a flow, hook or scheduled job does with its own SQL sit outside
// them:
//
//   - a write (INSERT/UPDATE/DELETE of an app table) leaves no row in
//     _benmore_audit_log; only the mutation pipeline records one. Under
//     `compliance: hipaa` each flow job, hooks.yaml event and table, and
//     cron.yaml job is named when its SQL writes an app table and none of it
//     inserts an audit row (hipaaUnauditedProblems). Without hipaa they are
//     named, in one warning, when a flow or page of the app reads the audit
//     log (auditHistoryGaps).
//   - a SQL step's rows are decrypted for the flow and are not masked for the
//     caller. A respond step is named when it returns a step's rows whole and
//     that step selects `*` from a table with encrypted columns
//     (hipaaWholeRowResponseProblems), in every app with encrypted fields:
//     the masks are not hipaa's. The `<col>_blind` HMAC such a query also
//     returns is left out of the response (flows_respond_blind_index.go), so
//     the message names the clear columns only.
//
// Both are warnings and neither is refused. The written tables come from
// sqlWriteTargets, the lexer every other SQL check uses.

import (
	"bytes"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// auditLogTable is the table a flow inserts its own audit row into.
const auditLogTable = "_benmore_audit_log"

// hipaaFlowFindings reports both checks: for the flow file, hooks.yaml or
// cron.yaml just written, or for all of them on a full check and after a
// write other files depend on (app.yaml is where hipaa is switched on). The
// audit advice is for a `compliance: hipaa` app (source compliance) and for
// one that shows its audit log (source audit); the whole-row warning is for
// any app with encrypted fields (source encryption).
func hipaaFlowFindings(dir, writtenPath string) []CheckFinding {
	if dir == "" {
		return nil
	}
	written := strings.ToLower(appRelativeFile(dir, writtenPath))
	flowWrite := writtenPath != "" && (filepath.Base(writtenPath) == "flows.yaml" || isFlowsSubdirFile(writtenPath))
	hooksWrite := writtenPath != "" && written == "hooks.yaml"
	cronWrite := writtenPath != "" && written == "cron.yaml"
	if writtenPath != "" && !flowWrite && !hooksWrite && !cronWrite && !writeAffectsOtherFiles(writtenPath) {
		return nil
	}
	appYAML := readAppFileOrNil(dir, "app.yaml")
	hipaa, err := appYAMLDeclaresHIPAA(appYAML)
	hipaa = hipaa && err == nil
	enc := parseEncryptedFieldsConfig(readAppFileOrNil(dir, "encrypted.yaml"), appYAML)
	var findings []CheckFinding
	// refusal_docs.go maps each source to the key that states its rule.
	warn := func(f CheckFinding) {
		f.Severity, f.Message = "warning", f.File+": "+f.Message
		findings = append(findings, f)
	}
	sources := appSQLSources{hooks: !flowWrite && !cronWrite, cron: !flowWrite && !hooksWrite}
	if !hooksWrite && !cronWrite {
		sources.flowFiles = []string{writtenPath}
		if !flowWrite {
			sources.flowFiles = flowFilesFor(dir, "")
		}
	}
	units := appSQLUnits(dir, sources)
	unaudited := hipaaUnauditedProblems(units)
	if !hipaa {
		unaudited = auditHistoryGaps(dir, units)
	}
	for _, f := range unaudited {
		warn(f)
	}
	if enc == nil || len(enc.Fields) == 0 {
		return findings
	}
	for _, rel := range sources.flowFiles {
		data, err := readFileInRoot(dir, rel)
		// A file with no `*` cannot return whole rows, so it is not decoded.
		if err != nil || commandDeclarationPresent(string(data)) || !bytes.Contains(data, []byte("*")) {
			continue
		}
		var file FlowFileGHA
		if decodeConfigYAML(data, &file) != nil {
			continue
		}
		name := filepath.ToSlash(rel)
		for _, problem := range hipaaWholeRowResponseProblems(file, enc) {
			warn(CheckFinding{Source: "encryption", File: name, Message: problem})
		}
	}
	return findings
}

// hipaaUnauditedWriteRule follows the name of the job or hook in both
// unaudited-write messages; what to add follows it.
const hipaaUnauditedWriteRule = "Under compliance: hipaa only writes through the generated API (/api/<table>, batch, ingest, /api/_transaction, workflow transitions) are recorded in the audit log; this write leaves no audit row."

const hipaaAuditRowColumns = "`INSERT INTO _benmore_audit_log (action, table_name, row_id, user_id, user_email, new_values) VALUES (...)`, with the values of encrypted columns left out of new_values"

// hipaaCronAuditAdvice ends the message for a cron.yaml job. A schedule has
// no signed-in caller, so the row names its actor as a literal.
const hipaaCronAuditAdvice = "Add a `sql:` step to the job that records it (a job written as one `sql:` line becomes `run:` with two `sql:` steps): `INSERT INTO _benmore_audit_log (action, table_name, row_id, user_email, new_values) VALUES (...)`, with the actor written as a literal such as 'system:%s' (a schedule has no signed-in user) and the values of encrypted columns left out of new_values."

// hipaaUnauditedProblems names each unit whose SQL writes an app table while
// none of it inserts a row into _benmore_audit_log, with what to add. A hook's
// triggering write is recorded by the API; what the hook then writes is not.
func hipaaUnauditedProblems(units []appSQLUnit) []CheckFinding {
	var problems []CheckFinding
	for _, unit := range units {
		tables := unit.unauditedTables()
		if len(tables) == 0 {
			continue
		}
		advice := fmt.Sprintf("Add a step to the job that records it: %s.", hipaaAuditRowColumns)
		switch unit.Kind {
		case appSQLFlow:
		case appSQLHook:
			advice = fmt.Sprintf("Add a `sql:` entry under the same event and table that records it: %s.", hipaaAuditRowColumns)
		case appSQLCron:
			advice = fmt.Sprintf(hipaaCronAuditAdvice, unit.ID)
		}
		problems = append(problems, CheckFinding{Source: "compliance", File: unit.File, Message: fmt.Sprintf("%s writes %s with its own SQL and inserts no row into %s. %s %s",
			unit.Name, strings.Join(tables, ", "), auditLogTable, hipaaUnauditedWriteRule, advice)})
	}
	return problems
}

// auditLogReadRe finds a read of the audit log in a flow file or a page.
var auditLogReadRe = regexp.MustCompile(`(?i)(\bdelete\s+)?\b(?:from|join)\s+(?:main\.)?["\x60\[]?` + auditLogTable + `\b`)

// auditLogReaders lists the flow files, pages and partials of dir whose SQL
// reads the audit log: the app shows its history from there.
func auditLogReaders(dir string) []string {
	files := flowFilesFor(dir, "")
	for _, sub := range []string{"", "partials"} {
		pages, _ := filepath.Glob(filepath.Join(dir, sub, "*.html"))
		for _, page := range pages {
			files = append(files, filepath.Join(sub, filepath.Base(page)))
		}
	}
	var readers []string
	for _, rel := range files {
		data, err := readFileInRoot(dir, rel)
		if err != nil {
			continue
		}
		for _, m := range auditLogReadRe.FindAllSubmatch(data, -1) {
			if len(m[1]) == 0 {
				readers = append(readers, filepath.ToSlash(rel))
				break
			}
		}
	}
	return readers
}

// auditHistoryGaps is the same finding for an app that is not hipaa but shows
// its history out of the audit log: one warning for all the writes missing
// there.
func auditHistoryGaps(dir string, units []appSQLUnit) []CheckFinding {
	var gaps []string
	for _, unit := range units {
		if tables := unit.unauditedTables(); len(tables) > 0 {
			gaps = append(gaps, fmt.Sprintf("%s %s (%s)", unit.File, unit.Name, strings.Join(tables, ", ")))
		}
	}
	if len(gaps) == 0 {
		return nil
	}
	readers := auditLogReaders(dir)
	if len(readers) == 0 {
		return nil
	}
	return []CheckFinding{{Source: "audit", File: readers[0], Message: fmt.Sprintf(
		"%s reads %s, and these write tables of the app with their own SQL and insert no row there, so their changes are missing from what it shows: %s. The audit log records only writes through the generated API. Where the history must be complete, have the same job or hook also run %s.",
		strings.Join(readers, ", "), auditLogTable, strings.Join(gaps, "; "), hipaaAuditRowColumns)}}
}

// appendFoldUnique appends the names list does not hold yet, compared as
// SQLite compares identifiers.
func appendFoldUnique(list []string, names ...string) []string {
	for _, name := range names {
		if !slices.ContainsFunc(list, func(have string) bool { return strings.EqualFold(have, name) }) {
			list = append(list, name)
		}
	}
	return list
}

// hipaaRowRefRe matches a step-output reference with its whole path, so a
// reference to the rows themselves can be told from one to a column.
var hipaaRowRefRe = regexp.MustCompile(`steps\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs((?:\.[A-Za-z_]\w*|\.\d+|\[\d+\])*)`)

// hipaaWholeRowRef reports whether the path after `.outputs` names rows whole
// (`.first`, `.rows`, `.rows[0]`, an index, or nothing) and not one column.
func hipaaWholeRowRef(tail string) bool {
	tail = strings.TrimPrefix(tail, ".rows")
	tail = strings.TrimPrefix(tail, ".first")
	if tail == "" {
		return true
	}
	// What is left may only be one index: `[0]` or `.0`.
	index := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(tail, "["), "."), "]")
	return index != "" && strings.Trim(index, "0123456789") == ""
}

// hipaaWholeRowResponseProblems names each respond step that returns the rows
// of a SQL step whole when that step's query returns every column of a table
// with encrypted fields (`*`, `t.*` or `RETURNING *`). Jobs in name order,
// each respond step and source step once.
func hipaaWholeRowResponseProblems(file FlowFileGHA, enc *EncryptedFieldConfig) []string {
	if enc == nil || len(enc.Fields) == 0 {
		return nil
	}
	var problems []string
	for _, job := range slices.Sorted(maps.Keys(file.Jobs)) {
		// Step id -> the encrypted tables its query returns whole.
		whole := map[string][]string{}
		var collect func(steps []FlowStepGHA)
		collect = func(steps []FlowStepGHA) {
			for _, s := range steps {
				if query := flowStepSQL(s); query != "" && s.ID != "" {
					for _, table := range sqlWholeRowTables(query) {
						for _, declared := range slices.Sorted(maps.Keys(enc.Fields)) {
							if strings.EqualFold(declared, table) && len(enc.Fields[declared]) > 0 {
								whole[s.ID] = appendFoldUnique(whole[s.ID], declared)
							}
						}
					}
				}
				collect(s.Steps)
				collect(s.Else)
				collect(s.OnError)
			}
		}
		collect(file.Jobs[job].Steps)
		if len(whole) == 0 {
			continue
		}
		var walk func(path string, steps []FlowStepGHA)
		walk = func(path string, steps []FlowStepGHA) {
			for i, s := range steps {
				here := fmt.Sprintf("%s[%d]", path, i)
				if ghaStepRunType(s) == "respond" {
					reported := map[string]bool{}
					for _, m := range hipaaRowRefRe.FindAllStringSubmatch(flowStepWithText(s.With), -1) {
						tables := whole[m[1]]
						if len(tables) == 0 || reported[m[1]] || !hipaaWholeRowRef(m[2]) {
							continue
						}
						reported[m[1]] = true
						problems = append(problems, hipaaWholeRowProblem(job, here, m[1], tables, enc))
					}
				}
				walk(here+".steps", s.Steps)
				walk(here+".else", s.Else)
				walk(here+".on_error", s.OnError)
			}
		}
		walk("steps", file.Jobs[job].Steps)
	}
	return problems
}

// hipaaWholeRowProblem is the message for one respond step and source step.
func hipaaWholeRowProblem(job, where, step string, tables []string, enc *EncryptedFieldConfig) string {
	var columns []string
	for _, table := range tables {
		for _, def := range enc.Fields[table] {
			columns = appendFoldUnique(columns, def.Column)
		}
	}
	slices.Sort(columns)
	carries := "the encrypted " + pluralWord(len(columns), "column") + " " + strings.Join(columns, ", ") + " in clear"
	return fmt.Sprintf("job %q step %s responds with whole rows of step %q, whose query selects `*` from %s. A flow's SQL result is not masked for the caller: this response carries %s to everyone the flow answers, whatever the unmask roles are. Select the columns the response needs by name.",
		job, where, step, strings.Join(tables, ", "), carries)
}

// pluralWord is word, with an s when n is not one.
func pluralWord(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// --- which tables a statement returns every column of ---

// sqlWholeRowTables returns the tables a SQL text returns every column of: a
// bare `*` in a SELECT's result list covers every table of its FROM clause,
// `t.*` the table (or alias) t, and `RETURNING *` the written table. A `*`
// read through a CTE or a FROM subquery is followed to the tables behind it;
// COUNT(*), a multiplication and a `*` that only feeds a subquery whose outer
// SELECT names its columns are not one. Names are as written.
func sqlWholeRowTables(query string) []string {
	var tables []string
	for _, statement := range sqlTokenStatements(sqlTokenize(query)) {
		tables = appendFoldUnique(tables, sqlStatementWholeRowTables(statement)...)
	}
	return tables
}

func sqlWordIs(toks []sqlToken, i int, word string) bool {
	return i >= 0 && i < len(toks) && toks[i].kind == sqlTokWord && strings.EqualFold(toks[i].text, word)
}

func sqlPunctIs(toks []sqlToken, i int, punct string) bool {
	return i >= 0 && i < len(toks) && toks[i].kind == sqlTokPunct && toks[i].text == punct
}

// sqlCloseParen returns the index of the `)` that closes the `(` at open, or
// len(toks) when it is never closed.
func sqlCloseParen(toks []sqlToken, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		switch {
		case sqlPunctIs(toks, i, "("):
			depth++
		case sqlPunctIs(toks, i, ")"):
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(toks)
}

func sqlStatementWholeRowTables(toks []sqlToken) []string {
	if write, ok := sqlStatementWrite(toks); ok {
		depth := 0
		for i := range toks {
			switch {
			case sqlPunctIs(toks, i, "("):
				depth++
			case sqlPunctIs(toks, i, ")"):
				depth--
			case depth == 0 && sqlPunctIs(toks, i, "*") && (sqlWordIs(toks, i-1, "RETURNING") || sqlPunctIs(toks, i-1, ",")) && sqlStatementReturns(toks[:i]):
				return []string{write.Table}
			}
		}
		return nil
	}
	// WITH name [(columns)] AS [[NOT] MATERIALIZED] (select), ...
	ctes := map[string][]string{}
	i := 0
	if sqlWordIs(toks, 0, "WITH") {
		i = 1
		if sqlWordIs(toks, i, "RECURSIVE") {
			i++
		}
		for i < len(toks) && toks[i].kind != sqlTokPunct {
			name := strings.ToLower(toks[i].text)
			i++
			if sqlPunctIs(toks, i, "(") {
				i = sqlCloseParen(toks, i) + 1
			}
			if !sqlWordIs(toks, i, "AS") {
				break
			}
			i++
			if sqlWordIs(toks, i, "NOT") {
				i++
			}
			if sqlWordIs(toks, i, "MATERIALIZED") {
				i++
			}
			if !sqlPunctIs(toks, i, "(") {
				break
			}
			end := sqlCloseParen(toks, i)
			ctes[name] = sqlSelectWholeRowTables(toks[i+1:min(end, len(toks))], ctes)
			i = end + 1
			if !sqlPunctIs(toks, i, ",") {
				break
			}
			i++
		}
	}
	if i > len(toks) {
		return nil
	}
	return sqlSelectWholeRowTables(toks[i:], ctes)
}

// sqlAliasStop are the words that follow a table in a FROM clause and are
// therefore not its alias.
var sqlAliasStop = map[string]bool{
	"ON": true, "USING": true, "WHERE": true, "GROUP": true, "HAVING": true, "WINDOW": true, "ORDER": true, "LIMIT": true,
	"JOIN": true, "LEFT": true, "RIGHT": true, "FULL": true, "INNER": true, "OUTER": true, "CROSS": true, "NATURAL": true,
	"UNION": true, "INTERSECT": true, "EXCEPT": true, "INDEXED": true, "NOT": true, "RETURNING": true,
}

// sqlSelectWholeRowTables reads a SELECT (compound or not) whose CTEs are
// already known: for each of its SELECTs, the tables a `*` of its result list
// stands for.
func sqlSelectWholeRowTables(toks []sqlToken, ctes map[string][]string) []string {
	const (
		other = iota
		resultList
		fromClause
	)
	var out []string
	state, depth := other, 0
	expectSource := false
	bare := false                    // a bare `*` in the current result list
	var qualified []string           // the t of each `t.*`
	sources := map[string][]string{} // table name or alias -> tables behind it
	var all []string                 // every table of the current FROM clause
	flush := func() {
		if bare {
			out = appendFoldUnique(out, all...)
		}
		for _, q := range qualified {
			out = appendFoldUnique(out, sources[q]...)
		}
		bare, qualified, sources, all = false, nil, map[string][]string{}, nil
	}
	// alias reads `[AS] name` at i and returns the name and the last index used.
	alias := func(i int, fallback string) (string, int) {
		j := i
		if sqlWordIs(toks, j, "AS") {
			j++
		}
		if j < len(toks) && (toks[j].kind == sqlTokIdent || toks[j].kind == sqlTokLiteral ||
			(toks[j].kind == sqlTokWord && !sqlAliasStop[strings.ToUpper(toks[j].text)])) {
			return toks[j].text, j
		}
		return fallback, i - 1
	}
	addSource := func(name string, tables []string) {
		if name != "" {
			sources[strings.ToLower(name)] = tables
		}
		all = appendFoldUnique(all, tables...)
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == sqlTokPunct {
			switch t.text {
			case "(":
				if depth == 0 && state == fromClause && expectSource {
					// A subquery in FROM: its own whole-row tables, under its alias.
					end := sqlCloseParen(toks, i)
					behind := sqlSelectWholeRowTables(toks[i+1:min(end, len(toks))], ctes)
					name, last := alias(end+1, "")
					addSource(name, behind)
					expectSource = false
					i = max(last, end)
					continue
				}
				depth++
			case ")":
				if depth > 0 {
					depth--
				}
			case ",":
				if depth == 0 && state == fromClause {
					expectSource = true
				}
			case "*":
				if depth != 0 || state != resultList {
					break
				}
				switch {
				case sqlPunctIs(toks, i-1, ".") && i >= 2:
					qualified = append(qualified, strings.ToLower(toks[i-2].text))
				case sqlPunctIs(toks, i-1, ","), sqlWordIs(toks, i-1, "SELECT"), sqlWordIs(toks, i-1, "DISTINCT"), sqlWordIs(toks, i-1, "ALL"):
					bare = true
				}
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if t.kind == sqlTokWord {
			switch strings.ToUpper(t.text) {
			case "SELECT":
				state = resultList
				continue
			case "FROM":
				if state == resultList {
					state, expectSource = fromClause, true
				}
				continue
			case "JOIN":
				if state == fromClause {
					expectSource = true
				}
				continue
			case "WHERE", "GROUP", "HAVING", "WINDOW", "ORDER", "LIMIT":
				state = other
				continue
			case "UNION", "INTERSECT", "EXCEPT":
				flush()
				state = other
				continue
			}
		}
		if state == fromClause && expectSource {
			expectSource = false
			name, qualifiedName := t.text, false
			if sqlPunctIs(toks, i+1, ".") && i+2 < len(toks) && toks[i+2].kind != sqlTokPunct {
				name, qualifiedName = toks[i+2].text, true
				i += 2
			}
			tables := []string{name}
			if behind, cte := ctes[strings.ToLower(name)]; cte && !qualifiedName {
				tables = behind
			}
			called, last := alias(i+1, name)
			addSource(name, tables)
			addSource(called, tables)
			i = last
		}
	}
	flush()
	return out
}
