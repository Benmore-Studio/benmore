//go:build !cli

package main

// What SQL an app writes itself does differently from the generated API,
// reported as warnings by `benmore check` and by the check that follows a
// write. The API scopes rows to the caller, opens encrypted columns and
// checks workflow transitions; SQL in a flow, a hook or a cron job does none
// of that, and nothing fails when the author expected it:
//
//   - a flow for signed-in callers reads or changes a table whose access rule
//     limits its rows, and names the caller nowhere (flowCallerAdvice);
//   - a statement compares or computes with an encrypted column, which holds
//     ciphertext (sqlEncryptedColumnUses);
//   - a statement writes the state column of a workflow, so the declared
//     transitions are not checked (sqlWorkflowStateWrites).
//
// Every one may be what the author means, so none is refused. Each check
// leaves alone what it cannot read with certainty: a warning on correct SQL
// is worse than a missed one.

import (
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// appSQLAdviceFindings runs the three checks over the file just written, or
// over every file on a full check and after a write other files depend on.
func appSQLAdviceFindings(dir, writtenPath string) []CheckFinding {
	if dir == "" {
		return nil
	}
	written := strings.ToLower(appRelativeFile(dir, writtenPath))
	flowWrite := writtenPath != "" && (written == "flows.yaml" || isFlowsSubdirFile(writtenPath))
	every := writtenPath == "" || writeAffectsOtherFiles(writtenPath) || writeChangesFrameworkRoutes(writtenPath) || written == "encrypted.yaml"
	if !every && !flowWrite && written != "hooks.yaml" && written != "cron.yaml" {
		return nil
	}
	definitions, err := appMCPSchemaTableDefinitions(dir)
	if err != nil || len(definitions) == 0 {
		return nil
	}
	read := func(name string) []byte {
		data, err := readFileInRoot(dir, name)
		if err != nil {
			return nil
		}
		return data
	}
	schema := newAppSQLSchema(definitions, read("app.yaml"), read("encrypted.yaml"), read("workflows.yaml"))
	var findings []CheckFinding
	// refusal_docs.go maps each source to the key that states its rule.
	warn := func(f CheckFinding) {
		f.Severity, f.Message = "warning", f.File+": "+f.Message
		findings = append(findings, f)
	}
	statement := func(file, where, query string) {
		for _, message := range sqlEncryptedColumnUses(query, schema) {
			warn(CheckFinding{Source: "encryption", File: file, Message: where + " " + message})
		}
		for _, message := range sqlWorkflowStateWrites(query, schema) {
			warn(CheckFinding{Source: "workflows", File: file, Message: where + " " + message})
		}
	}
	if every || flowWrite {
		files := flowFilesFor(dir, "")
		if flowWrite && written != "flows.yaml" {
			files = []string{writtenPath}
		}
		for _, rel := range files {
			data, err := readFileInRoot(dir, rel)
			// An approved command has its own checks of its SQL.
			if err != nil || commandDeclarationPresent(string(data)) {
				continue
			}
			var file FlowFileGHA
			if decodeConfigYAML(data, &file) != nil || file.Jobs == nil {
				continue
			}
			name := filepath.ToSlash(rel)
			for _, job := range slices.Sorted(maps.Keys(file.Jobs)) {
				eachFlowStep(file.Jobs[job].Steps, func(s FlowStepGHA) {
					if query := flowStepSQL(s); query != "" {
						statement(name, fmt.Sprintf("job %q%s", job, stepLabel(s.ID)), query)
					}
				})
			}
			if message := flowCallerAdvice(string(data), file, schema); message != "" {
				warn(CheckFinding{Source: "flow_sql", File: name, Message: message})
			}
		}
	}
	if every || written == "hooks.yaml" {
		var hooks HooksYAML
		if data := read("hooks.yaml"); data != nil && decodeConfigYAML(data, &hooks) == nil {
			for _, section := range hooksYAMLSections(hooks) {
				for _, table := range slices.Sorted(maps.Keys(section.hooks)) {
					for _, hook := range section.hooks[table] {
						statement("hooks.yaml", section.name+" hook on "+table, hook.SQL)
					}
				}
			}
		}
	}
	if every || written == "cron.yaml" {
		// A file that does not parse is the write gate's to report.
		if cron, err := parseCronYAML(read("cron.yaml")); err == nil && cron != nil {
			for _, job := range cron.Jobs {
				var walk func(steps []FlowStep)
				walk = func(steps []FlowStep) {
					for _, s := range steps {
						statement("cron.yaml", fmt.Sprintf("job %q", job.ID), s.SQL)
						walk(s.Steps)
						walk(s.ElseSteps)
						walk(s.OnError)
					}
				}
				walk(job.Steps)
			}
		}
	}
	return findings
}

// stepLabel names a step after its job in a message, "" for one with no id.
func stepLabel(id string) string {
	if id == "" {
		return ""
	}
	return fmt.Sprintf(" step %q", id)
}

// eachFlowStep calls visit for every step, nested ones included, in file order.
func eachFlowStep(steps []FlowStepGHA, visit func(FlowStepGHA)) {
	for _, s := range steps {
		visit(s)
		eachFlowStep(s.Steps, visit)
		eachFlowStep(s.Else, visit)
		eachFlowStep(s.OnError, visit)
	}
}

// ===== The app the SQL runs in =====

// appSQLSchema is what the checks know of the app. Every table and column key
// is folded as SQLite folds an identifier.
type appSQLSchema struct {
	names     map[string]string            // table -> as declared
	columns   map[string]map[string]string // table -> column -> as declared
	access    *AccessConfig
	groupKey  string
	encrypted map[string]map[string]bool   // table -> column -> has a blind index
	states    map[string]map[string]string // table -> state column -> workflow
}

func newAppSQLSchema(definitions []crudTableDefinition, appYAML, encryptedYAML, workflowsYAML []byte) *appSQLSchema {
	s := &appSQLSchema{names: map[string]string{}, columns: map[string]map[string]string{},
		encrypted: map[string]map[string]bool{}, states: map[string]map[string]string{}}
	for _, definition := range definitions {
		fold := sqliteIdentifierFold(definition.name)
		s.names[fold], s.columns[fold] = definition.name, map[string]string{}
		for column := range definition.allColumns {
			s.columns[fold][sqliteIdentifierFold(column)] = column
		}
	}
	s.access, _ = parseAccessConfig(appYAML)
	if groups := parseGroupConfig(appYAML); groups != nil {
		s.groupKey = groups.Key
	}
	if enc := parseEncryptedFieldsConfig(encryptedYAML, appYAML); enc != nil {
		for table, fields := range enc.Fields {
			fold := sqliteIdentifierFold(table)
			s.encrypted[fold] = map[string]bool{}
			for _, field := range fields {
				s.encrypted[fold][sqliteIdentifierFold(field.Column)] = field.BlindIndex
			}
		}
	}
	if workflows, err := parseWorkflowsYAML(workflowsYAML); err == nil && workflows != nil {
		for name, workflow := range workflows.Workflows {
			if workflow == nil || workflow.Field == "" {
				continue
			}
			fold := sqliteIdentifierFold(workflow.Table)
			if s.states[fold] == nil {
				s.states[fold] = map[string]string{}
			}
			s.states[fold][sqliteIdentifierFold(workflow.Field)] = name
		}
	}
	return s
}

// scopedMode returns the access rule of (table, op) when it limits a
// signed-in caller to some of the rows, "" otherwise.
func (s *appSQLSchema) scopedMode(table string, op AccessOp) string {
	fold := sqliteIdentifierFold(table)
	columns, known := s.columns[fold]
	if !known {
		return ""
	}
	_, owner := columns["user_id"]
	_, group := columns[sqliteIdentifierFold(s.groupKey)]
	mode := s.access.ModeFor(s.names[fold], op, owner, group && s.groupKey != "")
	if mode == "self" || mode == "group" || strings.HasPrefix(mode, "member-of:") || strings.HasPrefix(mode, "owner_or_role:") {
		return mode
	}
	return ""
}

// ===== A flow that names the caller nowhere =====

// flowCallerText matches the ways a flow file spells the caller: `user.id` in
// an expression, or a bound `:user_id` / `:_group_id`.
var flowCallerText = regexp.MustCompile(`(?i)\b(user|session)\.[a-z_]|[:@$]_?(user|group)_[a-z]`)

// flowCallerWord matches the flat caller names as conditions and step values
// read them. In SQL text the same words are columns.
var flowCallerWord = regexp.MustCompile(`(?i)\b_?(user|group)_(id|email|role|roles|group_id|key)\b`)

// flowCallerAdvice is the warning for one request flow, "" when there is none.
func flowCallerAdvice(content string, file FlowFileGHA, schema *appSQLSchema) string {
	req := file.On.Request
	if req == nil || normalizeFlowAuth(req.Auth, "", nil) != "required" || strings.TrimSpace(string(req.Role)) != "" || len(req.Permissions) > 0 || flowCallerText.MatchString(content) {
		return ""
	}
	var found, tables []string
	named := false
	for _, job := range slices.Sorted(maps.Keys(file.Jobs)) {
		eachFlowStep(file.Jobs[job].Steps, func(s FlowStepGHA) {
			with := maps.Clone(s.With)
			delete(with, "query")
			if run := ghaStepRunType(s); run == "purge_current_user" || run == "revoke_user_sessions" ||
				flowCallerWord.MatchString(s.If+"\n"+flowStepWithText(with)+"\n"+flowStepWithText(map[string]any{"params": s.RawParams})) ||
				regexpInFlowExpr(flowStepSQL(s), flowCallerWord) {
				named = true
				return
			}
			for _, use := range sqlScopedTableUses(flowStepSQL(s), schema) {
				found = appendFoldUnique(found, use.text)
				tables = appendFoldUnique(tables, use.table)
			}
		})
	}
	if named || len(found) == 0 {
		return ""
	}
	predicate := "`AND user_id = :caller` with `params: { caller: '${{ user.id }}' }`"
	if schema.groupKey != "" && slices.ContainsFunc(tables, func(table string) bool {
		_, ok := schema.columns[sqliteIdentifierFold(table)][sqliteIdentifierFold(schema.groupKey)]
		return ok
	}) {
		predicate = fmt.Sprintf("`AND %s = :tenant` with `params: { tenant: '${{ user.group_id }}' }`", schema.groupKey)
	}
	return fmt.Sprintf("%s %s (`auth: required`) names the caller nowhere, and its SQL touches rows the API limits: %s. Flow SQL is not filtered by the access rule, so every signed-in user reaches every row it matches. Add the predicate the table's rule stands for, for example %s, or gate the flow with `role:` or `permissions:`. Ignore this when the rows are meant for every signed-in user.",
		strings.ToUpper(req.Method), req.Path, strings.Join(found, ", "), predicate)
}

// regexpInFlowExpr reports whether pattern matches inside a `${{ }}` of text.
func regexpInFlowExpr(text string, pattern *regexp.Regexp) bool {
	for {
		_, after, ok := strings.Cut(text, "${{")
		if !ok {
			return false
		}
		expr, rest, _ := strings.Cut(after, "}}")
		if pattern.MatchString(expr) {
			return true
		}
		text = rest
	}
}

type sqlScopedUse struct{ table, text string }

// sqlScopedTableUses lists the tables one SQL text reads, updates or deletes
// from whose access rule limits their rows. An INSERT adds the caller's own
// row and is left alone, and so is a statement that names a credential
// column: the credential decides the row (a share token, an invitation).
func sqlScopedTableUses(query string, schema *appSQLSchema) []sqlScopedUse {
	if query == "" {
		return nil
	}
	toks := sqlTokenize(query)
	for _, tok := range toks {
		if (tok.kind == sqlTokWord || tok.kind == sqlTokIdent) && appSecretColumn(nil, "", tok.text) {
			return nil
		}
	}
	var uses []sqlScopedUse
	add := func(verb, table string, op AccessOp) {
		if mode := schema.scopedMode(table, op); mode != "" {
			uses = append(uses, sqlScopedUse{table, fmt.Sprintf("%s %s (%s: %s)", verb, table, op, mode)})
		}
	}
	writes, statements := sqlWriteTargets(query)
	if len(writes) == 0 && statements == 1 {
		if tables, err := commandSQLTableInventory(query); err == nil {
			for _, table := range tables {
				add("SELECT from", table, OpRead)
			}
		}
		return uses
	}
	for _, write := range writes {
		switch write.Action {
		case "update":
			add("UPDATE", write.Table, OpUpdate)
		case "delete":
			add("DELETE from", write.Table, OpDelete)
		}
	}
	return uses
}

// ===== Encrypted columns inside SQL =====

// sqlValueFunctions are the functions that look inside a text value, so an
// encrypted column among their arguments gives an answer about the
// ciphertext. coalesce(), count() and the like pass or count the value whole
// and are not here.
var sqlValueFunctions = map[string]bool{
	"substr": true, "substring": true, "length": true, "octet_length": true, "lower": true, "upper": true,
	"trim": true, "ltrim": true, "rtrim": true, "replace": true, "instr": true, "printf": true, "format": true,
	"like": true, "glob": true, "cast": true, "concat": true, "concat_ws": true, "group_concat": true, "string_agg": true,
	"json_array": true, "json_object": true, "json_group_array": true, "json_group_object": true, "json_extract": true,
	"date": true, "time": true, "datetime": true, "julianday": true, "strftime": true, "unixepoch": true,
	"abs": true, "round": true, "sum": true, "avg": true, "total": true, "min": true, "max": true,
}

// sqlEncryptedColumnUses reports each encrypted column a SQL text compares or
// passes to a function that reads the value, outside benmore_decrypt().
func sqlEncryptedColumnUses(query string, schema *appSQLSchema) []string {
	if query == "" || len(schema.encrypted) == 0 {
		return nil
	}
	var problems []string
	for _, toks := range sqlTokenStatements(sqlTokenize(query)) {
		tables, aliases := sqlStatementTables(toks, schema)
		sealed := false
		for _, table := range tables {
			sealed = sealed || len(schema.encrypted[table]) > 0
		}
		if !sealed {
			continue
		}
		assigned := sqlAssignedColumns(toks)
		var calls []string // the function of each open parenthesis
		for i, tok := range toks {
			switch {
			case sqlPunctIs(toks, i, "("):
				call := ""
				if i > 0 && toks[i-1].kind == sqlTokWord {
					call = strings.ToLower(toks[i-1].text)
				}
				calls = append(calls, call)
				continue
			case sqlPunctIs(toks, i, ")"):
				if len(calls) > 0 {
					calls = calls[:len(calls)-1]
				}
				continue
			case tok.kind != sqlTokWord && tok.kind != sqlTokIdent, assigned[i], sqlTokenIsBoundName(toks, i), sqlWordIs(toks, i-1, "AS"):
				continue
			}
			if slices.Contains(calls, "benmore_decrypt") || slices.Contains(calls, "benmore_blind_index") {
				continue
			}
			start := i // of the possibly qualified name
			scope := tables
			if sqlPunctIs(toks, i-1, ".") && i >= 2 {
				start = i - 2
				table, ok := aliases[sqliteIdentifierFold(toks[start].text)]
				if !ok {
					continue
				}
				scope = []string{table}
			} else if sqlPunctIs(toks, i+1, ".") || sqlPunctIs(toks, i+1, "(") {
				continue
			}
			table, blind, ok := schema.encryptedColumn(tok.text, scope)
			if !ok {
				continue
			}
			use := ""
			if len(calls) > 0 && sqlValueFunctions[calls[len(calls)-1]] {
				use = calls[len(calls)-1] + "()"
			} else if op := sqlComparisonAt(toks, start, i, assigned); op != "" {
				use = "`" + op + "`"
			} else {
				continue
			}
			column := schema.columns[table][sqliteIdentifierFold(tok.text)]
			message := fmt.Sprintf("uses the encrypted column %s.%s in %s. SQL sees the stored ciphertext, so the statement runs and its answer is wrong. Write `benmore_decrypt(%s)` there",
				schema.names[table], column, use, column)
			if blind && strings.HasPrefix(use, "`") {
				message += fmt.Sprintf(", or compare the blind index for equality: `%s%s = benmore_blind_index(:value)`", column, blindColSuffix)
			}
			problems = appendFoldUnique(problems, message+".")
		}
	}
	return problems
}

// encryptedColumn resolves a column name against the tables it may belong to.
// ok is false unless every one of them that has the column encrypts it.
func (s *appSQLSchema) encryptedColumn(name string, tables []string) (table string, blind, ok bool) {
	column := sqliteIdentifierFold(name)
	for _, candidate := range tables {
		if _, has := s.columns[candidate][column]; !has {
			continue
		}
		indexed, sealed := s.encrypted[candidate][column]
		if !sealed {
			return "", false, false
		}
		table, blind, ok = candidate, indexed, true
	}
	return table, blind, ok
}

// sqlStatementTables returns the app tables a statement names, folded, and
// the table each name or alias in it stands for.
func sqlStatementTables(toks []sqlToken, schema *appSQLSchema) (tables []string, aliases map[string]string) {
	aliases = map[string]string{}
	for i := range toks {
		if toks[i].kind == sqlTokPunct || i == 0 ||
			!sqlWordIs(toks, i-1, "FROM") && !sqlWordIs(toks, i-1, "JOIN") && !sqlWordIs(toks, i-1, "UPDATE") && !sqlWordIs(toks, i-1, "INTO") && !sqlPunctIs(toks, i-1, ",") {
			continue
		}
		fold := sqliteIdentifierFold(toks[i].text)
		// After a comma the name may be a column: it counts only when a table
		// of that name exists and the token cannot be a column of the list.
		if _, known := schema.names[fold]; !known {
			continue
		}
		tables = appendFoldUnique(tables, fold)
		aliases[fold] = fold
		j := i + 1
		if sqlWordIs(toks, j, "AS") {
			j++
		}
		if j < len(toks) && (toks[j].kind == sqlTokIdent || toks[j].kind == sqlTokWord && !sqlAliasStop[strings.ToUpper(toks[j].text)] && !sqlWordIs(toks, j, "SET")) {
			aliases[sqliteIdentifierFold(toks[j].text)] = fold
		}
	}
	return tables, aliases
}

// sqlTokenIsBoundName reports a `:name`, `@name` or `$name` parameter.
func sqlTokenIsBoundName(toks []sqlToken, i int) bool {
	return strings.HasPrefix(toks[i].text, "$") ||
		(sqlPunctIs(toks, i-1, ":") || sqlPunctIs(toks, i-1, "@")) && toks[i-1].end == toks[i].start
}

// sqlAssignedColumns marks the tokens that name an assigned column: `col = `
// after SET or after a comma of the same SET list, and each name of
// `SET (a, b) = ...`.
func sqlAssignedColumns(toks []sqlToken) map[int]bool {
	assigned := map[int]bool{}
	depth, setDepth := 0, -1
	for i, tok := range toks {
		switch {
		case sqlPunctIs(toks, i, "("):
			depth++
			if setDepth == depth-1 && (sqlWordIs(toks, i-1, "SET") || sqlPunctIs(toks, i-1, ",")) {
				if end := sqlCloseParen(toks, i); sqlPunctIs(toks, end+1, "=") {
					for j := i + 1; j < end; j++ {
						assigned[j] = toks[j].kind != sqlTokPunct
					}
				}
			}
		case sqlPunctIs(toks, i, ")"):
			depth--
			if depth < setDepth {
				setDepth = -1
			}
		case sqlWordIs(toks, i, "SET"):
			setDepth = depth
		case depth == setDepth && (sqlWordIs(toks, i, "WHERE") || sqlWordIs(toks, i, "FROM") || sqlWordIs(toks, i, "RETURNING")):
			setDepth = -1
		case depth == setDepth && tok.kind != sqlTokPunct && sqlPunctIs(toks, i+1, "=") && (sqlWordIs(toks, i-1, "SET") || sqlPunctIs(toks, i-1, ",")):
			assigned[i] = true
		}
	}
	return assigned
}

// sqlComparisonAt returns the comparison a column name at toks[start:end+1]
// is an operand of, "" when there is none. IS, IS NOT and a comparison with
// the empty string hold for a sealed value too and are not reported.
func sqlComparisonAt(toks []sqlToken, start, end int, assigned map[int]bool) string {
	emptyText := func(i int) bool {
		return i >= 0 && i < len(toks) && toks[i].kind == sqlTokLiteral && toks[i].text == ""
	}
	word := func(i int) string {
		for _, op := range []string{"LIKE", "GLOB", "REGEXP", "MATCH", "BETWEEN", "IN"} {
			if sqlWordIs(toks, i, op) {
				return op
			}
		}
		return ""
	}
	// The operator after the column.
	i, not := end+1, ""
	if sqlWordIs(toks, i, "NOT") {
		i, not = i+1, "NOT "
	}
	if op := word(i); op != "" {
		return not + op
	}
	op, j := "", end+1
	for ; j < len(toks) && toks[j].kind == sqlTokPunct && strings.Contains("=<>!", toks[j].text); j++ {
		op += toks[j].text
	}
	if op != "" {
		if emptyText(j) {
			return ""
		}
		return op
	}
	// The operator before it, unless that `=` assigns.
	j = start - 1
	for ; j >= 0 && toks[j].kind == sqlTokPunct && strings.Contains("=<>!", toks[j].text); j-- {
		op = toks[j].text + op
	}
	if op == "" || j < 0 || assigned[j] || emptyText(j) || sqlPunctIs(toks, j, ")") {
		return ""
	}
	return op
}

// ===== Workflow states written with SQL =====

// sqlWhereNames reports a statement whose own WHERE names the column: an
// UPDATE of a state column then says which states it may leave.
func sqlWhereNames(toks []sqlToken, column string) bool {
	depth, where := 0, false
	for i, tok := range toks {
		switch {
		case sqlPunctIs(toks, i, "("):
			depth++
		case sqlPunctIs(toks, i, ")"):
			depth--
		case depth == 0 && sqlWordIs(toks, i, "WHERE"):
			where = true
		case depth == 0 && sqlWordIs(toks, i, "RETURNING"):
			where = false
		case where && tok.kind != sqlTokPunct && sqliteIdentifierFold(tok.text) == sqliteIdentifierFold(column):
			return true
		}
	}
	return false
}

// sqlWorkflowStateWrites reports each workflow state column an UPDATE sets
// without naming the column in its WHERE.
func sqlWorkflowStateWrites(query string, schema *appSQLSchema) []string {
	if query == "" || len(schema.states) == 0 {
		return nil
	}
	var problems []string
	for _, toks := range sqlTokenStatements(sqlTokenize(query)) {
		write, ok := sqlStatementWrite(toks)
		if !ok || write.Action != "update" {
			continue
		}
		states := schema.states[sqliteIdentifierFold(write.Table)]
		for i := range toks {
			workflow, state := states[sqliteIdentifierFold(toks[i].text)]
			if !state || !sqlAssignedColumns(toks)[i] || sqlWhereNames(toks, toks[i].text) {
				continue
			}
			problems = appendFoldUnique(problems, fmt.Sprintf("sets %s.%s, the state column of workflow %q, with its own SQL. The workflow's transitions, their `role:` and `when:` and its on_transition hooks are not applied to it. Make the move through POST /api/%s/{id}/transition, or name the allowed states in the WHERE clause (`WHERE id = :id AND %s = '<from state>'`) with `expect_rows: \"=1\"`.",
				write.Table, toks[i].text, workflow, write.Table, toks[i].text))
		}
	}
	return problems
}

// ===== Advice that needs the flow file only =====

// ghaFlowSQLWarnings is the advice about a flow's SQL steps that reads the
// flow file and nothing else (flowFileAdvisoryWarnings): a `bool` input bound
// as text, several writes with no transaction, and slow work done while the
// flow's transaction holds the write lock.
func ghaFlowSQLWarnings(content string) []string {
	var file FlowFileGHA
	if yamlUnmarshal([]byte(content), &file) != nil || file.Jobs == nil || commandDeclarationPresent(content) {
		return nil
	}
	var out []string
	for _, job := range slices.Sorted(maps.Keys(file.Jobs)) {
		steps := file.Jobs[job].Steps
		if file.On.Request != nil {
			out = append(out, flowBoolInputWarnings(job, steps, file.On.Request.Inputs)...)
		}
		out = append(out, flowWriteOrderWarnings(job, steps, file.On)...)
	}
	return out
}

// flowBoolInputWarnings names each `:name` of a SQL step that is a declared
// `type: bool` input with no `params:` entry. It binds the text 'true' or
// 'false'. A statement that holds such a literal compares with the text on
// purpose.
func flowBoolInputWarnings(job string, steps []FlowStepGHA, inputs map[string]FlowInput) []string {
	var out []string
	eachFlowStep(steps, func(s FlowStepGHA) {
		query := flowStepSQL(s)
		if query == "" {
			return
		}
		bound := map[string]any{}
		for _, params := range []any{s.RawParams, s.With["params"]} {
			if entries, ok := params.(map[string]any); ok {
				maps.Copy(bound, entries)
			}
		}
		toks := sqlTokenize(query)
		for _, tok := range toks {
			if tok.kind == sqlTokLiteral && (strings.EqualFold(tok.text, "true") || strings.EqualFold(tok.text, "false")) {
				return
			}
		}
		reported := map[string]bool{}
		for i, tok := range toks {
			name := tok.text
			if tok.kind != sqlTokWord || inputs[name].Type != "bool" || !sqlTokenIsBoundName(toks, i) || reported[name] {
				continue
			}
			if _, ok := bound[name]; ok {
				continue
			}
			reported[name] = true
			out = append(out, fmt.Sprintf("job %q%s binds the input `%s`, declared `type: bool`, straight into SQL as `:%s`. It arrives as the text 'true' or 'false', which is neither 1 nor 0. Bind it with `params: { %s: '${{ params.%s }}' }` on the step to store and compare 1 or 0.",
				job, stepLabel(s.ID), name, name, name, name))
		}
	})
	return out
}

// flowSlowStepRuns are the step types that can take seconds and need no
// database: work to keep out of a transaction, which holds the write lock.
var flowSlowStepRuns = map[string]bool{
	"compute": true, "api": true, "webhook": true, "proxy": true, "transcribe": true, "ai": true,
	"extract_text": true, "convert_to_pdf": true, "export_docx": true,
}

// flowWriteOrderWarnings looks at the writes of one job in the order they
// run. In a request flow without `transaction: true` two writes can end half
// done; in a transaction, a compute step between two writes holds the app's
// write lock while it runs. Writes with an outbound call or a sent message
// between them are left alone: a transaction would hold the lock for the call,
// and no rollback takes a message back.
func flowWriteOrderWarnings(job string, steps []FlowStepGHA, on FlowTriggerGHA) []string {
	transactional := on.Request != nil && on.Request.Transaction || on.Schedule != nil && on.Schedule.Transaction
	if !transactional && on.Request == nil {
		return nil
	}
	writes := 0          // on the longest path so far
	slowSinceWrite := "" // the slow step after the last write
	slowBetween := ""    // the slow step with a write on both sides
	computeBetween := "" // the same, for `run: compute`
	pendingCompute := "" // the compute step after the last write
	unsupported := false // a step a transaction: true flow refuses
	var walk func(steps []FlowStepGHA)
	walk = func(steps []FlowStepGHA) {
		for _, s := range steps {
			run := ghaStepRunType(s)
			switch {
			case run == "sql" || run == "sql_dynamic":
				if targets, _ := sqlWriteTargets(flowStepSQL(s)); len(targets) > 0 {
					writes++
					if slowBetween == "" {
						slowBetween = slowSinceWrite
					}
					if computeBetween == "" {
						computeBetween = pendingCompute
					}
					slowSinceWrite, pendingCompute = "", ""
				}
			case run == "parallel" || run == "serve_file":
				unsupported = true
			case (flowSlowStepRuns[run] || transactionalSendProblem(run) != "") && writes > 0:
				slowSinceWrite = run
				if run == "compute" {
					pendingCompute = strings.TrimSpace("step " + s.ID)
				}
			}
			// One branch of an `if:` runs: count the longer one.
			before := writes
			walk(s.Steps)
			taken := writes
			writes = before
			walk(s.Else)
			writes = max(writes, taken)
		}
	}
	walk(steps)
	switch {
	case transactional && computeBetween != "":
		return []string{fmt.Sprintf("job %q runs `run: compute` (%s) between two writes of a `transaction: true` flow. The transaction holds the app's write lock from its start to the commit, so every other write of the app waits while the script runs. Compute before the first write where the order allows it.", job, computeBetween)}
	case !transactional && writes > 1 && slowBetween == "" && !unsupported:
		return []string{fmt.Sprintf("job %q has %d write steps and no transaction: when a later step fails, the writes before it stay. Set `on.request.transaction: true` to keep all of them or none.", job, writes)}
	}
	return nil
}
