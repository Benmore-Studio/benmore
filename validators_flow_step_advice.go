//go:build !cli

package main

// What a flow file writes that loads and runs, and does something other than
// it reads as. flowStepValueFindings makes one walk over a file and asks here
// about each step; `benmore check`, the push of the file and the loader's log
// report the answers. None of them is refused: existing files may carry any of
// these, so each rule stays silent wherever the text can be right.

import (
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// flowJobAdvice is what the rules need to know about the job around a step.
type flowJobAdvice struct {
	file FlowFileGHA
	// steps holds the job's steps by id; an id used twice is left out.
	steps map[string]FlowStepGHA
	// names are the roots a `${{ }}` reference may read besides steps.,
	// params., user. and env.: step ids, set keys, loop variables, declared
	// inputs, path parameters and unnamed parse steps.
	names map[string]bool
	// limit is a synchronous request flow's time limit, else 0.
	limit time.Duration
	// module returns the source of a compute module ("" when unknown).
	module func(string) string
}

func newFlowJobAdvice(file FlowFileGHA, steps []FlowStepGHA, module func(string) string) *flowJobAdvice {
	a := &flowJobAdvice{file: file, steps: map[string]FlowStepGHA{}, names: map[string]bool{}, module: module}
	seen := map[string]int{}
	var walk func([]FlowStepGHA)
	walk = func(steps []FlowStepGHA) {
		for _, s := range steps {
			if s.ID != "" {
				seen[s.ID]++
				a.steps[s.ID] = s
				a.names[s.ID] = true
			}
			if s.As != "" {
				a.names[s.As] = true
			}
			switch ghaStepRunType(s) {
			case "set":
				for key := range s.With {
					a.names[key] = true
				}
			case "parse":
				if s.ID == "" {
					a.names["headers"], a.names["body"] = true, true
				}
			}
			walk(s.Steps)
			walk(s.Else)
			walk(s.OnError)
		}
	}
	walk(steps)
	for id, n := range seen {
		if n > 1 {
			delete(a.steps, id)
		}
	}
	if req := file.On.Request; req != nil {
		for name := range req.Inputs {
			a.names[name] = true
		}
		for _, name := range extractPathParams(req.Path) {
			a.names[name] = true
		}
		if !flowRunsInBackground(file.On) {
			a.limit = flowTimeoutDefault
			if d, err := parseFlowRequestTimeout(req.Timeout); err == nil && d > 0 {
				if a.limit = d; d > flowRequestTimeoutMax() {
					a.limit = flowRequestTimeoutMax()
				}
			}
		}
	}
	return a
}

// step returns the advice about one step. laterFails: a step that runs after
// this one, in an enclosing block too, can fail the transaction.
func (a *flowJobAdvice) step(s FlowStepGHA, transactional, laterFails bool) []string {
	var out []string
	add := func(problem string) {
		if problem != "" && !slices.Contains(out, problem) {
			out = append(out, problem)
		}
	}
	runType := ghaStepRunType(s)
	if transactional {
		add(transactionalSendProblem(runType))
	}
	for _, e := range flowStepExprs(s) {
		for _, problem := range a.expression(e) {
			add(problem)
		}
	}
	switch runType {
	case "email":
		add(emailTemplateNameProblem(s.With))
	case "api":
		add(apiMethodProblem(s.With))
		for _, problem := range signPipeProblems(s.With) {
			add(problem)
		}
	case "webhook":
		if s.With["body"] == nil && s.With["payload"] == nil {
			add("this `run: webhook` has no `body:` and no `payload:`, so it sends every request field, every step output and the caller's `user` row (email and profile fields) to that address. Write `payload:` with the fields the receiver needs.")
		}
	case "delete_upload":
		if transactional && laterFails {
			add("`run: delete_upload` removes the file at once and a rollback does not bring it back: when a later step of this `transaction: true` flow fails, the row comes back without its file. Move the step after the other work, with only the row's DELETE and the answer behind it, or `run: enqueue` a flow that deletes the file after COMMIT.")
		}
	case "compute":
		a.computeArgs(s, add)
	case "respond":
		add(a.jsonColumnBodyProblem(s))
	case "sql":
		add(sqlNumberLiteralProblem(ghaStepSQLText(s)))
	}
	if timeout := flowStepTimeout(s); a.limit > 0 && timeout > a.limit {
		add(fmt.Sprintf("the step's `timeout:` (%s) is longer than the flow's own time limit (%s), which ends the flow first. Raise `on.request.timeout` (at most %s) to at least the step's timeout, or add `mode: async` so the flow runs in the background.", timeout, a.limit, flowRequestTimeoutMax()))
	}
	return out
}

// flowStepTimeout is the time a step may take: its own `timeout:`, else
// `with.timeout`.
func flowStepTimeout(s FlowStepGHA) time.Duration {
	if flowStepKeyTable[ghaStepRunType(s)].block {
		return 0
	}
	if d := parseFlexDuration(s.Timeout); d > 0 {
		return d
	}
	return withDuration(s.With, "timeout")
}

// flowExprText is one expression of a step as written: the inside of a
// `${{ }}`, or a whole condition.
type flowExprText struct {
	text      string
	condition bool
}

// signRecipeKeys are the `sign:` keys whose templates use the signer's own
// pipes (signer_recipe_pipes.go) instead of a flow value's.
var signRecipeKeys = []string{"compute", "headers", "query", "before"}

func flowStepExprs(s FlowStepGHA) []flowExprText {
	var out []flowExprText
	condition := func(text string) {
		if strings.TrimSpace(text) != "" {
			out = append(out, flowExprText{text, true})
		}
	}
	values := func(text string) {
		for _, expr := range ghaWrittenExprs(text) {
			out = append(out, flowExprText{strings.TrimSpace(expr), false})
		}
	}
	condition(s.If)
	with := maps.Clone(s.With)
	if cond, ok := with["success_when"].(string); ok && ghaStepRunType(s) == "api" {
		condition(cond)
		delete(with, "success_when")
	}
	if sign, ok := with["sign"].(map[string]any); ok {
		sign = maps.Clone(sign)
		for _, key := range signRecipeKeys {
			delete(sign, key)
		}
		with["sign"] = sign
	}
	values(s.ForEach)
	values(s.Query)
	values(flowStepWithText(map[string]any{"params": s.RawParams}))
	values(flowStepWithText(with))
	return out
}

var (
	// flowExprCallRe finds a function call where an operand begins.
	flowExprCallRe = regexp.MustCompile(`(?:^|[!(|&=<>,])\s*([A-Za-z_]\w*)\(`)
	// flowExprEnvIndexRe finds an env value picked by another value.
	flowExprEnvIndexRe = regexp.MustCompile(`(?:^|[^\w.])env(?:\[|\.\$?\{\{)`)
)

// expression judges one expression of a step.
func (a *flowJobAdvice) expression(e flowExprText) []string {
	bare := flowExprWithoutQuoted(e.text)
	if flowExprEnvIndexRe.MatchString(bare) {
		return []string{fmt.Sprintf("`%s` picks an env value by another value, which has no value when the step runs: an env name is written out in the flow. For a fixed set use one step per name, each behind its own `if:`, or bind each `${{ env.NAME }}` and choose in SQL with CASE.", truncate(e.text, 120))}
	}
	tree, err := parseCondExpr(e.text)
	if err != nil {
		// An expression with operators that does not parse is refused by
		// ghaValueExpressionViolation and ghaDeadConditionViolation.
		if !e.condition && flowValueExprUsesOperators(e.text) {
			return nil
		}
		if strings.Contains(bare, "??") {
			return []string{fmt.Sprintf("`%s` uses `??`, which is not an operator here, so the reference has no value when the step runs. Write a fallback with `||` (`${{ params.note || '' }}`).", truncate(e.text, 120))}
		}
		if m := flowExprCallRe.FindStringSubmatch(bare); m != nil {
			return []string{fmt.Sprintf("`%s` calls %s(), and a `${{ }}` value has no functions, so it has no value when the step runs. Use a pipe (`${{ params.name | trim }}`), or compute the value in SQL or a `run: compute` step.", truncate(e.text, 120), m[1])}
		}
		return nil
	}
	var out []string
	var walk func(*condExpr)
	walk = func(n *condExpr) {
		if n == nil {
			return
		}
		switch n.kind {
		case condRef:
			out = append(out, a.reference(n)...)
		case condCmp:
			out = append(out, a.wholeResultComparison(e, n.left, n.right)...)
		}
		walk(n.left)
		walk(n.right)
	}
	walk(tree)
	return out
}

// reference judges one reference: the names of its pipes, and a root that has
// no value.
func (a *flowJobAdvice) reference(ref *condExpr) []string {
	var out []string
	for _, pipe := range splitOutsideQuotes(ref.ref, "|")[1:] {
		name, _, _ := strings.Cut(strings.TrimSpace(pipe), ":")
		name = strings.TrimSpace(name)
		if slices.Contains(valuePipeNames, name) {
			continue
		}
		out = append(out, fmt.Sprintf("`| %s` on `%s` is not a pipe, so the value passes through unchanged. The pipes are %s.", truncate(name, 60), ref.src, strings.Join(valuePipeNames, ", ")))
	}
	req := a.file.On.Request
	if req == nil {
		return append(out, a.computeResultField(ref.src)...)
	}
	root, rest, _ := strings.Cut(ref.src, ".")
	at := root + "." + rest
	if root == "request" && !a.names[root] {
		if next, field, ok := strings.Cut(rest, "."); ok {
			root, rest = next, field
		}
	}
	// A signed webhook's body is the sender's: it may well have a field of
	// this name.
	if rest != "" && !a.names[root] && req.Verify == nil && !strings.HasPrefix(at, "steps.") {
		switch root {
		case "headers":
			out = append(out, fmt.Sprintf("`%s` has no value: request headers are read by a step. Add `- id: head` with `run: parse` and `with: { source: headers }`, then read `${{ steps.head.outputs.<Header> }}`.", at))
		case "body", "query":
			if root == "body" || strings.HasPrefix(at, "request.") {
				out = append(out, fmt.Sprintf("`%s` has no value unless the request itself sends a field named `%s`: request fields are read as `${{ params.%s }}`.", at, strings.Split(at, ".")[0], rest))
			}
		}
	}
	return append(out, a.computeResultField(ref.src)...)
}

// flowWholeResultRe matches a reference to everything a step returned.
var flowWholeResultRe = regexp.MustCompile(`^steps\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs(?:\.rows|\.first|\.\*)?$`)

// wholeRowsRef returns the SQL step a reference names when it reads the step's
// whole result.
func (a *flowJobAdvice) wholeRowsRef(ref *condExpr) (string, bool) {
	if ref == nil || ref.kind != condRef || strings.Contains(ref.ref, "|") {
		return "", false
	}
	m := flowWholeResultRe.FindStringSubmatch(ref.src)
	if m == nil {
		return "", false
	}
	s, known := a.steps[m[1]]
	return m[1], known && flowRunTypeCountsRows(ghaStepRunType(s))
}

// wholeResultComparison names a comparison of a query's whole result with
// true, false or null. The result compares as its JSON text, so the comparison
// gives the same answer for every result. With `null` that is so only in a
// condition of one comparison: in a longer expression null equals a result
// that is not there.
func (a *flowJobAdvice) wholeResultComparison(e flowExprText, left, right *condExpr) []string {
	for _, side := range [][2]*condExpr{{left, right}, {right, left}} {
		id, ok := a.wholeRowsRef(side[0])
		if !ok || side[1] == nil || side[1].kind != condLit {
			continue
		}
		word := "null"
		switch v := side[1].lit.(type) {
		case bool:
			word = fmt.Sprint(v)
		case nil:
			if !e.condition || conditionUsesExpressionSyntax(ghaIfToFlowCondition(e.text)) {
				continue
			}
		default:
			continue
		}
		return []string{fmt.Sprintf("`%s` compares the rows of step %q with the word `%s`: a list never equals it, so the answer is the same whatever the query returned. Test for rows with `${{ steps.%s.outputs.rows }}`, for none with `${{ !steps.%s.outputs.rows }}`.", truncate(strings.TrimSpace(e.text), 120), id, word, id, id)}
	}
	return nil
}

var flowComputeAliasRe = regexp.MustCompile(`^steps\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.(rows|first)(?:[.\[]|$)`)

// computeResultField names `steps.<id>.outputs.rows` and `.first` on a compute
// step whose function returns an object with a field of that name. The two
// names stand for the step's whole result and its first item, whatever the
// step type, so the field is never read. A function that returns a list is
// read through them as intended.
func (a *flowJobAdvice) computeResultField(src string) []string {
	m := flowComputeAliasRe.FindStringSubmatch(src)
	if m == nil {
		return nil
	}
	s, known := a.steps[m[1]]
	if !known || ghaStepRunType(s) != "compute" || !a.computeReturnsField(s, m[2]) {
		return nil
	}
	means := map[string]string{"rows": "the whole returned value", "first": "the first item of the returned value"}[m[2]]
	return []string{fmt.Sprintf("`steps.%s.outputs.%s` is %s of a compute step, not the field `%s` its function returns. Read the field as `${{ %s.%s }}`, or give it another name.", m[1], m[2], means, m[2], m[1], m[2])}
}

func (a *flowJobAdvice) computeReturnsField(s FlowStepGHA, field string) bool {
	module, _ := s.With["module"].(string)
	return slices.Contains(returnedObjectKeys(a.module(module)), field)
}

// computeArgs names a query's whole result that reaches a compute argument
// through `| default:`, which turns it into text. A module that parses its
// argument expects that text.
func (a *flowJobAdvice) computeArgs(s FlowStepGHA, add func(string)) {
	module, _ := s.With["module"].(string)
	source := a.module(module)
	if source == "" || strings.Contains(source, "JSON.parse") {
		return
	}
	for _, expr := range ghaWrittenExprs(flowStepWithText(map[string]any{"args": s.With["args"]})) {
		tree, err := parseCondExpr(expr)
		if err != nil || tree.kind != condRef {
			continue
		}
		parts := splitOutsideQuotes(tree.ref, "|")
		if len(parts) < 2 {
			continue
		}
		if name, _, _ := splitPipeNameArg(parts[1]); name != "default" {
			continue
		}
		whole := *tree
		whole.ref = parts[0]
		if _, ok := a.wholeRowsRef(&whole); ok {
			add(fmt.Sprintf("`${{ %s }}` in `args:` reaches the function as JSON text, not as a list or an object: every pipe turns a value into text. Write the fallback with `||` (`${{ %s || '' }}`), which keeps the value.", strings.TrimSpace(expr), tree.src))
		}
	}
}

// emailTemplateNameProblem names a `template:` that holds a reference. The name
// is looked up as written.
func emailTemplateNameProblem(with map[string]any) string {
	name, _ := with["template"].(string)
	if !strings.Contains(normalizeGHARefs(name), "{{") {
		return ""
	}
	return fmt.Sprintf("`with.template: %s` %s", strings.TrimSpace(name), emailTemplateNameAdvice)
}

// emailTemplateNameAdvice ends the warning above and the step's own error.
const emailTemplateNameAdvice = "is a file name read as written; `${{ }}` is not filled in there, so the step fails every time and sends nothing. Write one email step per template, each behind its own `if:`, or one template that branches on a `data:` value."

// apiMethodProblem names an api `method:` no request can be sent with.
func apiMethodProblem(with map[string]any) string {
	method, ok := with["method"].(string)
	if !ok || strings.TrimSpace(method) == "" {
		return ""
	}
	if strings.Contains(method, "{{") {
		return fmt.Sprintf("`with.method: %s` is read as written; `${{ }}` is not filled in there, so the call fails every time. Use one api step per method, each behind its own `if:`.", strings.TrimSpace(method))
	}
	if strings.ContainsFunc(method, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) }) {
		return fmt.Sprintf("`with.method: %q` is not an HTTP method, so the call fails every time. Write one of %s.", method, strings.Join([]string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead}, ", "))
	}
	return ""
}

// signPipeProblems names pipes an inline `sign:` recipe uses that the signer
// does not have: the step fails with "unknown pipe" when it runs.
func signPipeProblems(with map[string]any) []string {
	sign, _ := with["sign"].(map[string]any)
	inline := map[string]any{}
	for _, key := range signRecipeKeys {
		if v, ok := sign[key]; ok {
			inline[key] = v
		}
	}
	var out []string
	for _, expr := range signTemplateExprs(normalizeGHARefs(flowStepWithText(inline))) {
		parts := splitPipes(expr)
		for _, part := range parts[min(1, len(parts)):] {
			name, _, _ := splitPipeArg(part)
			if _, known := pipes[name]; !known {
				out = append(out, fmt.Sprintf("`| %s` in `sign:` is not a pipe of a signing recipe, so the call fails before anything is sent. The pipes there are %s.", truncate(name, 60), strings.Join(knownPipes(), ", ")))
			}
		}
	}
	return out
}

// signTemplateExprs returns the outermost `{{ }}` expressions of a signing
// template, reading nested ones (inside a quoted pipe argument) as evalTemplate
// does.
func signTemplateExprs(text string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i+1 < len(text); i++ {
		switch text[i : i+2] {
		case "{{":
			if depth == 0 {
				start = i + 2
			}
			depth++
			i++
		case "}}":
			if depth == 1 {
				out = append(out, strings.TrimSpace(text[start:i]))
			}
			depth = max(depth-1, 0)
			i++
		}
	}
	return out
}

// flowStepFailsAfterDelete reports a step whose failure after a
// `delete_upload` would roll the row back without its file. Deleting the row,
// setting values and answering are the steps the pattern ends with.
func flowStepFailsAfterDelete(s FlowStepGHA) bool {
	switch ghaStepRunType(s) {
	// An erasure flow deletes the files first: the purge ends the account whose
	// uploads they are (api(at:"auth.account_erasure_files")).
	case "set", "respond", "redirect", "delete_upload", "purge_current_user":
		return false
	case "if", "for_each":
		return slices.ContainsFunc(s.Steps, flowStepFailsAfterDelete) || slices.ContainsFunc(s.Else, flowStepFailsAfterDelete)
	case "sql":
		writes, statements := sqlWriteTargets(ghaStepSQLText(s))
		return len(writes) != statements || slices.ContainsFunc(writes, func(w sqlWrite) bool { return w.Action != "delete" })
	}
	return true
}

// jsonColumnBodyProblem names a respond body that is one reference to a column
// SQL builds as JSON: the column is text, so the caller gets a JSON string.
func (a *flowJobAdvice) jsonColumnBodyProblem(s FlowStepGHA) string {
	if contentType, _ := respondHeadersFromWith(s.With); contentType != "" {
		return ""
	}
	body, ok := respondBodyValue(s.With).(string)
	if !ok {
		return ""
	}
	expr := wholeTemplateRef(strings.TrimSpace(body))
	m := stepOutputRefRe.FindStringSubmatch(expr)
	if m == nil || m[0] != expr {
		return ""
	}
	column := m[2] + m[3] + m[4]
	source, known := a.steps[m[1]]
	if !known || ghaStepRunType(source) != "sql" {
		return ""
	}
	fn := sqlColumnJSONFunction(ghaStepSQLText(source), column)
	if fn == "" {
		return ""
	}
	return fmt.Sprintf("the body is one reference to `%s`, which the query builds as text with %s(): the caller gets a JSON string with that text in it, not the list or object. Add `content_type: application/json` to send the text as the JSON it is, or put the reference in a map (`body: { %s: \"${{ %s }}\" }`).", column, fn, column, expr)
}

// sqlColumnJSONFunction is the JSON function whose result a SELECT returns as
// the named column, or "".
func sqlColumnJSONFunction(query, column string) string {
	statements := sqlTokenStatements(sqlTokenize(query))
	if len(statements) != 1 {
		return ""
	}
	toks := statements[0]
	verb := sqlStatementVerbIndex(toks)
	if verb >= len(toks) || !strings.EqualFold(toks[verb].text, "SELECT") {
		return ""
	}
	for _, item := range sqlResultItems(toks[verb+1:], true) {
		if len(item) < 4 || item[0].kind != sqlTokWord || item[1].text != "(" {
			continue
		}
		fn := strings.ToLower(item[0].text)
		if !slices.Contains([]string{"json_group_array", "json_group_object", "json_object", "json_array"}, fn) {
			continue
		}
		// The call is the whole column: its bracket closes right before the
		// column's name.
		depth, end := 0, 0
		for i, t := range item[1:] {
			if t.kind != sqlTokPunct {
				continue
			}
			if t.text == "(" {
				depth++
			} else if t.text == ")" {
				if depth--; depth == 0 {
					end = i + 1
					break
				}
			}
		}
		name, named := sqlResultColumnName(item)
		if named && strings.EqualFold(name, column) && len(item)-end <= 3 {
			return fn
		}
	}
	return ""
}

// sqlOperandNeighbor are the operators that bind tighter than a comparison: a
// `:name` or literal next to one is part of a longer operand.
var sqlOperandNeighbor = map[string]bool{"|": true, "+": true, "-": true, "*": true, "/": true, "%": true, "&": true, "<": true, ">": true, "~": true, ".": true, "(": true}

// sqlNumberLiteralProblem names a `:name` compared with a quoted number. A
// value that reads as a number is bound as one, SQLite converts neither side of
// such a comparison, and a number never equals text.
func sqlNumberLiteralProblem(query string) string {
	if !strings.Contains(query, ":") || !strings.Contains(query, "'") {
		return ""
	}
	toks := sqlTokenize(query)
	punct := func(i int, text string) bool {
		return i >= 0 && i < len(toks) && toks[i].kind == sqlTokPunct && toks[i].text == text
	}
	word := func(i int, text string) bool {
		return i >= 0 && i < len(toks) && toks[i].kind == sqlTokWord && strings.EqualFold(toks[i].text, text)
	}
	number := func(i int) bool {
		if i < 0 || i >= len(toks) || toks[i].kind != sqlTokLiteral {
			return false
		}
		_, text := sqlBindValue(toks[i].text).(string)
		return !text
	}
	// tight reports a neighbor that makes the operand longer than one token. A
	// bracket opening before it is a group, one after it a call.
	tight := func(i int, before bool) bool {
		if i < 0 || i >= len(toks) {
			return false
		}
		if word(i, "COLLATE") {
			return true
		}
		return toks[i].kind == sqlTokPunct && sqlOperandNeighbor[toks[i].text] && !(before && toks[i].text == "(")
	}
	found := func(name, literal string) string {
		return fmt.Sprintf("the query compares `:%s` with the text '%s', which is never equal: a value that reads as a number is bound as a number, and SQLite does not convert it for a quoted literal. Write `:%s = %s`, or `CAST(:%s AS TEXT) = '%s'` when the value can also be text.", name, literal, name, literal, name, literal)
	}
	for i := 0; i+1 < len(toks); i++ {
		if !punct(i, ":") || toks[i+1].kind != sqlTokWord || toks[i+1].start != toks[i].end {
			continue
		}
		name, next := toks[i+1].text, i+2
		if tight(i-1, true) {
			// `'3' = :p` ends in the comparison itself; anything else tight
			// makes `:p` part of a longer operand.
			continue
		}
		// :p = '3', :p == '3', :p != '3', :p <> '3'
		at := -1
		switch {
		case punct(next, "=") && punct(next+1, "="):
			at = next + 2
		case punct(next, "="):
			at = next + 1
		case punct(next, "!") && punct(next+1, "="), punct(next, "<") && punct(next+1, ">"):
			at = next + 2
		}
		if at >= 0 && number(at) && !tight(at+1, false) {
			return found(name, toks[at].text)
		}
		// '3' = :p
		if punct(i-1, "=") && !tight(next, false) {
			lit := i - 2
			if punct(lit, "=") || punct(lit, "!") {
				lit--
			}
			if number(lit) && !tight(lit-1, true) {
				return found(name, toks[lit].text)
			}
		}
		// :p IN ('3', ...)
		in := next
		if word(in, "NOT") {
			in++
		}
		if word(in, "IN") && punct(in+1, "(") {
			for j := in + 2; j < len(toks) && !punct(j, ")") && !punct(j, "("); j++ {
				if number(j) && (punct(j-1, ",") || punct(j-1, "(")) && (punct(j+1, ",") || punct(j+1, ")")) {
					return found(name, toks[j].text)
				}
			}
		}
		// CASE :p WHEN '3'
		if word(i-1, "CASE") && word(next, "WHEN") {
			for j, depth := next, 0; j < len(toks) && depth >= 0; j++ {
				switch {
				case word(j, "CASE"):
					depth++
				case word(j, "END"):
					depth--
				case depth == 0 && word(j, "WHEN") && number(j+1) && word(j+2, "THEN"):
					return found(name, toks[j+1].text)
				}
			}
		}
	}
	return ""
}

// flowIdentityInputProblems names declared inputs whose names the runtime owns:
// the caller's own value is bound under them and a request never supplies one.
func flowIdentityInputProblems(req *FlowRequestTrigger) []string {
	if req == nil {
		return nil
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(req.Inputs)) {
		if !flowInputDefaultReserved(name) {
			continue
		}
		effect := "what the request sends under it is ignored"
		if req.Inputs[name].Required {
			effect = "`required: true` refuses every request with 422"
		}
		owner := "is set from the signed-in caller"
		if !flowJobIdentityKey(name) {
			owner = "is a name the flow owns"
		}
		out = append(out, fmt.Sprintf("flows.yaml: input %q %s and is never taken from the request, so %s. Give the input another name (`target_user_id`) and check that the caller may act on it.", name, owner, effect))
	}
	return out
}

// computeModuleSource reads the module of a compute step the way the runtime
// finds it, through the app's root. "" when dir is unknown or there is none.
func computeModuleSource(dir string) func(string) string {
	cache := map[string]string{}
	return func(module string) string {
		if dir == "" || module == "" || strings.Contains(module, "..") {
			return ""
		}
		if source, ok := cache[module]; ok {
			return source
		}
		cache[module] = ""
		for _, rel := range computeModuleFiles(module) {
			if data, err := readFileInRoot(dir, filepath.FromSlash(rel)); err == nil {
				cache[module] = string(data)
				break
			}
		}
		return cache[module]
	}
}

var returnedObjectRe = regexp.MustCompile(`(?:\breturn\s*\(?|=>\s*\()\s*\{`)

// returnedObjectKeys lists the keys of the object literals a script returns
// (`return { rows, total: 1 }`, `=> ({ rows })`), at their own level.
func returnedObjectKeys(source string) []string {
	var keys []string
	for _, at := range returnedObjectRe.FindAllStringIndex(source, -1) {
		depth, keyNext := 1, true
		for i := at[1]; i < len(source) && depth > 0; i++ {
			c := source[i]
			switch {
			case strings.HasPrefix(source[i:], "//"):
				if end := strings.IndexByte(source[i:], '\n'); end >= 0 {
					i += end
				} else {
					i = len(source)
				}
			case strings.HasPrefix(source[i:], "/*"):
				if end := strings.Index(source[i:], "*/"); end >= 0 {
					i += end + 1
				} else {
					i = len(source)
				}
			case c == '\'' || c == '"' || c == '`':
				j := i + 1
				for j < len(source) && source[j] != c {
					if source[j] == '\\' {
						j++
					}
					j++
				}
				if keyNext && depth == 1 && j < len(source) {
					keys = append(keys, source[i+1:j])
				}
				i, keyNext = j, false
			case c == '{' || c == '(' || c == '[':
				depth, keyNext = depth+1, false
			case c == '}' || c == ')' || c == ']':
				depth--
			case c == ',' && depth == 1:
				keyNext = true
			case keyNext && depth == 1 && condIdentStart(c):
				j := i
				for j < len(source) && (condIdentStart(source[j]) || source[j] >= '0' && source[j] <= '9') {
					j++
				}
				keys = append(keys, source[i:j])
				i, keyNext = j-1, false
			case c != ' ' && c != '\t' && c != '\n' && c != '\r':
				keyNext = false
			}
		}
	}
	return keys
}
