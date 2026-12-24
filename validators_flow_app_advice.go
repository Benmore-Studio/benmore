//go:build !cli

package main

// Warnings about a flow that need the app around it: the schema its SQL reads,
// the hooks and data-event flows its writes do not start, the cron jobs and
// flows that run it, and the compute modules it names
// (validators_compute_modules.go). What a flow file says on its own is judged
// in validators_flow_step_advice.go.

import (
	"database/sql"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// flowAppWarnings makes one load of the app's flows and one walk over their
// steps. A write of a flow file is judged alone; a write of a file other files
// depend on, of hooks.yaml or of cron.yaml judges every flow.
func flowAppWarnings(dir, writtenPath string) []CheckFinding {
	written := ""
	if writtenPath != "" {
		written = strings.ToLower(appRelativeFile(dir, writtenPath))
	}
	oneFlow := writtenPath != "" && isFlowsSubdirFile(writtenPath)
	if written != "" && bundleSourceChange(filepath.ToSlash(filepath.Clean(appRelativeFile(dir, writtenPath)))) {
		return computeModuleWriteWarnings(dir, filepath.ToSlash(filepath.Clean(appRelativeFile(dir, writtenPath))))
	}
	if written != "" && !oneFlow && !writeAffectsOtherFiles(writtenPath) && written != "hooks.yaml" && written != "cron.yaml" {
		return nil
	}
	flows := LoadFlowsGHA(dir)
	// Files that do not parse are the write gate's to report.
	cron, _ := parseCronYAML(readAppFileOrNil(dir, "cron.yaml"))
	var findings []CheckFinding
	warn := func(file, message string) {
		if file == "" {
			file = "flows.yaml"
		}
		findings = append(findings, CheckFinding{Severity: "warning", Source: "flows", File: file, Message: file + ": " + message})
	}
	compiler := newFlowSQLCompiler(dir, flows, cron)
	defer compiler.close()
	skipped := newFlowSkippedHooks(dir, flows)
	background := newFlowBackgroundRuns(flows, cron)
	modules := newComputeModuleChecker(dir)
	for i := range flows {
		f := &flows[i]
		if f.Command != nil || oneFlow && !strings.EqualFold(f.Source, written) {
			continue
		}
		if message := background.warning(f); message != "" {
			warn(f.Source, fmt.Sprintf("flow %q %s", f.Name, message))
		}
		for _, message := range skipped.warnings(f) {
			warn(f.Source, message)
		}
		for _, message := range compiler.stepProblems(f.Steps) {
			warn(f.Source, fmt.Sprintf("flow %q %s", f.Name, message))
		}
		for _, use := range flowComputeUses(f.Steps) {
			_, problems := modules.problemsOf(use)
			for _, message := range problems {
				warn(f.Source, fmt.Sprintf("flow %q: %s", f.Name, message))
			}
		}
	}
	if cron != nil && !oneFlow {
		for _, job := range cron.Jobs {
			for _, message := range compiler.stepProblems(job.Steps) {
				warn("cron.yaml", fmt.Sprintf("job %q %s", job.ID, message))
			}
			// A push of cron.yaml shows only its own file's findings.
			if written == "cron.yaml" && job.Flow != "" {
				for i := range flows {
					if flows[i].Name == job.Flow {
						if message := background.warning(&flows[i]); message != "" {
							warn("cron.yaml", fmt.Sprintf("flow %q %s", job.Flow, message))
						}
					}
				}
			}
		}
	}
	return findings
}

// computeModuleWriteWarnings names, on a file of static/ just written, what now
// keeps a compute module that includes it from running.
func computeModuleWriteWarnings(dir, rel string) []CheckFinding {
	modules := newComputeModuleChecker(dir)
	var findings []CheckFinding
	for _, f := range LoadFlowsGHA(dir) {
		for _, use := range flowComputeUses(f.Steps) {
			file, problems := modules.problemsOf(use)
			if len(problems) == 0 || file != rel && !slices.Contains(modules.tree.affectedEntries(rel), modules.tree.abs(file)) {
				continue
			}
			for _, message := range problems {
				findings = append(findings, CheckFinding{Severity: "warning", Source: "flows", File: rel, Message: fmt.Sprintf("%s: flow %q: %s", rel, f.Name, message)})
			}
		}
	}
	return findings
}

// walkFlowSteps visits every step of a list, at any depth.
func walkFlowSteps(steps []FlowStep, visit func(*FlowStep)) {
	for i := range steps {
		visit(&steps[i])
		walkFlowSteps(steps[i].Steps, visit)
		walkFlowSteps(steps[i].ElseSteps, visit)
		walkFlowSteps(steps[i].OnError, visit)
	}
}

// ---- flows whose answer is not what it reads as ----

// flowBackgroundRuns knows which flows run with no request to answer.
type flowBackgroundRuns struct {
	cron     map[string]string // flow name -> cron.yaml job
	enqueued map[string]string // flow name -> flow that queues it
}

func newFlowBackgroundRuns(flows []Flow, cron *CronConfig) *flowBackgroundRuns {
	b := &flowBackgroundRuns{cron: map[string]string{}, enqueued: map[string]string{}}
	if cron != nil {
		for _, job := range cron.Jobs {
			if job.Flow != "" && b.cron[job.Flow] == "" {
				b.cron[job.Flow] = job.ID
			}
		}
	}
	for i := range flows {
		walkFlowSteps(flows[i].Steps, func(s *FlowStep) {
			if s.Enqueue != nil && b.enqueued[s.Enqueue.Flow] == "" {
				b.enqueued[s.Enqueue.Flow] = flows[i].Name
			}
		})
	}
	return b
}

// warning is what a flow's respond steps do that they do not read as, or "".
func (b *flowBackgroundRuns) warning(f *Flow) string {
	const noOp = "a respond or redirect step does nothing and does not stop later steps. Put the later work inside an `if:` block that runs only when needed."
	fallsThrough := scheduledResponseFallsThrough(f.Steps)
	switch {
	case f.Async && flowHasRespondStep(f.Steps):
		return "is `mode: async` but has a respond:/redirect: step. It is a no-op because the caller already received 202 and a job_id. Signal completion by writing a row or notification the client can read."
	case (f.Trigger.Type == "cron" || f.Trigger.Type == "queue") && fallsThrough:
		return "runs in the background. A respond or redirect step does nothing here and does not stop later steps. Put the later work inside an `if:` block that runs only when needed."
	case b.cron[f.Name] != "" && fallsThrough:
		return fmt.Sprintf("also runs from the cron.yaml job %q, where %s", b.cron[f.Name], noOp)
	case b.enqueued[f.Name] != "" && fallsThrough:
		return fmt.Sprintf("is also queued by flow %q (`run: enqueue`), where %s", b.enqueued[f.Name], noOp)
	case f.Trigger.Type == "http" && !f.Async && b.cron[f.Name] == "" && b.enqueued[f.Name] == "":
		if condition := flowUnansweredCondition(f.Steps); condition != "" {
			return fmt.Sprintf("answers only when `%s` holds. Otherwise the steps end with no respond and the caller gets a 500 `flow_no_response`. Add an `else:` with a respond, or a last respond with no `if:`.", condition)
		}
	}
	return ""
}

// flowStepAlwaysAnswers reports a step after which the caller always has an answer.
func flowStepAlwaysAnswers(s *FlowStep) bool {
	switch s.Type {
	case "respond", "redirect", "serve_file", "proxy":
		return true
	case "if":
		return slices.ContainsFunc(s.Steps, answersFlowStep) && slices.ContainsFunc(s.ElseSteps, answersFlowStep)
	}
	return false
}

func answersFlowStep(s FlowStep) bool { return flowStepAlwaysAnswers(&s) }

// flowUnansweredCondition is the condition of the one `if:` that holds all of
// a flow's answers and has no other branch that answers, or "". Two separate
// `if:` blocks may well be each other's opposite, a loop may be known to run,
// and an answering on_error handler may be the other way out: none of those is
// reported.
func flowUnansweredCondition(steps []FlowStep) string {
	var gate *FlowStep
	rowsAsserted := map[string]bool{}
	for i := range steps {
		s := &steps[i]
		if flowStepAlwaysAnswers(s) || flowHasAnswer(s.OnError) {
			return ""
		}
		if s.ExpectRows != "" {
			rowsAsserted[s.Name] = true
		}
		if !flowHasAnswer(s.Steps) && !flowHasAnswer(s.ElseSteps) {
			continue
		}
		if gate != nil || s.Type != "if" {
			return ""
		}
		gate = s
	}
	if gate == nil {
		return ""
	}
	for name := range rowsAsserted {
		if name != "" && strings.Contains(gate.Condition, name) {
			return ""
		}
	}
	// A branch that answers on some of its own paths names the inner gate.
	for _, branch := range [][]FlowStep{gate.Steps, gate.ElseSteps} {
		if flowHasAnswer(branch) && !slices.ContainsFunc(branch, answersFlowStep) {
			return flowUnansweredCondition(branch)
		}
	}
	condition := strings.TrimSpace(gate.Condition)
	if flowHasAnswer(gate.ElseSteps) {
		condition = "!(" + condition + ")"
	}
	return truncate(condition, 160)
}

// flowHasAnswer reports whether any step, at any depth, can answer.
func flowHasAnswer(steps []FlowStep) bool {
	found := false
	walkFlowSteps(steps, func(s *FlowStep) {
		found = found || slices.Contains([]string{"respond", "redirect", "serve_file", "proxy"}, s.Type)
	})
	return found
}

// ---- writes that start no hook ----

// flowSkippedHooks knows what a write through the generated API starts and a
// flow's own SQL does not.
type flowSkippedHooks struct {
	hooks HooksYAML
	flows []Flow
	byFor map[string]*Flow
}

func newFlowSkippedHooks(dir string, flows []Flow) *flowSkippedHooks {
	h := &flowSkippedHooks{flows: flows, byFor: map[string]*Flow{}}
	if data := readAppFileOrNil(dir, "hooks.yaml"); data != nil && decodeConfigYAML(data, &h.hooks) != nil {
		h.hooks = HooksYAML{}
	}
	for i := range flows {
		h.byFor[flows[i].Name] = &flows[i]
	}
	return h
}

func (h *flowSkippedHooks) entries(when, action string) map[string][]HookEntryYAML {
	return map[string]map[string][]HookEntryYAML{
		"on_insert": h.hooks.OnInsert, "on_update": h.hooks.OnUpdate, "on_delete": h.hooks.OnDelete,
		"before_insert": h.hooks.BeforeInsert, "before_update": h.hooks.BeforeUpdate, "before_delete": h.hooks.BeforeDelete,
	}[when+"_"+action]
}

// warnings names, per table a flow writes with its own SQL, the hooks and
// data-event flows that do not run for those rows. What the flow does itself is
// left out: a hook that emails is no news to a flow that emails.
func (h *flowSkippedHooks) warnings(f *Flow) []string {
	type write struct {
		sqlWrite
		sets map[string]string
	}
	var writes []write
	walkFlowSteps(f.Steps, func(s *FlowStep) {
		if s.Type != "sql" {
			return
		}
		for _, statement := range sqlTokenStatements(sqlTokenize(s.SQL)) {
			if w, ok := sqlStatementWrite(statement); ok {
				writes = append(writes, write{w, sqlUpdateSetColumns(statement)})
			}
		}
	})
	if len(writes) == 0 {
		return nil
	}
	own := h.effects(f.Steps, map[string]bool{f.Name: true})
	// A flow that does some of it itself was written with the rest in mind.
	covered := func(effects map[string]bool) bool {
		for effect := range effects {
			if own[effect] {
				return true
			}
		}
		return false
	}
	type skipped struct{ before, after []string }
	byTable := map[string]*skipped{}
	add := func(list *[]string, name string) {
		if !slices.Contains(*list, name) {
			*list = append(*list, name)
		}
	}
	for _, w := range writes {
		// A flow started by the table's own events does not start itself.
		if strings.HasPrefix(f.Trigger.Type, "on_") && strings.EqualFold(f.Trigger.Table, w.Table) {
			continue
		}
		s := byTable[w.Table]
		if s == nil {
			s = &skipped{}
		}
		for _, when := range []string{"before", "on"} {
			for _, entry := range h.entries(when, w.Action)[w.Table] {
				if covered(hookEntryEffects(entry)) || !hookWhenReads(entry.When, w.sets) {
					continue
				}
				if when == "before" {
					add(&s.before, "before_"+w.Action)
				} else {
					add(&s.after, "`on_"+w.Action+"` hook")
				}
			}
		}
		for i := range h.flows {
			event := &h.flows[i]
			if event.Name == f.Name || event.Trigger.Type != "on_"+w.Action || event.Trigger.Table != w.Table || covered(h.effects(event.Steps, map[string]bool{event.Name: true})) || own["flow:"+event.Name] || !h.mayRun(event.Steps, w.sets) {
				continue
			}
			add(&s.after, fmt.Sprintf("flow %q", event.Name))
		}
		if len(s.before) > 0 || len(s.after) > 0 {
			byTable[w.Table] = s
		}
	}
	var out []string
	for _, table := range slices.Sorted(maps.Keys(byTable)) {
		s := byTable[table]
		message := fmt.Sprintf("flow %q writes %s with its own SQL", f.Name, table)
		if len(s.before) > 0 {
			message += fmt.Sprintf(", so the checks in hooks.yaml `%s` for %s are not applied to these rows", strings.Join(s.before, "` and `"), table)
		}
		if len(s.after) > 0 {
			joint := ", so"
			if len(s.before) > 0 {
				joint = ", and"
			}
			message += joint + " these do not run for them: " + strings.Join(s.after, ", ")
		}
		out = append(out, message+". Hooks and data-event flows start only for writes through the generated API. If the flow needs them, do the same in it: add the step here or `run: enqueue` the flow.")
	}
	return out
}

// effects are what a step list does that a hook could do too: it sends, calls
// out, notifies, or writes a table. A queued flow counts with its own effects.
// mayRun reports whether an event flow does something for a write: a step with
// an effect has no condition, or one that could hold (hookWhenReads).
func (h *flowSkippedHooks) mayRun(steps []FlowStep, sets map[string]string) bool {
	for i := range steps {
		if len(h.effects(steps[i:i+1], map[string]bool{})) > 0 && hookWhenReads(steps[i].Condition, sets) {
			return true
		}
	}
	return false
}

func (h *flowSkippedHooks) effects(steps []FlowStep, seen map[string]bool) map[string]bool {
	out := map[string]bool{}
	walkFlowSteps(steps, func(s *FlowStep) {
		switch s.Type {
		case "email", "sms", "notify":
			out[s.Type] = true
		case "api", "webhook":
			out["call"] = true
		case "ws", "broadcast":
			out["room"] = true
		case "sql":
			for _, w := range sqlWritesOf(s.SQL) {
				out["write:"+w.Table] = true
			}
		case "enqueue":
			if s.Enqueue == nil {
				return
			}
			out["flow:"+s.Enqueue.Flow] = true
			if queued := h.byFor[s.Enqueue.Flow]; queued != nil && !seen[queued.Name] {
				seen[queued.Name] = true
				maps.Copy(out, h.effects(queued.Steps, seen))
			}
		}
	})
	return out
}

func sqlWritesOf(query string) []sqlWrite {
	writes, _ := sqlWriteTargets(query)
	return writes
}

func hookEntryEffects(e HookEntryYAML) map[string]bool {
	out := map[string]bool{}
	for effect, present := range map[string]bool{"call": e.Webhook != "", "notify": e.Notify != "", "email": e.Email != nil, "room": e.WS != nil, "sms": e.SMS != nil} {
		if present {
			out[effect] = true
		}
	}
	for _, w := range sqlWritesOf(e.SQL) {
		out["write:"+w.Table] = true
	}
	return out
}

// hookWhenReads reports whether a hook's condition could be about a write: it
// has none, the write is not an UPDATE with a plain column list, or the
// condition names a column the UPDATE sets. A condition that compares that
// column with other text than the UPDATE writes is about another change.
func hookWhenReads(when string, sets map[string]string) bool {
	if strings.TrimSpace(when) == "" || len(sets) == 0 {
		return true
	}
	literals, named, before := map[string]bool{}, []string{}, false
	for _, tok := range sqlTokenize(when) {
		name := strings.ToLower(tok.text)
		if tok.kind == sqlTokLiteral {
			literals[tok.text] = true
			continue
		}
		if _, set := sets[name]; set {
			named = append(named, name)
		}
		if _, set := sets[strings.TrimPrefix(name, "old_")]; set {
			before = true
		}
	}
	for _, name := range named {
		if sets[name] == "" || literals[sets[name]] || len(literals) == 0 {
			return true
		}
	}
	return before && len(named) == 0
}

// sqlUpdateSetColumns maps each column an UPDATE sets, lower-cased, to the
// text literal written to it, "" for any other value; nil for any other
// statement.
func sqlUpdateSetColumns(toks []sqlToken) map[string]string {
	verb := sqlStatementVerbIndex(toks)
	if verb >= len(toks) || !strings.EqualFold(toks[verb].text, "UPDATE") {
		return nil
	}
	out := map[string]string{}
	depth, inSet := 0, false
	for i := verb; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.kind == sqlTokPunct && t.text == "(":
			depth++
		case t.kind == sqlTokPunct && t.text == ")":
			depth--
		case depth > 0:
		case t.kind == sqlTokWord && strings.EqualFold(t.text, "SET"):
			inSet = true
		case t.kind == sqlTokWord && (strings.EqualFold(t.text, "WHERE") || strings.EqualFold(t.text, "FROM") || strings.EqualFold(t.text, "RETURNING")):
			return out
		case inSet && i+1 < len(toks) && toks[i+1].text == "=" && (strings.EqualFold(toks[i-1].text, "SET") || toks[i-1].text == ","):
			literal := ""
			if i+2 < len(toks) && toks[i+2].kind == sqlTokLiteral && (i+3 == len(toks) || toks[i+3].text == "," || toks[i+3].kind == sqlTokWord) {
				literal = toks[i+2].text
			}
			out[strings.ToLower(t.text)] = literal
		}
	}
	return out
}

// ---- SQL the schema cannot run ----

// flowSQLCompiler prepares an app's SQL against its schema files, in an
// in-memory database (whenSchemaDB). It never opens the app's own database.
type flowSQLCompiler struct {
	db *sql.DB
	// elsewhere holds what the app may add to a table outside its schema
	// files: the text of its migrations, of DDL in its flows and jobs, and of
	// computed.yaml. A column named there is not judged.
	elsewhere string
}

func newFlowSQLCompiler(dir string, flows []Flow, cron *CronConfig) *flowSQLCompiler {
	c := &flowSQLCompiler{db: whenSchemaDB(dir)}
	if c.db == nil {
		return c
	}
	var text strings.Builder
	addDDL := func(steps []FlowStep) {
		walkFlowSteps(steps, func(s *FlowStep) {
			if flowSQLDDLRe.MatchString(s.SQL) {
				text.WriteString(strings.ToLower(s.SQL) + "\n")
			}
		})
	}
	for i := range flows {
		addDDL(flows[i].Steps)
	}
	if cron != nil {
		for _, job := range cron.Jobs {
			addDDL(job.Steps)
		}
	}
	text.WriteString(strings.ToLower(string(readAppFileOrNil(dir, "computed.yaml"))) + "\n")
	files, _ := filepath.Glob(filepath.Join(dir, "migrations", "*.sql"))
	for _, file := range files {
		text.WriteString(strings.ToLower(string(readAppFileOrNil(dir, path.Join("migrations", filepath.Base(file))))) + "\n")
	}
	c.elsewhere = text.String()
	return c
}

func (c *flowSQLCompiler) close() {
	if c.db != nil {
		c.db.Close()
	}
}

var flowSQLDDLRe = regexp.MustCompile(`(?i)\b(create|alter|drop)\s+(temp\s+|temporary\s+|virtual\s+)?(table|view)\b`)

// stepProblems prepares each `run: sql` statement of a step list. Text the
// runtime substitutes into the statement (sql_dynamic) is not SQL yet and is
// left out.
func (c *flowSQLCompiler) stepProblems(steps []FlowStep) []string {
	if c.db == nil {
		return nil
	}
	var out []string
	walkFlowSteps(steps, func(s *FlowStep) {
		if s.Type != "sql" {
			return
		}
		problem := c.problem(s.SQL)
		if problem == "" {
			return
		}
		where := "has a SQL step"
		if name := flowStepDisplayName(s.Name); name != "" {
			where = fmt.Sprintf("step %q", name)
		}
		message := fmt.Sprintf("%s: the query cannot run on the app's schema: %s. Compare its columns with schema.prisma, or push the schema change first.", where, problem)
		if !slices.Contains(out, message) {
			out = append(out, message)
		}
	})
	return out
}

var flowSQLMissingColumnRe = regexp.MustCompile(`(?:no such column: |has no column named )(\S+)`)

// problem is what SQLite says about a query whose tables the schema files
// declare, or "". Only errors the text alone decides are reported: a column no
// file declares, a statement that does not parse, and a VALUES list of the
// wrong length. A missing table or function, or a statement that creates what
// it uses, cannot be judged here.
func (c *flowSQLCompiler) problem(query string) string {
	text, ok := sqlWithBindMarks(query)
	if !ok {
		return ""
	}
	toks := sqlTokenize(text)
	statements := sqlTokenStatements(toks)
	for _, statement := range statements {
		verb := sqlStatementVerbIndex(statement)
		if verb >= len(statement) || !slices.Contains([]string{"SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "VALUES"}, strings.ToUpper(statement[verb].text)) {
			return ""
		}
	}
	for _, table := range ExtractTableRefs(text) {
		// The framework adds columns to its own tables at start.
		if strings.HasPrefix(table, "_benmore_") || strings.HasPrefix(table, "sqlite_") {
			return ""
		}
	}
	for _, statement := range statements {
		stmt, err := c.db.Prepare(text[statement[0].start:statement[len(statement)-1].end])
		if err == nil {
			stmt.Close()
			continue
		}
		message := err.Error()
		if m := flowSQLMissingColumnRe.FindStringSubmatch(message); m != nil {
			column := strings.ToLower(m[1][strings.LastIndex(m[1], ".")+1:])
			if strings.HasSuffix(column, "_blind") || strings.Contains(c.elsewhere, column) {
				return ""
			}
			return message
		}
		for _, decided := range []string{"syntax error", "incomplete input", "unrecognized token", "values for ", "values were supplied"} {
			if strings.Contains(message, decided) {
				return message
			}
		}
		return ""
	}
	return ""
}

// sqlWithBindMarks is a flow query with each `{{ }}` reference in its code
// written as the `?` it is bound as; one inside a string literal stays text.
// ok is false for a reference in a quoted name, which stops the step itself.
func sqlWithBindMarks(query string) (string, bool) {
	kinds := sqlTemplateKinds(query, nil)
	if len(kinds) != len(query) {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(query); {
		n := sqlTemplateRefLen(query, i)
		switch {
		case n > 0 && kinds[i] == sqlCode:
			b.WriteString(" ? ")
			i += n
			continue
		case n > 0 && kinds[i].quoted() && kinds[i] != sqlInSingleQuote:
			return "", false
		}
		b.WriteByte(query[i])
		i++
	}
	return b.String(), true
}
