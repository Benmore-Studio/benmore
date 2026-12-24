//go:build !cli

package main

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// The SQL an app writes itself, outside the generated API, for the checks
// that read it: a flow job's `sql` steps, a hooks.yaml event and table's
// `sql:` entries, a cron.yaml job's inline steps.

type appSQLKind string

const (
	appSQLFlow appSQLKind = "flow"
	appSQLHook appSQLKind = "hook"
	appSQLCron appSQLKind = "cron"
)

// appSQLUnit is what runs together: one job, or the hooks of one event and
// table.
type appSQLUnit struct {
	Kind  appSQLKind
	File  string
	Name  string // `job "close"`, `on_insert hook on orders`
	ID    string // the job's id; "" for a hook
	Texts []appSQLText
}

// appSQLText is one SQL text and the step it stands in.
type appSQLText struct{ Where, SQL string }

// appSQLSources names what appSQLUnits reads.
type appSQLSources struct {
	flowFiles   []string
	hooks, cron bool
}

// allAppSQL is every source of dir.
func allAppSQL(dir string) appSQLSources {
	return appSQLSources{flowFiles: flowFilesFor(dir, ""), hooks: true, cron: true}
}

// appSQLUnits lists the units of sources in file and name order. A file that
// does not parse is the write gate's to report.
func appSQLUnits(dir string, sources appSQLSources) []appSQLUnit {
	var units []appSQLUnit
	for _, rel := range sources.flowFiles {
		data, err := readFileInRoot(dir, rel)
		var file FlowFileGHA
		if err != nil || commandDeclarationPresent(string(data)) || decodeConfigYAML(data, &file) != nil {
			continue // an approved command's writes have their own audit rows
		}
		units = append(units, flowSQLUnits(filepath.ToSlash(rel), file)...)
	}
	if sources.hooks {
		var hooks HooksYAML
		if data := readAppFileOrNil(dir, "hooks.yaml"); data != nil && decodeConfigYAML(data, &hooks) == nil {
			units = append(units, hookSQLUnits(hooks)...)
		}
	}
	if sources.cron {
		if cron, err := parseCronYAML(readAppFileOrNil(dir, "cron.yaml")); err == nil {
			units = append(units, cronSQLUnits(cron)...)
		}
	}
	return units
}

// flowStepSQL is the text of a `run: sql` or `run: sql_dynamic` step, "" for
// any other step.
func flowStepSQL(s FlowStepGHA) string {
	if run := ghaStepRunType(s); run != "sql" && run != "sql_dynamic" {
		return ""
	}
	if q, ok := s.With["query"].(string); ok && q != "" {
		return q
	}
	return s.Query
}

func flowSQLUnits(name string, file FlowFileGHA) []appSQLUnit {
	var units []appSQLUnit
	for _, job := range slices.Sorted(maps.Keys(file.Jobs)) {
		unit := appSQLUnit{Kind: appSQLFlow, File: name, Name: fmt.Sprintf("job %q", job), ID: job}
		var walk func(path string, steps []FlowStepGHA)
		walk = func(path string, steps []FlowStepGHA) {
			for i, s := range steps {
				here := fmt.Sprintf("%s[%d]", path, i)
				if s.ID != "" {
					here = fmt.Sprintf("%q", s.ID)
				}
				if query := flowStepSQL(s); query != "" {
					unit.Texts = append(unit.Texts, appSQLText{"step " + here, query})
				}
				walk(here+".steps", s.Steps)
				walk(here+".else", s.Else)
				walk(here+".on_error", s.OnError)
			}
		}
		walk("steps", file.Jobs[job].Steps)
		units = append(units, unit)
	}
	return units
}

// hooksYAMLSection is one event of a hooks.yaml file.
type hooksYAMLSection struct {
	name  string
	hooks map[string][]HookEntryYAML
}

// hooksYAMLSections lists the events of a hooks.yaml file, in one order.
func hooksYAMLSections(hooks HooksYAML) []hooksYAMLSection {
	return []hooksYAMLSection{
		{"before_insert", hooks.BeforeInsert}, {"before_update", hooks.BeforeUpdate}, {"before_delete", hooks.BeforeDelete},
		{"on_insert", hooks.OnInsert}, {"on_update", hooks.OnUpdate}, {"on_delete", hooks.OnDelete},
	}
}

func hookSQLUnits(hooks HooksYAML) []appSQLUnit {
	var units []appSQLUnit
	for _, section := range hooksYAMLSections(hooks) {
		for _, table := range slices.Sorted(maps.Keys(section.hooks)) {
			unit := appSQLUnit{Kind: appSQLHook, File: "hooks.yaml", Name: section.name + " hook on " + table}
			for i, hook := range section.hooks[table] {
				if hook.SQL != "" {
					unit.Texts = append(unit.Texts, appSQLText{fmt.Sprintf("entry %d", i+1), hook.SQL})
				}
			}
			units = append(units, unit)
		}
	}
	return units
}

// cronSQLUnits keeps the jobs' file order. A job that names a flow runs that
// flow's steps, which the flow file's own units hold.
func cronSQLUnits(cfg *CronConfig) []appSQLUnit {
	if cfg == nil {
		return nil
	}
	var units []appSQLUnit
	for _, job := range cfg.Jobs {
		unit := appSQLUnit{Kind: appSQLCron, File: "cron.yaml", Name: fmt.Sprintf("job %q", job.ID), ID: job.ID}
		var walk func(steps []FlowStep)
		walk = func(steps []FlowStep) {
			for _, s := range steps {
				if s.SQL != "" {
					unit.Texts = append(unit.Texts, appSQLText{fmt.Sprintf("sql %d", len(unit.Texts)+1), s.SQL})
				}
				walk(s.Steps)
				walk(s.ElseSteps)
				walk(s.OnError)
			}
		}
		walk(job.Steps)
		units = append(units, unit)
	}
	return units
}

// unauditedTables is the app tables the unit's SQL writes while none of it
// inserts a row into the audit log. Writes to framework tables do not count.
func (u appSQLUnit) unauditedTables() []string {
	var tables []string
	for _, text := range u.Texts {
		writes, _ := sqlWriteTargets(text.SQL)
		for _, w := range writes {
			switch {
			case strings.EqualFold(w.Table, auditLogTable):
				if w.Action == "insert" {
					return nil
				}
			case !frameworkOwnedTableName(w.Table):
				tables = appendFoldUnique(tables, w.Table)
			}
		}
	}
	return tables
}

// sqlUsesColumn reports whether one statement of query names column as a
// column of table. An unqualified name counts only when sharedBy holds for no
// other table the statement names: there it may be that table's column.
func sqlUsesColumn(query, table, column string, sharedBy func(table string) bool) bool {
	return slices.ContainsFunc(sqlTokenStatements(sqlTokenize(query)), func(toks []sqlToken) bool {
		return sqlStatementUsesColumn(toks, table, column, sharedBy)
	})
}

func sqlStatementUsesColumn(toks []sqlToken, table, column string, sharedBy func(string) bool) bool {
	name := func(i int) string {
		if i < 0 || i >= len(toks) || toks[i].kind != sqlTokWord && toks[i].kind != sqlTokIdent {
			return ""
		}
		return sqliteIdentifierFold(toks[i].text)
	}
	table, column = sqliteIdentifierFold(table), sqliteIdentifierFold(column)
	// Where a table stands: after FROM, JOIN, INTO, UPDATE or a comma, with
	// the alias that may follow it.
	qualifiers, others := map[string]bool{}, false
	for i := range toks {
		after := sqlWordIs(toks, i-1, "FROM") || sqlWordIs(toks, i-1, "JOIN") || sqlWordIs(toks, i-1, "INTO") || sqlWordIs(toks, i-1, "UPDATE") || sqlPunctIs(toks, i-1, ",")
		if name(i) == "" || sqlPunctIs(toks, i+1, ".") || !after && !sqlPunctIs(toks, i-1, ".") {
			continue
		}
		if name(i) != table {
			others = others || after && sharedBy(name(i))
			continue
		}
		qualifiers[table] = true
		next := i + 1
		if sqlWordIs(toks, next, "AS") {
			next++
		}
		if alias := name(next); alias != "" {
			qualifiers[alias] = true
		}
	}
	if len(qualifiers) == 0 {
		return false
	}
	// A result column named so (`... AS note ORDER BY note`) is not the
	// table's column either.
	for i := range toks {
		others = others || name(i) == column && sqlWordIs(toks, i-1, "AS")
	}
	for i := range toks {
		if name(i) != column || sqlPunctIs(toks, i+1, "(") || sqlPunctIs(toks, i+1, ".") || sqlWordIs(toks, i-1, "AS") {
			continue
		}
		switch {
		case sqlPunctIs(toks, i-1, "."):
			if qualifiers[name(i-2)] {
				return true
			}
		case sqlPunctIs(toks, i-1, ":") || sqlPunctIs(toks, i-1, "@") || sqlPunctIs(toks, i-1, "$") || sqlPunctIs(toks, i-1, "{"):
			// a bound value or a template reference of that name
		case !others:
			return true
		}
	}
	return false
}

// undeclaredColumnUses names, for each live column neither schema.prisma nor
// a migrations/ file of the app makes, the flow, hook and cron SQL that uses
// it: that SQL works on this database and fails on one built from the source.
// A leftover column nothing uses is not worth a line.
func undeclaredColumnUses(dir string, drifts []SchemaDrift) []CheckFinding {
	extra := slices.DeleteFunc(slices.Clone(drifts), func(d SchemaDrift) bool { return d.Kind != "extra_column" })
	if len(extra) == 0 {
		return nil
	}
	schema := readLoadRefSchema(loadRefSource{dir: dir})
	if schema == nil {
		return nil
	}
	units := appSQLUnits(dir, allAppSQL(dir))
	var findings []CheckFinding
	for _, d := range extra {
		if !schema.missingColumn(d.Table, d.Column) {
			continue // a migration adds it, on every database
		}
		sharedBy := func(table string) bool { return schema.judged(table) && !schema.missingColumn(table, d.Column) }
		for _, unit := range units {
			var steps []string
			for _, text := range unit.Texts {
				if sqlUsesColumn(text.SQL, d.Table, d.Column, sharedBy) {
					steps = append(steps, text.Where)
				}
			}
			if len(steps) == 0 {
				continue
			}
			findings = append(findings, CheckFinding{Severity: "warning", Source: "drift", File: unit.File, Message: fmt.Sprintf(
				"%s.%s exists only in this database, not in schema.prisma; the SQL of %s, %s, uses it and fails on a database that never had it (a new instance, `benmore test`, prod after a promote). Declare the field in schema.prisma, or take the column out of the SQL.",
				d.Table, d.Column, unit.Name, strings.Join(steps, ", "))})
		}
	}
	return findings
}
