//go:build !cli

package main

import (
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
)

// app.yaml `audit: { mask: { <table>: [<column>, ...] } }`: columns whose
// values the audit log records as "[hidden]" (redactAuditHiddenFields). The
// row, the actor and the names of the changed fields are still recorded:
// there is no way to leave a table out of the log (rule 23a).

// auditMask holds the masked columns by folded table and column name, and
// what the section says that cannot be honoured.
type auditMask struct {
	columns  map[string]map[string]bool
	entries  []auditMaskEntry
	problems []string
}

type auditMaskEntry struct{ table, column string }

// parseAuditMask reads the `audit:` section. A part it cannot read is a
// problem (refused at write time, logged at load) and never drops the rest.
func parseAuditMask(section any) auditMask {
	mask := auditMask{columns: map[string]map[string]bool{}}
	problem := func(format string, args ...any) {
		mask.problems = append(mask.problems, "app.yaml: audit"+fmt.Sprintf(format, args...))
	}
	const shape = "`audit: { mask: { patients: [diagnosis_note] } }`: per table, the columns whose values the audit log records as \"[hidden]\""
	if section == nil {
		return mask
	}
	keys, ok := section.(map[string]any)
	if !ok {
		problem(" must be a mapping. Write %s.", shape)
		return mask
	}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if key != "mask" {
			problem(".%s is not read. The one key is mask, %s. Every table the app has is audited; none can be left out.", key, shape)
		}
	}
	if keys["mask"] == nil {
		return mask
	}
	tables, ok := keys["mask"].(map[string]any)
	if !ok {
		problem(".mask must be a mapping of table to a list of columns. Write %s.", shape)
		return mask
	}
	for _, table := range slices.Sorted(maps.Keys(tables)) {
		list, ok := tables[table].([]any)
		if !ok {
			problem(".mask.%s must be a list of column names. Write %s.", table, shape)
			continue
		}
		for _, item := range list {
			column, ok := item.(string)
			column = strings.TrimSpace(column)
			if !ok || column == "" {
				problem(".mask.%s must be a list of column names; %s is not one.", table, writtenValue(item))
				continue
			}
			t := sqliteIdentifierFold(table)
			if mask.columns[t] == nil {
				mask.columns[t] = map[string]bool{}
			}
			mask.columns[t][sqliteIdentifierFold(column)] = true
			mask.entries = append(mask.entries, auditMaskEntry{table, column})
		}
	}
	return mask
}

// masks reports whether key, a column of table or the `old_<column>` delta an
// update event carries, is recorded without its value.
func (m auditMask) masks(table, key string) bool {
	columns := m.columns[sqliteIdentifierFold(table)]
	if len(columns) == 0 {
		return false
	}
	key = sqliteIdentifierFold(key)
	return columns[key] || columns[strings.TrimPrefix(key, "old_")]
}

// auditMaskViolation is the write gate for the section: its shape, then each
// name against the schema, because a misspelled column would go on being
// recorded. "" when it is clean.
func auditMaskViolation(appDir, content string) string {
	var raw map[string]any
	if decodeConfigYAML([]byte(content), &raw) != nil {
		return "" // parseAppConfigDocument reports it
	}
	mask := parseAuditMask(raw["audit"])
	problems := mask.problems
	var schema *loadRefSchema
	if appDir != "" && len(mask.entries) > 0 {
		schema = readLoadRefSchema(loadRefSource{dir: appDir, written: "app.yaml", content: content})
	}
	if schema != nil {
		for _, e := range mask.entries {
			switch {
			case !schema.hasTable(e.table):
				problems = append(problems, fmt.Sprintf("app.yaml: audit.mask names the table %q, which is not a table of this app (tables in schema.prisma: %s).", e.table, schema.tableList))
			case schema.missingColumn(e.table, e.column):
				problems = append(problems, fmt.Sprintf("app.yaml: audit.mask.%s names %q, but %s has no such column (columns in schema.prisma: %s). A misspelled name leaves the real column's values in the audit log.", e.table, e.column, e.table, schema.columnList(e.table)))
			}
		}
	}
	return strings.Join(slices.Compact(problems), "\n")
}

// logAuditMaskProblems says at every load what of the section is not honoured.
func logAuditMaskProblems(app *App) {
	design := app.designConfig()
	if design == nil {
		return
	}
	for _, msg := range design.AuditMask.problems {
		log.Printf("AUDIT MASK NOT RUNNING: %s", msg)
	}
}
