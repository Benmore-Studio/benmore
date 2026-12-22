//go:build !cli

package main

import (
	"fmt"
	"strings"
	"testing"
)

// A reference that is not in code used to leave a `?` nothing reads there and
// its argument in the list, so each later value bound one place too early: a
// request value reached the place of the signed-in user's id. In a flow, a
// value in a comment could also end the comment.
func TestSQLReferencesBindOnlyWhereSQLiteReadsThem(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE sheets (owner INTEGER, body TEXT)`)
	mustExec(t, app.DB, `INSERT INTO sheets VALUES (7, 'mine'), (9, 'theirs')`)
	for query, want := range map[string]string{
		"SELECT body FROM sheets -- by :q\nWHERE owner = :uid":                               "mine",
		"SELECT body FROM sheets -- it's {{q}}\nWHERE owner = {{uid}}":                       "mine",
		"SELECT body FROM sheets /* '{{q}}' */ WHERE owner = {{uid}}":                        "mine",
		"SELECT body FROM sheets WHERE ':q' <> '' AND owner = :uid":                          "mine",
		"SELECT body FROM sheets WHERE '%{{q}}%' = '%9%' AND owner = {{uid}}":                "mine",
		"SELECT body FROM sheets WHERE 'it''s {{q}}' = 'it''s 9' AND owner = {{uid}}":        "mine",
		"SELECT body FROM sheets WHERE owner = {{uid}} -- AND body = '{{evil}}'":             "mine",
		"SELECT body FROM sheets WHERE owner = {{uid}} /* '{{evil2}}' */":                    "mine",
		"SELECT body || '{{quote}}' FROM sheets WHERE owner = {{uid}}":                       "mine' OR 1 --",
		"SELECT body || '''{{quote}}''' FROM sheets WHERE owner = {{uid}}":                   "mine'' OR 1 --'",
		"SELECT body FROM sheets WHERE '{{q}}' = '9' AND '\\' <> :q AND owner = {{uid}}":     "mine",
		"SELECT body FROM sheets WHERE owner = {{uid}} AND '{{q}}{{uid}}' = '97' -- {{q}}\n": "mine",
	} {
		values := map[string]string{"q": "9", "uid": "7", "evil": "x\nOR 1 --", "evil2": "*/ OR 1 --", "quote": "' OR 1 --"}
		data := map[string]any{}
		for k, v := range values {
			data[k] = v
		}
		run := func(kind, text string, args []any) {
			rows, err := queryRowsWith(app.DB, text, args...)
			if err != nil {
				t.Errorf("%s %q: %v", kind, query, err)
				return
			}
			var got []string
			for _, row := range rows {
				for _, v := range row {
					got = append(got, fmt.Sprint(v))
				}
			}
			if strings.Join(got, ",") != want {
				t.Errorf("%s %q read %v, want %s (%q %v)", kind, query, got, want, text, args)
			}
		}
		ctx := &FlowContext{App: app, Data: data, Params: values}
		text, args := interpolateCtxSafe(query, ctx)
		run("flow", text, args)
		if missing := ctx.takeMissingRefs(); len(missing) > 0 {
			t.Errorf("flow %q reports %v missing", query, missing)
		}
		text, args = interpolateRowSafeValues(query, data)
		run("hook", text, args)
	}

	// SQLite takes no parameter in a quoted name, and an unresolved reference
	// in a comment is not one the step needs.
	step := func(query string) error {
		return executeStep(&FlowContext{App: app, Data: map[string]any{"q": "9"}, Params: map[string]string{}}, &FlowStep{Type: "sql", SQL: query})
	}
	for _, query := range []string{`SELECT body FROM sheets WHERE body = "{{q}}"`, "SELECT 1 AS [{{q}}]", "SELECT 1 AS `{{q}}`"} {
		if err := step(query); err == nil || !strings.Contains(err.Error(), "quoted name") {
			t.Errorf("%s answered %v", query, err)
		}
	}
	if err := step("SELECT body FROM sheets -- {{gone}}"); err != nil {
		t.Errorf("a reference in a comment stopped the step: %v", err)
	}
}
