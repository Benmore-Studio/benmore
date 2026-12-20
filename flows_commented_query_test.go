//go:build !cli

package main

import "testing"

func TestCommentedFlowSQL(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	for _, kind := range []string{"sql", "sql_dynamic"} {
		for _, query := range []string{"-- note\nSELECT '/*keep*/' AS label", " /* header */ -- second\nWITH sample AS (SELECT '/*keep*/' AS label) SELECT label FROM sample"} {
			ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}
			if err := executeStep(ctx, &FlowStep{Type: kind, Name: "found", SQL: query}); err != nil {
				t.Fatal(err)
			}
			rows, ok := ctx.Data["found"].([]map[string]any)
			if !ok || len(rows) != 1 || rows[0]["label"] != "/*keep*/" {
				t.Errorf("%s: %q returned %#v", kind, query, ctx.Data["found"])
			}
		}
	}
}
