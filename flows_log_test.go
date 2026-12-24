//go:build !cli

package main

import (
	"strings"
	"testing"
)

// The trace names each step, what it gave by type and size, and what each
// condition decided. It never writes a value, and is off unless asked for.
func TestFlowTraceNamesShapesAndNeverValues(t *testing.T) {
	app := expectRowsApp(t)
	mustExec(t, app.DB, "INSERT INTO items (id, name, qty) VALUES (7001, 'violet-otter', 3)")
	source := responseValueFlow("", `      - id: found
        run: sql
        with: { query: "SELECT id, name FROM items WHERE id = 7001" }
      - id: shaped
        run: set
        with: { note: "violet-otter" }
      - if: ${{ steps.found.outputs.name == 'violet-otter' }}
        steps:
          - run: respond
            with: { body: { ok: true } }
`)
	quiet := captureLog(t, func() { runProbeGHAFlow(t, app, source, "{}") })
	if strings.Contains(quiet, "FLOW TRACE") {
		t.Fatalf("traced without being asked: %s", quiet)
	}
	flowTraceOn.Store(true)
	defer flowTraceOn.Store(false)
	out := captureLog(t, func() { runProbeGHAFlow(t, app, source, "{}") })
	for _, want := range []string{"/found] sql", "name: text(12)", "id: number", "/shaped] set", ": true"} {
		if !strings.Contains(out, want) {
			t.Errorf("trace lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "gave") && (strings.Contains(line, "violet-otter") || strings.Contains(line, "7001")) {
			t.Errorf("a value in the trace: %s", line)
		}
	}
}
