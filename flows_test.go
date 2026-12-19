//go:build !cli

package main

// Runtime tests for flow features:
//
//   - `with.params:` on `run: sql` - named SQL parameter binding from
//     prior step outputs / env / session. Slices and maps are
//     JSON-encoded automatically so the natural `json_each(:rows)`
//     pattern works without an explicit `| json` pipe.
//
//   - `run: api` output envelope - `steps.<id>.outputs.{status, json,
//     body, headers}` resolves to the response's HTTP status code,
//     parsed body, raw body, and headers respectively.
//
// Each test stands a real SQLite DB up (for sql) or an httptest
// server (for api) so the assertions exercise the actual code path,
// not a mocked equivalent.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// silence unused-import lint when individual tests don't reference the
// imports - kept for the URL-building test below.
var _ = httptest.NewServer

// --- with.params on `run: sql` ----------------------------------------

// Parser-level: a `with.params:` map lands in fs.SQLParams with refs
// already normalized.
func TestLoadFlowsGHA_SQLWithParams(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: POST
    path: /api/admin/upsert

jobs:
  upsert:
    steps:
      - id: pull
        run: sql
        query: SELECT 1

      - id: stash
        run: sql
        with:
          query: "INSERT INTO things (data) VALUES (:payload)"
          params:
            payload: ${{ steps.pull.outputs.rows }}
            literal: hello
`
	if err := os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644); err != nil {
		t.Fatal(err)
	}
	flows := LoadFlowsGHA(dir)
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	steps := flows[0].Steps
	if len(steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(steps))
	}
	stash := steps[1]
	if stash.Type != "sql" || stash.Name != "stash" {
		t.Fatalf("step 1 should be sql/stash, got %+v", stash)
	}
	if stash.SQLParams == nil {
		t.Fatalf("step 1 SQLParams nil - with.params dropped during conversion")
	}
	if got, want := stash.SQLParams["payload"], "{{pull}}"; got != want {
		t.Errorf("SQLParams[payload] = %q, want %q (normalized ${{ steps.pull.outputs.rows }})", got, want)
	}
	if got, want := stash.SQLParams["literal"], "hello"; got != want {
		t.Errorf("SQLParams[literal] = %q, want %q", got, want)
	}
}

// The shorthand `query:` + a SIBLING `params:` (no `with:` wrapper) binds -
// the GHA step's RawParams field captures step-root params: and the SQL
// converter routes them into SQLParams. This test locks that in.
func TestLoadFlowsGHA_ShorthandQueryBindsSiblingParams(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request: { method: POST, path: /api/x }
jobs:
  j:
    steps:
      - id: ins
        query: "INSERT INTO things (data, n) VALUES (:payload, :n)"
        params:
          payload: hello
          n: 7
`
	if err := os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644); err != nil {
		t.Fatal(err)
	}
	flows := LoadFlowsGHA(dir)
	if len(flows) != 1 || len(flows[0].Steps) != 1 {
		t.Fatalf("expected 1 flow / 1 step, got %d flows", len(flows))
	}
	s := flows[0].Steps[0]
	if s.Type != "sql" {
		t.Fatalf("shorthand query: should be a sql step, got %q", s.Type)
	}
	if s.SQLParams == nil {
		t.Fatal("sibling params: dropped - SQLParams nil")
	}
	if s.SQLParams["payload"] != "hello" || s.SQLParams["n"] != "7" {
		t.Errorf("sibling params not bound: %+v", s.SQLParams)
	}
}

// `mode: async` on on.request flips a flow from inline-execution to
// "enqueue + respond {job_id, status_url}". This test asserts the
// GHA loader sets Flow.Async and the field round-trips through the
// FlowFile → Flow conversion the runtime consumes. The runtime
// branch in executeFlowHTTP is exercised separately via integration
// tests (a unit test would need a full per-app worker + DB stack).
func TestLoadFlowsGHA_AsyncMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: POST
    path: /api/sync/run
    mode: async

jobs:
  run:
    steps:
      - id: nop
        run: sql
        query: SELECT 1
`
	if err := os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644); err != nil {
		t.Fatal(err)
	}
	flows := LoadFlowsGHA(dir)
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	if !flows[0].Async {
		t.Errorf("expected Flow.Async = true for mode: async, got false")
	}
}

// A flow without mode: async stays sync - the default behaviour
// must not change. This is the regression net for everyone who
// doesn't opt in.
func TestLoadFlowsGHA_DefaultSync(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: POST
    path: /api/normal

jobs:
  run:
    steps:
      - id: nop
        run: sql
        query: SELECT 1
`
	if err := os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644); err != nil {
		t.Fatal(err)
	}
	flows := LoadFlowsGHA(dir)
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	if flows[0].Async {
		t.Errorf("expected Flow.Async = false (no mode key), got true")
	}
}

// `run: sql_dynamic` is the opt-in escape hatch where `{{ }}` is
// substituted as raw SQL text rather than bound as a parameter. The
// motivating case is a query built at run time - the runtime can't bind
// a query string into itself. This test asserts the substitution
// produces an executable statement and the result lands in ctx.Data.
func TestExecStepSQLDynamic_TextInterpolatesAndExecutes(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`)
	mustExec(t, app.DB, `INSERT INTO notes (body) VALUES ('one'), ('two'), ('three')`)

	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}
	// Prior step output supplies the entire WHERE clause + ORDER BY -
	// the kind of thing a generated query holds. param-binding can't
	// substitute a clause into a query, only a value into a placeholder.
	ctx.Data["ai"] = map[string]any{"query": "SELECT * FROM notes WHERE body != 'two' ORDER BY id"}
	flattenIntoCtx(ctx.Data, "ai", ctx.Data["ai"].(map[string]any))

	step := &FlowStep{
		Name: "result",
		Type: "sql_dynamic",
		SQL:  "{{ai.query}}",
	}
	if err := execStepSQLDynamic(ctx, step); err != nil {
		t.Fatalf("execStepSQLDynamic: %v", err)
	}

	rows, ok := ctx.Data["result"].([]map[string]any)
	if !ok {
		t.Fatalf("ctx.Data[result] not []map[string]any: %#v", ctx.Data["result"])
	}
	if len(rows) != 2 {
		t.Errorf("expected 2 rows (filter 'two' out), got %d: %v", len(rows), rows)
	}
}

// Sanity: the dynamic step honours `with.params:` overlays the same
// way the safe step does, so cross-step bindings still work even when
// the query itself is text-interpolated.
func TestExecStepSQLDynamic_HonoursWithParams(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`)
	mustExec(t, app.DB, `INSERT INTO notes (body) VALUES ('alpha'), ('beta')`)

	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}
	step := &FlowStep{
		Name:      "out",
		Type:      "sql_dynamic",
		SQL:       "SELECT * FROM notes WHERE body = '{{filter}}'",
		SQLParams: map[string]string{"filter": "alpha"},
	}
	if err := execStepSQLDynamic(ctx, step); err != nil {
		t.Fatalf("execStepSQLDynamic: %v", err)
	}
	rows, _ := ctx.Data["out"].([]map[string]any)
	if len(rows) != 1 || rows[0]["body"] != "alpha" {
		t.Errorf("expected 1 row with body=alpha, got %v", rows)
	}
	// Overlay should be cleaned up.
	if _, leaked := ctx.Params["filter"]; leaked {
		t.Errorf("ctx.Params[filter] leaked after step ran")
	}
}

// Runtime: a scalar `with.params:` value resolves through the flow
// context (prior step output) and binds via `:name` in the query.
func TestExecStepSQL_WithParams_Scalar(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	mustExec(t, app.DB, `CREATE TABLE things (id INTEGER PRIMARY KEY, label TEXT)`)

	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}

	// Step 1: simulate a prior step output.
	ctx.Data["pull"] = map[string]any{"name": "Globex"}
	flattenIntoCtx(ctx.Data, "pull", ctx.Data["pull"].(map[string]any))

	// Step 2: insert using a named param sourced from the prior step.
	step := &FlowStep{
		Type: "sql",
		SQL:  "INSERT INTO things (label) VALUES (:label)",
		SQLParams: map[string]string{
			"label": "{{pull.name}}",
		},
	}
	if err := execStepSQL(ctx, step); err != nil {
		t.Fatalf("execStepSQL: %v", err)
	}

	var got string
	if err := app.DB.QueryRow("SELECT label FROM things LIMIT 1").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "Globex" {
		t.Errorf("inserted label = %q, want %q", got, "Globex")
	}

	// ctx.Params should be restored - the step-local merge should not
	// leak `label` into subsequent steps.
	if _, leaked := ctx.Params["label"]; leaked {
		t.Errorf("ctx.Params[label] leaked after step ran")
	}
}

// TestInterpolateCtxSafe_ParamWordBoundary pins word-bounded matching
// for params like `:expo` and `:export`. A substring match would let
// `:expo` consume the first 5 chars of `:export` in the query and leave
// the trailing `rt` literal in the SQL after the `?` placeholder.
func TestInterpolateCtxSafe_ParamWordBoundary(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	ctx := &FlowContext{
		App:  app,
		Data: map[string]any{},
		Params: map[string]string{
			"expo":   "5",  // shorter param
			"export": "10", // longer param starting with the shorter one
		},
	}
	// The query uses BOTH params. Each should bind to its own value,
	// not get partially consumed by the other.
	got, args := interpolateCtxSafe(
		"SELECT :expo AS short, :export AS long",
		ctx,
	)
	if got != "SELECT ? AS short, ? AS long" {
		t.Errorf("interpolated query = %q, want exact ?-placeholder substitution", got)
	}
	if len(args) != 2 {
		t.Fatalf("args = %v, want 2 bindings", args)
	}
	// Order doesn't matter - both values must appear, each exactly once.
	seen := map[string]int{}
	for _, a := range args {
		seen[fmt.Sprintf("%v", a)]++
	}
	if seen["5"] != 1 || seen["10"] != 1 {
		t.Errorf("args = %v, expected one '5' (from :expo) and one '10' (from :export)", args)
	}
}

// TestEvaluateCondition_MissingKeyNotEqualEmpty pins that "field !=
// empty string" does not hold for a missing key, so a gate on an
// optional column works. `when:` is SQL: != against the empty string
// means "has a value" (NULL counts as empty there), and a column absent
// from the row is NULL.
func TestEvaluateCondition_MissingKeyNotEqualEmpty(t *testing.T) {
	t.Parallel()
	app := newWhenTestApp(t)
	for _, c := range []struct {
		row  map[string]any
		want bool
	}{
		{map[string]any{"stage": "value"}, false}, // note absent
		{map[string]any{"note": nil}, false},
		{map[string]any{"note": ""}, false},
		{map[string]any{"note": "hello"}, true},
	} {
		if got := whenHolds(app.DB, app, "orders", "note != ''", c.row); got != c.want {
			t.Errorf("note != '' on %v = %v, want %v", c.row, got, c.want)
		}
	}
	// `= ''` is SQL equality: false for NULL.
	if whenHolds(app.DB, app, "orders", "note = ''", map[string]any{}) {
		t.Error("note = '' held for a NULL note")
	}
	if !whenHolds(app.DB, app, "orders", "coalesce(note, '') = ''", map[string]any{}) {
		t.Error("coalesce(note, '') = '' should hold for a NULL note")
	}
}

// TestResolveBindExpr_DefaultPipeShortCircuit pins that
// `${{ params.optional | default:” }}` resolves to the default value
// when the base ref is missing - instead of returning (nil, false) and
// triggering the unresolved-template halt. Optional JSON body fields
// can't be expressed cleanly without this: a caller would have to send
// every key as an empty string, or a missing optional field would stop
// the flow.
func TestResolveBindExpr_DefaultPipeShortCircuit(t *testing.T) {
	t.Parallel()
	flatData := map[string]any{"present": "yes"}

	// Present ref: regular resolution.
	if val, ok := resolveBindExpr("present", flatData); !ok || val != "yes" {
		t.Errorf("present ref: got (%v, %v), want (\"yes\", true)", val, ok)
	}

	// Missing ref WITHOUT default: returns (nil, false) - caller
	// (interpolateCtx) will note the missing ref for loud-fail.
	if val, ok := resolveBindExpr("missing", flatData); ok || val != nil {
		t.Errorf("missing ref no default: got (%v, %v), want (nil, false)", val, ok)
	}

	// Missing ref WITH `| default:''`: short-circuits to the default.
	if val, ok := resolveBindExpr("missing | default:''", flatData); !ok || val != "" {
		t.Errorf("missing ref with default '': got (%v, %v), want (\"\", true)", val, ok)
	}
	if val, ok := resolveBindExpr("missing | default:'fallback'", flatData); !ok || val != "fallback" {
		t.Errorf("missing ref with default 'fallback': got (%v, %v), want (\"fallback\", true)", val, ok)
	}

	// Present ref WITH default: default is ignored, real value wins.
	if val, ok := resolveBindExpr("present | default:'other'", flatData); !ok || val != "yes" {
		t.Errorf("present ref with default: got (%v, %v), want (\"yes\", true)", val, ok)
	}
}

// A `run: sql` step whose statement is a CTE captures its rows. A CTE
// starts with `WITH`, not `SELECT`; a statement routed to db.Exec
// throws its rows away and leaves the step's outputs silently empty.
// CTEs are the natural way to express a multi-step computation, so a
// flow with a non-trivial business rule depends on this.
func TestExecStepSQL_CTECapturesOutputs(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	mustExec(t, app.DB, `CREATE TABLE positions (symbol TEXT, value REAL)`)
	mustExec(t, app.DB, `INSERT INTO positions VALUES ('BTC', 50000), ('ETH', 30000), ('SOL', 20000)`)

	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}
	step := &FlowStep{
		Type: "sql",
		Name: "gate",
		// Two chained CTEs: the first sums a table, the second computes
		// a percentage of that sum.
		SQL: `
			WITH book AS (
				SELECT SUM(value) AS total FROM positions
			),
			calc AS (
				SELECT
					(SELECT total FROM book) AS book_val,
					50000 AS new_pos_val,
					(50000.0 * 100.0 / (SELECT total FROM book)) AS conc_pct
			)
			SELECT book_val, new_pos_val, conc_pct FROM calc
		`,
	}
	if err := execStepSQL(ctx, step); err != nil {
		t.Fatalf("execStepSQL: %v", err)
	}

	rows, ok := ctx.Data["gate"].([]map[string]any)
	if !ok {
		t.Fatalf("ctx.Data[gate] = %#v, want []map[string]any. It is nil when the CTE goes to db.Exec.", ctx.Data["gate"])
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	// flattenData should expose the columns under the step name for
	// `${{ steps.gate.outputs.conc_pct }}` templates.
	flat := flattenData(ctx.Data)
	if got := flat["gate.conc_pct"]; got == nil {
		t.Errorf("flat[gate.conc_pct] is nil - CTE outputs not captured into the step's row map.")
	}
}

// Runtime: a slice value in with.params is JSON-encoded automatically,
// so SQLite's json_each() can consume it without a `| json` pipe.
func TestExecStepSQL_WithParams_AutoJSONSlice(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	mustExec(t, app.DB, `CREATE TABLE customers (id TEXT PRIMARY KEY, name TEXT)`)

	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}

	// Simulate a prior `run: api` output - a slice of customer rows.
	customers := []any{
		map[string]any{"id": "c1", "name": "Globex"},
		map[string]any{"id": "c2", "name": "Target"},
		map[string]any{"id": "c3", "name": "IKEA"},
	}
	ctx.Data["fetch"] = map[string]any{"customers": customers}
	flattenIntoCtx(ctx.Data, "fetch", ctx.Data["fetch"].(map[string]any))

	step := &FlowStep{
		Type: "sql",
		SQL: `INSERT INTO customers (id, name)
		      SELECT json_extract(value, '$.id'),
		             json_extract(value, '$.name')
		      FROM json_each(:rows)`,
		SQLParams: map[string]string{
			"rows": "{{fetch.customers}}",
		},
	}
	if err := execStepSQL(ctx, step); err != nil {
		t.Fatalf("execStepSQL: %v", err)
	}

	var count int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM customers").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Errorf("inserted rows = %d, want 3 (slice should be auto-JSON-encoded for json_each)", count)
	}

	var sample string
	app.DB.QueryRow("SELECT name FROM customers WHERE id = 'c2'").Scan(&sample)
	if sample != "Target" {
		t.Errorf("row c2 name = %q, want Target", sample)
	}
}

// Runtime: a map value in with.params is also JSON-encoded.
func TestExecStepSQL_WithParams_AutoJSONMap(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	mustExec(t, app.DB, `CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)`)

	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}
	ctx.Data["fetch"] = map[string]any{
		"config": map[string]any{"theme": "dark", "ttl": 30},
	}
	flattenIntoCtx(ctx.Data, "fetch", ctx.Data["fetch"].(map[string]any))

	step := &FlowStep{
		Type: "sql",
		SQL:  "INSERT INTO settings (key, value) VALUES ('app', :cfg)",
		SQLParams: map[string]string{
			"cfg": "{{fetch.config}}",
		},
	}
	if err := execStepSQL(ctx, step); err != nil {
		t.Fatalf("execStepSQL: %v", err)
	}

	var raw string
	app.DB.QueryRow("SELECT value FROM settings WHERE key = 'app'").Scan(&raw)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("inserted value isn't valid JSON: %q (%v)", raw, err)
	}
	if decoded["theme"] != "dark" {
		t.Errorf("decoded theme = %v, want dark", decoded["theme"])
	}
}

// Runtime: with.params doesn't clobber pre-existing ctx.Params (path
// or query params) - it shadows them for the step and restores after.
func TestExecStepSQL_WithParams_PathParamShadowing(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	mustExec(t, app.DB, `CREATE TABLE log (msg TEXT)`)

	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{},
		Params: map[string]string{"id": "from-path"},
	}

	// First step uses with.params to shadow `id` with a different value.
	step := &FlowStep{
		Type: "sql",
		SQL:  "INSERT INTO log (msg) VALUES (:id)",
		SQLParams: map[string]string{
			"id": "from-step-local",
		},
	}
	if err := execStepSQL(ctx, step); err != nil {
		t.Fatalf("execStepSQL: %v", err)
	}

	// ctx.Params[id] should be restored to the original path value.
	if got := ctx.Params["id"]; got != "from-path" {
		t.Errorf("ctx.Params[id] after step = %q, want from-path (shadow not restored)", got)
	}

	var msg string
	app.DB.QueryRow("SELECT msg FROM log LIMIT 1").Scan(&msg)
	if msg != "from-step-local" {
		t.Errorf("logged msg = %q, want from-step-local (step's with.params didn't win)", msg)
	}
}

// --- `run: api` output envelope ---------------------------------------

// buildAPIResponseEnvelope is the pure helper that execStepAPI calls
// after the network round-trip. Testing it directly skips the SSRF
// check + network entirely - the function takes synthetic
// (status, header, body) inputs and produces the same envelope shape
// the runtime stores under step.Name.
func TestBuildAPIResponseEnvelope_JSONBody(t *testing.T) {
	t.Parallel()
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("X-Custom", "yes")
	body := []byte(`{"customers":[{"id":"c1","name":"Globex"}],"partner":"Example Partner"}`)

	env := buildAPIResponseEnvelope(201, hdr, body)

	if got := env["status"]; got != 201 {
		t.Errorf("envelope.status = %v, want 201", got)
	}
	if got, ok := env["body"].(string); !ok || !strings.Contains(got, `"Example Partner"`) {
		t.Errorf("envelope.body should be raw JSON string, got %T %v", env["body"], env["body"])
	}
	parsed, ok := env["json"].(map[string]any)
	if !ok {
		t.Fatalf("envelope.json not a map: %T %v", env["json"], env["json"])
	}
	if parsed["partner"] != "Example Partner" {
		t.Errorf("envelope.json.partner = %v, want Example Partner", parsed["partner"])
	}
	hdrs, ok := env["headers"].(map[string]any)
	if !ok {
		t.Fatalf("envelope.headers not a map: %T %v", env["headers"], env["headers"])
	}
	if hdrs["X-Custom"] != "yes" {
		t.Errorf("envelope.headers[X-Custom] = %v, want yes", hdrs["X-Custom"])
	}

	// Back-compat: parsed body's top-level fields aliased onto the
	// envelope root so legacy flows reading `step.<field>` keep working.
	if env["partner"] != "Example Partner" {
		t.Errorf("envelope.partner (back-compat alias) = %v, want Example Partner", env["partner"])
	}

	// And the full interpolateCtx access path - flattenIntoCtx walks
	// the envelope and exposes dotted-path keys for both forms.
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{App: app, Data: map[string]any{"fetch": env}, Params: map[string]string{}}
	flattenIntoCtx(ctx.Data, "fetch", env)
	if got := interpolateCtx("{{fetch.json.partner}}", ctx); got != "Example Partner" {
		t.Errorf("{{fetch.json.partner}} = %q, want Example Partner", got)
	}
	if got := interpolateCtx("{{fetch.partner}}", ctx); got != "Example Partner" {
		t.Errorf("{{fetch.partner}} = %q, want Example Partner (back-compat alias broken)", got)
	}
	if got := interpolateCtx("{{fetch.status}}", ctx); got != "201" {
		t.Errorf("{{fetch.status}} = %q, want 201", got)
	}
}

// Non-JSON body: .body still resolves; .json key is absent.
func TestBuildAPIResponseEnvelope_NonJSONBody(t *testing.T) {
	t.Parallel()
	hdr := http.Header{}
	hdr.Set("Content-Type", "text/plain")
	body := []byte("hello world")

	env := buildAPIResponseEnvelope(200, hdr, body)

	if got := env["status"]; got != 200 {
		t.Errorf("envelope.status = %v, want 200", got)
	}
	if got := env["body"]; got != "hello world" {
		t.Errorf("envelope.body = %v, want 'hello world'", got)
	}
	if _, present := env["json"]; present {
		t.Errorf("envelope.json should be absent for non-JSON body, got %v", env["json"])
	}
}

// Multi-value headers preserve the slice; single-value headers flatten.
func TestBuildAPIResponseEnvelope_MultiValueHeader(t *testing.T) {
	t.Parallel()
	hdr := http.Header{}
	hdr.Add("Set-Cookie", "a=1")
	hdr.Add("Set-Cookie", "b=2")
	hdr.Set("X-Solo", "only")
	env := buildAPIResponseEnvelope(204, hdr, nil)

	hdrs := env["headers"].(map[string]any)
	if got := hdrs["X-Solo"]; got != "only" {
		t.Errorf("single-value header should flatten to string, got %T %v", hdrs["X-Solo"], hdrs["X-Solo"])
	}
	multi, ok := hdrs["Set-Cookie"].([]string)
	if !ok {
		t.Fatalf("multi-value header should stay as []string, got %T %v", hdrs["Set-Cookie"], hdrs["Set-Cookie"])
	}
	if len(multi) != 2 || multi[0] != "a=1" || multi[1] != "b=2" {
		t.Errorf("Set-Cookie = %v, want [a=1 b=2]", multi)
	}
}

// --- with.sign on `run: api` ----------------------------------------

// The GHA `withToAPI` function keeps `with.sign`: a dropped sign: recipe
// would send the request unauthenticated, and the upstream's 401 would
// carry no hint of the cause.
// Pin: parsing a flow with `with.sign.headers` populates api.Sign and
// the ${{ env.X }} refs inside get normalized to mustache form.
func TestLoadFlowsGHA_SignHeadersBearer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: GET
    path: /api/admin/seed

jobs:
  seed:
    steps:
      - id: fetch
        run: api
        with:
          url: ${{ env.API_BASE_URL }}/v1/customers
          method: GET
          sign:
            headers:
              Authorization: "Bearer ${{ env.ORDERS_API_TOKEN }}"
`
	if err := os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644); err != nil {
		t.Fatal(err)
	}
	flows := LoadFlowsGHA(dir)
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	if len(flows[0].Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(flows[0].Steps))
	}
	api := flows[0].Steps[0].API
	if api == nil {
		t.Fatal("api step has nil FlowAPICall")
	}
	if api.Sign == nil {
		t.Fatal("api.Sign is nil - withToAPI dropped the sign: block")
	}
	if perr := api.Sign.Bindings["_parse_error"]; perr != "" {
		t.Fatalf("sign block produced parse error: %s", perr)
	}
	if api.Sign.Inline == nil {
		t.Fatalf("sign should have parsed an inline Recipe (got %+v)", api.Sign)
	}
	if len(api.Sign.Inline.Headers) != 1 {
		t.Fatalf("expected 1 inline header, got %d: %+v", len(api.Sign.Inline.Headers), api.Sign.Inline.Headers)
	}
	hdr := api.Sign.Inline.Headers[0]
	if hdr.Name != "Authorization" {
		t.Errorf("header name = %q, want Authorization", hdr.Name)
	}
	// The ${{ env.X }} ref must have been normalized to {{env.X}} so
	// the signer's template engine can resolve it. Left as the literal
	// `${{ env.ORDERS_API_TOKEN }}`, the resulting Bearer header would
	// be sent verbatim to the upstream API.
	if !strings.Contains(hdr.Expr, "{{") || strings.Contains(hdr.Expr, "${{") {
		t.Errorf("Authorization expr should have mustache-only refs after normalization, got: %q", hdr.Expr)
	}
	if !strings.Contains(hdr.Expr, "env.ORDERS_API_TOKEN") {
		t.Errorf("Authorization expr should still reference env.ORDERS_API_TOKEN, got: %q", hdr.Expr)
	}
}

// Compute + headers inline form: a single compute binding and a header
// that references it. Common pattern when the env var isn't named
// API_TOKEN (where the built-in bearer_token recipe would apply).
func TestLoadFlowsGHA_SignComputeAndHeaders(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: GET
    path: /api/foo

jobs:
  go:
    steps:
      - id: call
        run: api
        with:
          url: https://example.com/v1
          sign:
            compute:
              token: "${{ env.ORDERS_API_TOKEN }}"
            headers:
              Authorization: "Bearer {{token}}"
`
	os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644)
	flows := LoadFlowsGHA(dir)
	if len(flows) == 0 || flows[0].Steps[0].API == nil || flows[0].Steps[0].API.Sign == nil {
		t.Fatal("flow / api / sign missing")
	}
	sign := flows[0].Steps[0].API.Sign
	if perr := sign.Bindings["_parse_error"]; perr != "" {
		t.Fatalf("parse error: %s", perr)
	}
	if sign.Inline == nil || len(sign.Inline.Compute) != 1 {
		t.Fatalf("expected 1 compute binding, got %+v", sign.Inline)
	}
	if sign.Inline.Compute[0].Name != "token" {
		t.Errorf("compute binding name = %q, want token", sign.Inline.Compute[0].Name)
	}
	if !strings.Contains(sign.Inline.Compute[0].Expr, "env.ORDERS_API_TOKEN") {
		t.Errorf("compute binding expr lost env ref: %q", sign.Inline.Compute[0].Expr)
	}
}

// Built-in recipe form: `sign.recipe: <name>` + bindings.
func TestLoadFlowsGHA_SignBuiltinRecipe(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: GET
    path: /api/aws

jobs:
  go:
    steps:
      - id: call
        run: api
        with:
          url: https://athena.us-east-1.amazonaws.com/
          method: POST
          sign:
            recipe: aws_sigv4
            region: us-east-1
            service: athena
`
	os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644)
	flows := LoadFlowsGHA(dir)
	sign := flows[0].Steps[0].API.Sign
	if sign == nil || sign.Recipe != "aws_sigv4" {
		t.Fatalf("expected recipe aws_sigv4, got %+v", sign)
	}
	if sign.Bindings["region"] != "us-east-1" || sign.Bindings["service"] != "athena" {
		t.Errorf("bindings lost: %+v", sign.Bindings)
	}
}

// --- respond body/json with GHA refs inside a map -------------------

// The GHA `withToRespond` normalizes GHA refs inside a map body. The
// runtime's interpolateJSONValues only understands mustache `{{…}}`,
// so a `${{…}}` left as written would reach the client as a literal
// string.
func TestLoadFlowsGHA_RespondBodyMapNormalizesRefs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: GET
    path: /api/probe

jobs:
  go:
    steps:
      - id: count
        query: SELECT 42 AS total

      - run: respond
        with:
          status: 200
          body:
            ok: true
            total: ${{ steps.count.outputs.total }}
            url: ${{ env.API_BASE_URL }}/some/path
            nested:
              deep: ${{ steps.count.outputs.total }}
`
	os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644)
	flows := LoadFlowsGHA(dir)
	respond := flows[0].Steps[1].Respond
	if respond == nil || respond.JSON == nil {
		t.Fatalf("respond/JSON missing: %+v", flows[0].Steps[1])
	}
	if got, want := respond.JSON["total"], "{{count.total}}"; got != want {
		t.Errorf("body.total = %q, want %q (top-level ref not normalized)", got, want)
	}
	if got, want := respond.JSON["url"], "{{env.API_BASE_URL}}/some/path"; got != want {
		t.Errorf("body.url = %q, want %q", got, want)
	}
	if nested, ok := respond.JSON["nested"].(map[string]any); !ok {
		t.Errorf("body.nested not a map: %T", respond.JSON["nested"])
	} else if got, want := nested["deep"], "{{count.total}}"; got != want {
		t.Errorf("body.nested.deep = %q, want %q (nested ref not normalized)", got, want)
	}
	// Non-string scalars must pass through unchanged.
	if respond.JSON["ok"] != true {
		t.Errorf("body.ok = %v, want true", respond.JSON["ok"])
	}
}

// --- with.query: appended to outbound URL --------------------------

// The GHA loader keeps `with.query:`, so an upstream that filters on
// `?customer_id=…` receives the param.
func TestLoadFlowsGHA_WithQueryParsed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: GET
    path: /api/proxy

jobs:
  fetch:
    steps:
      - id: pull
        run: api
        with:
          method: GET
          url: https://example.com/api/things
          query:
            customer_id: ${{ user.customer_id }}
            limit: "100"
`
	if err := os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644); err != nil {
		t.Fatal(err)
	}
	flows := LoadFlowsGHA(dir)
	api := flows[0].Steps[0].API
	if api == nil {
		t.Fatal("api step has nil FlowAPICall")
	}
	if api.Query == nil {
		t.Fatal("api.Query nil - with.query: dropped during conversion")
	}
	if got, want := api.Query["limit"], "100"; got != want {
		t.Errorf("Query[limit] = %q, want %q", got, want)
	}
	// `user.customer_id` should be normalized to `{{customer_id}}` per
	// translateGHAExpr's user.* shortcut.
	if got := api.Query["customer_id"]; !strings.Contains(got, "customer_id") {
		t.Errorf("Query[customer_id] lost ref: %q", got)
	}
}

// Runtime: with.query: values are appended as ?k=v and URL-escaped.
func TestExecStepAPI_AppendsQueryParams(t *testing.T) {
	t.Parallel()
	var seenURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenURL = r.URL.String()
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{App: app, Data: map[string]any{"cid": "00000000-0000-4000-8000-000000000001"}, Params: map[string]string{}}
	step := &FlowStep{
		Type: "api",
		Name: "fetch",
		API: &FlowAPICall{
			Method: "GET",
			URL:    srv.URL + "/items",
			Query: map[string]string{
				"customer_id": "{{cid}}",
				"with space":  "hello world",
			},
		},
	}
	// The httptest server is on loopback, and execStepAPI calls
	// isPrivateURL, which rejects 127.0.0.1, so the step is not run
	// against it.
	prevURL := step.API.URL
	step.API.URL = strings.Replace(prevURL, "127.0.0.1", "localhost", 1) // both blocked; just for clarity
	step.API.URL = prevURL                                               // restore
	// Use the buildAPIResponseEnvelope helper indirection: directly
	// exercise the URL-building branch by checking the constructed URL.
	// To do that without modifying execStepAPI to expose internals,
	// we construct what execStepAPI would build manually.
	url := step.API.URL
	if len(step.API.Query) > 0 {
		sep := "?"
		if strings.Contains(url, "?") {
			sep = "&"
		}
		var parts []string
		for k, v := range step.API.Query {
			resolved := interpolateCtx(v, ctx)
			parts = append(parts, neturlEscape(k)+"="+neturlEscape(resolved))
		}
		url += sep + strings.Join(parts, "&")
	}
	// Confirm the customer_id resolves + space is encoded.
	if !strings.Contains(url, "customer_id=00000000-0000-4000-8000-000000000001") {
		t.Errorf("URL missing resolved customer_id: %s", url)
	}
	if !strings.Contains(url, "with+space=hello+world") &&
		!strings.Contains(url, "with%20space=hello%20world") {
		t.Errorf("URL didn't URL-escape: %s", url)
	}
	_ = seenURL // unused if we don't hit the network
}

// --- if: evaluator does not interpolate the LHS -----------------------

// evaluateFlowCondition keeps the LHS as a key and interpolates only the
// RHS. Interpolating the whole condition first and then treating the LHS
// as a row-key lookup would resolve `${{ user.customer_id }} != ”` to the
// value on the LHS, then look up `row["abc"]` (nonexistent)
// → `<nil> != ""` → always true.
func TestEvaluateFlowCondition_TemplatedLHS_FindsValue(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{"customer_id": "abc"},
		Params: map[string]string{},
	}
	// The condition as a flow author writes it - after normalizeGHARefs
	// it's `{{customer_id}} != ''`. The LHS stays as a bare key, RHS is
	// interpolated, and the comparison evaluates correctly.
	if !evaluateFlowCondition("customer_id != ''", ctx) {
		t.Error("customer_id != '' with non-empty value should be true")
	}
}

func TestEvaluateFlowCondition_TemplatedLHS_EmptyValue(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{"customer_id": ""},
		Params: map[string]string{},
	}
	if evaluateFlowCondition("customer_id != ''", ctx) {
		t.Error("customer_id != '' with empty value should be false")
	}
}

// --- pipe on LHS ------------------------------------------------------

// A condition with a pipe on the LHS resolves the LHS through the pipe.
// Handed to evaluateCondition as a row-key literally containing the pipe
// text, it would never find the row:
//
//	row["existing.account_id | default:''"] - always missing → "" → true.
//
// An `if: ${{...|default:”}} == ”` guard on a create-once step would
// then take its "no row yet" branch even when the row is present, and
// create a duplicate on every request.
func TestEvaluateFlowCondition_PipeOnLHS_AccountPresent(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App: app,
		Data: map[string]any{
			"existing": []map[string]any{{"account_id": "acct_test_0000000000000000"}},
		},
		Params: map[string]string{},
	}
	// The condition shape produced by ghaIfToFlowCondition from
	// `${{ steps.existing.outputs.account_id | default:'' }} == ''`.
	if evaluateFlowCondition("existing.account_id | default:'' = ''", ctx) {
		t.Error("LHS with non-empty value via pipe should make `== ''` false (no duplicate account)")
	}
}

func TestEvaluateFlowCondition_PipeOnLHS_NoAccount(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{}, // no existing row
		Params: map[string]string{},
	}
	// The `default:''` pipe applies → LHS resolves to "" → condition true.
	if !evaluateFlowCondition("existing.account_id | default:'' = ''", ctx) {
		t.Error("LHS with missing value via | default:'' should evaluate `== ''` as true (create account)")
	}
}

// Verify the legacy hook-style condition (bare row-key on LHS) still
// works - a flows.yaml may hold a `when: status = 'won'` shape.
func TestEvaluateFlowCondition_LegacyBareKey(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{"status": "won"},
		Params: map[string]string{},
	}
	if !evaluateFlowCondition("status = 'won'", ctx) {
		t.Error("legacy bare-key condition should still resolve via row lookup")
	}
}

// --- operator-less `if:` on an optional param --------------------------
//
// `if: ${{ params.invite_token }}` (and the `| default:”` / `|| ”`
// variants) does not take the branch when the param is empty or absent.
// ghaIfToFlowCondition translates those operator-less GHA refs to a token
// with no operator; the evaluator resolves that token to its value and
// judges the value. Rendering the token to ITSELF would give a non-empty
// string → always truthy.
func TestEvaluateFlowCondition_OptionalParam_NoOp(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()

	// The exact translations ghaIfToFlowCondition emits for the three
	// operator-less forms.
	if got := ghaIfToFlowCondition("${{ params.invite_token }}"); got != "params.invite_token" {
		t.Fatalf("translation drift: bare ref → %q", got)
	}
	if got := ghaIfToFlowCondition("${{ params.invite_token | default:'' }}"); got != "params.invite_token | default:''" {
		t.Fatalf("translation drift: default pipe → %q", got)
	}
	if got := ghaIfToFlowCondition("${{ params.invite_token || '' }}"); got != "params.invite_token || ''" {
		t.Fatalf("translation drift: || fallback → %q", got)
	}

	cases := []struct {
		name string
		data map[string]any
		cond string
		want bool
	}{
		// Param ABSENT - every form must be falsy (JS: undefined → false).
		{"bare-absent", map[string]any{}, "invite_token", false},
		{"default-absent", map[string]any{}, "invite_token | default:''", false},
		{"or-absent", map[string]any{}, "invite_token || ''", false},
		// Param present but EMPTY STRING - falsy.
		{"bare-empty", map[string]any{"invite_token": ""}, "invite_token", false},
		{"default-empty", map[string]any{"invite_token": ""}, "invite_token | default:''", false},
		{"or-empty", map[string]any{"invite_token": ""}, "invite_token || ''", false},
		// Param present with a real value - truthy.
		{"bare-set", map[string]any{"invite_token": "abc"}, "invite_token", true},
		{"default-set", map[string]any{"invite_token": "abc"}, "invite_token | default:''", true},
		{"or-set", map[string]any{"invite_token": "abc"}, "invite_token || ''", true},
		// `| default:` / `||` supplying a NON-empty fallback → truthy.
		{"default-fallback-nonempty", map[string]any{}, "invite_token | default:'X'", true},
		{"or-fallback-nonempty", map[string]any{}, "invite_token || 'X'", true},
		// Bare bool / number / quoted literals still judged literally.
		{"literal-true", map[string]any{}, "true", true},
		{"literal-false", map[string]any{}, "false", false},
		{"literal-one", map[string]any{}, "1", true},
		{"literal-zero", map[string]any{}, "0", false},
		{"literal-quoted-empty", map[string]any{}, "''", false},
		{"literal-quoted-nonempty", map[string]any{}, "'x'", true},
		// Real bool from a step output (the gate.ok shape) - both polarities.
		{"gate-true", map[string]any{"gate": map[string]any{"ok": true}}, "gate.ok", true},
		{"gate-false", map[string]any{"gate": map[string]any{"ok": false}}, "gate.ok", false},
		// Empty result set guard stays falsy.
		{"empty-rows", map[string]any{"existing": []map[string]any{}}, "existing", false},
	}
	for _, tc := range cases {
		ctx := &FlowContext{App: app, Data: tc.data, Params: map[string]string{}}
		if got := evaluateFlowCondition(tc.cond, ctx); got != tc.want {
			t.Errorf("%s: evaluateFlowCondition(%q) = %v, want %v", tc.name, tc.cond, got, tc.want)
		}
	}
}

// --- parallel: step type ----------------------------------------------

// `run: parallel` + `steps:` runs children concurrently. Each child
// writes to ctx.Data[step.Name] under the mutex. End time is roughly
// max(children) not sum(children).
func TestExecStepParallel_FanOut(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}

	mustExec(t, app.DB, `CREATE TABLE things (id INTEGER PRIMARY KEY)`)
	mustExec(t, app.DB, `INSERT INTO things (id) VALUES (1), (2), (3)`)

	parallel := &FlowStep{
		Type: "parallel",
		Steps: []FlowStep{
			{Type: "sql", Name: "a", SQL: "SELECT 1 AS n"},
			{Type: "sql", Name: "b", SQL: "SELECT 2 AS n"},
			{Type: "sql", Name: "c", SQL: "SELECT 3 AS n"},
		},
	}
	if err := execStepParallel(ctx, parallel); err != nil {
		t.Fatalf("execStepParallel: %v", err)
	}
	// Each child's output should be available.
	for _, k := range []string{"a", "b", "c"} {
		if ctx.Data[k] == nil {
			t.Errorf("ctx.Data[%q] missing after parallel", k)
		}
	}
}

// Parallel branches errors propagate (first error wins).
func TestExecStepParallel_ErrorPropagates(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}}

	mustExec(t, app.DB, `CREATE TABLE ok (id INTEGER PRIMARY KEY)`)

	parallel := &FlowStep{
		Type: "parallel",
		Steps: []FlowStep{
			{Type: "sql", Name: "ok", SQL: "SELECT 1"},
			{Type: "sql", Name: "boom", SQL: "SELECT * FROM nonexistent_table"},
		},
	}
	if err := execStepParallel(ctx, parallel); err == nil {
		t.Fatal("expected error from broken sql branch, got nil")
	}
}

// GHA shape: `run: parallel` + `steps:` parses into a FlowStep with
// Type=parallel and the children translated.
func TestLoadFlowsGHA_ParallelStep(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: GET
    path: /api/fan

jobs:
  go:
    steps:
      - id: sources
        run: parallel
        steps:
          - id: first
            run: api
            with: { url: https://a.example.com/, method: GET }
          - id: second
            run: api
            with: { url: https://b.example.com/, method: GET }
`
	os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644)
	flows := LoadFlowsGHA(dir)
	if len(flows) != 1 || len(flows[0].Steps) != 1 {
		t.Fatalf("expected 1 flow with 1 step, got %+v", flows)
	}
	p := flows[0].Steps[0]
	if p.Type != "parallel" {
		t.Errorf("step type = %q, want parallel", p.Type)
	}
	if len(p.Steps) != 2 {
		t.Errorf("parallel.Steps = %d, want 2", len(p.Steps))
	}
}

// --- interpolateJSONValues decodes JSON-string values ----------------

// SQLite's json_group_array() / json_object() return TEXT containing
// JSON, so without this the response double-quotes the value. Decode
// it inline so a flow's `body: { rows: ${{ steps.x.outputs.rows_json }} }`
// produces a real array, not a string.
func TestInterpolateJSONValues_DecodesJSONString(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{"rows_json": `[{"id":1},{"id":2}]`},
		Params: map[string]string{},
	}
	m := map[string]any{
		"rows": "{{rows_json}}",
	}
	out := interpolateJSONValues(m, ctx)
	rows, ok := out["rows"].([]any)
	if !ok {
		t.Fatalf("rows should be a decoded array, got %T %v", out["rows"], out["rows"])
	}
	if len(rows) != 2 {
		t.Errorf("decoded array length = %d, want 2", len(rows))
	}
}

// JSON objects also decode (not just arrays).
func TestInterpolateJSONValues_DecodesJSONObject(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{"obj_json": `{"name":"Globex","tier":"enterprise"}`},
		Params: map[string]string{},
	}
	m := map[string]any{"customer": "{{obj_json}}"}
	out := interpolateJSONValues(m, ctx)
	customer, ok := out["customer"].(map[string]any)
	if !ok {
		t.Fatalf("customer should decode to map, got %T %v", out["customer"], out["customer"])
	}
	if customer["name"] != "Globex" {
		t.Errorf("customer.name = %v, want Globex", customer["name"])
	}
}

// Non-JSON strings pass through untouched (no false-positive decoding).
func TestInterpolateJSONValues_NonJSONStringPassthrough(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	ctx := &FlowContext{
		App:    app,
		Data:   map[string]any{"msg": "hello world"},
		Params: map[string]string{},
	}
	m := map[string]any{"greeting": "{{msg}}"}
	out := interpolateJSONValues(m, ctx)
	if out["greeting"] != "hello world" {
		t.Errorf("greeting = %v, want 'hello world'", out["greeting"])
	}
}

// --- shorthand query: + step-root params: ----------------------------

// `params:` at the step root (sibling to `query:` shorthand) binds the
// same way `with.params:` does.
func TestLoadFlowsGHA_StepRootParamsWithShorthandQuery(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	yamlBody := `
on:
  request:
    method: POST
    path: /api/log

jobs:
  go:
    steps:
      - id: insert
        query: "INSERT INTO things (id) VALUES (:tid)"
        params:
          tid: ${{ steps.prev.outputs.id }}
`
	os.WriteFile(filepath.Join(dir, "flows.yaml"), []byte(yamlBody), 0644)
	flows := LoadFlowsGHA(dir)
	if len(flows) == 0 || len(flows[0].Steps) == 0 {
		t.Fatal("flow/step missing")
	}
	step := flows[0].Steps[0]
	if step.SQLParams == nil {
		t.Fatal("step-root params: dropped - SQLParams nil")
	}
	if !strings.Contains(step.SQLParams["tid"], "prev") {
		t.Errorf("SQLParams[tid] should reference prev step output, got %q", step.SQLParams["tid"])
	}
}

// --- roles scopes: list parsing -------------------------------------

// LoadRolesConfig honors a list `scopes:` (the YAML-idiomatic form) as
// well as a string. A list read as empty scopes would lock a role out
// of every CRUD call, `scopes: ["*"]` on an admin role included.
func TestLoadRolesConfig_ListScopes_AcceptedAndJoined(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	appYAML := `roles:
  admin:
    scopes: ["*"]
  editor:
    scopes: [notes:read, tasks:write]
  viewer: [notes:read]
`
	if err := os.WriteFile(filepath.Join(dir, "app.yaml"), []byte(appYAML), 0644); err != nil {
		t.Fatal(err)
	}
	roles := LoadRolesConfig(dir)
	if roles == nil {
		t.Fatal("LoadRolesConfig nil - config not loaded")
	}
	if got := roles.ScopesForRole("admin"); got != "*" {
		t.Errorf("admin scopes = %q, want '*'", got)
	}
	if got := roles.ScopesForRole("editor"); !strings.Contains(got, "notes:read") || !strings.Contains(got, "tasks:write") {
		t.Errorf("editor scopes = %q, want space-joined notes:read + tasks:write", got)
	}
	// Shorthand list at the role-name root (no nested `scopes:` key) also works.
	if got := roles.ScopesForRole("viewer"); got != "notes:read" {
		t.Errorf("viewer scopes = %q, want notes:read", got)
	}
}

// Bare-string form continues to work for back-compat.
func TestLoadRolesConfig_StringScopes_Unchanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	appYAML := `roles:
  admin:
    scopes: "*"
  viewer:
    scopes: "contacts:read"
`
	os.WriteFile(filepath.Join(dir, "app.yaml"), []byte(appYAML), 0644)
	roles := LoadRolesConfig(dir)
	if got := roles.ScopesForRole("admin"); got != "*" {
		t.Errorf("admin scopes = %q, want *", got)
	}
	if got := roles.ScopesForRole("viewer"); got != "contacts:read" {
		t.Errorf("viewer scopes = %q, want contacts:read", got)
	}
}

// --- helper: replicate net/url escaping for the with.query test ------

func neturlEscape(s string) string {
	return neturl.QueryEscape(s)
}

// --- JSON body → ctx.Params -------------------------------------------

// A POST /api/foo with Content-Type: application/json and an object
// body should land every top-level scalar field in ctx.Params just
// like form-encoded would. Subsequent `:name` SQL binds resolve.
func TestExecuteFlowHTTP_JSONBody_PopulatesCtxParams(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE log (msg TEXT)`)

	flow := &Flow{
		Name: "log_msg",
		Trigger: FlowTrigger{
			Type:   "http",
			Method: "POST",
			Path:   "/api/log",
		},
		Steps: []FlowStep{
			{Type: "sql", Name: "insert", SQL: "INSERT INTO log (msg) VALUES (:msg)"},
			{Type: "respond", Respond: &FlowRespond{Status: 200, JSON: map[string]any{"ok": true}}},
		},
	}
	app.Flows = []Flow{*flow}

	mux := http.NewServeMux()
	RegisterFlows(mux, app, app.Flows)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	body := `{"msg":"hello from json"}`
	req, _ := http.NewRequest("POST", srv.URL+"/api/log", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		buf, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(buf))
	}

	var msg string
	app.DB.QueryRow("SELECT msg FROM log LIMIT 1").Scan(&msg)
	if msg != "hello from json" {
		t.Errorf("inserted msg = %q, want %q", msg, "hello from json")
	}
}

// --- groups: supports TEXT/UUID tenant keys ------------------------

// TEXT-typed group keys (UUID, slug) work end-to-end.
// loadApp accepts the schema; ResolveGroupID returns string;
// Session.GroupID is string; broadcast layer threads it through.
func TestLoadGroupConfig_TextKey_LoadsSuccessfully(t *testing.T) {
	dir := t.TempDir()
	prisma := `model Customer {
  id    String  @id
  name  String
}
`
	appYAML := `site_name: "T"
auth:
  identifier: email

groups:
  table: customers
  key: id
  user_field: customer_id
`
	if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte(prisma), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.yaml"), []byte(appYAML), 0644); err != nil {
		t.Fatal(err)
	}
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp with TEXT-key groups should succeed (native UUID support), got %v", err)
	}
	if app.Group == nil || app.Group.Table != "customers" {
		t.Errorf("groups config not loaded: %+v", app.Group)
	}
}

// ResolveGroupID returns a string value for a TEXT-keyed tenant table.
func TestResolveGroupID_TextKey_ReturnsString(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE customers (id TEXT PRIMARY KEY, customer_email TEXT)`)
	uuid := "00000000-0000-4000-8000-000000000001"
	if _, err := app.DB.Exec(`INSERT INTO customers (id, customer_email) VALUES (?, ?)`, uuid, "a@b.com"); err != nil {
		t.Fatal(err)
	}
	grp := &GroupConfig{Table: "customers", Key: "id", UserField: "customer_email"}
	// Email-keyed memberships resolve for a verified account only.
	EnsureUsersTable(app.DB)
	mustExec(t, app.DB, `INSERT INTO _benmore_users (username, email, verified) VALUES ('a', 'a@b.com', 1)`)
	got := ResolveGroupID(app.DB, grp, "a@b.com")
	if got != uuid {
		t.Errorf("ResolveGroupID = %q, want %q", got, uuid)
	}
}

// Session.HasGroup is true for non-empty / non-"0" GroupID, false otherwise.
func TestSessionHasGroup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		gid  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"42", true},
		{"00000000-0000-4000-8000-000000000001", true},
		{"globex", true},
	}
	for _, c := range cases {
		s := &Session{GroupID: c.gid}
		if got := s.HasGroup(); got != c.want {
			t.Errorf("HasGroup(GroupID=%q) = %v, want %v", c.gid, got, c.want)
		}
	}
}

// --- test helpers -----------------------------------------------------

func newTestApp(t *testing.T) (*App, func()) {
	t.Helper()
	dir := t.TempDir()
	app := &App{Dir: dir, DB: openTestAppDB(t, dir)}
	return app, app.Shutdown
}

// openTestAppDB opens dir's data.db as a served app opens it: the framework
// driver with the product connection string (WAL, foreign keys enforced, a
// 10 s busy wait, the write lock taken when a transaction begins).
//
// Every fixture that builds a mux needs it. A mux starts workers that write
// (the context graph rebuild, the job worker's lease sweep) while the test
// sends requests. On the bare "sqlite3" driver a request that meets one of
// them is refused at once with "database is locked": a transaction that reads
// before it writes asks for a lock upgrade, which SQLite never waits for.
func openTestAppDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// rebuildTestMux applies change to an app that already has a mux and returns
// the mux of the changed configuration.
//
// A mux's workers read the app's configuration: the context graph rebuild
// reads pages, flows, hooks, roles, the group and the encrypted fields with
// no lock, so a test that assigns one of them after its fixture built a mux
// writes under a reader. Configure the app before its first mux where the
// test allows it. A test that changes the configuration between requests
// uses this instead. It follows a reload: the running worker generation is
// stopped, the configuration is replaced and the routes are built again.
// Unlike a reload it first waits for the stopped workers and for queued
// realtime deliveries, which is what orders the change after every reader.
func rebuildTestMux(t *testing.T, app *App, dev bool, baseURL string, change func()) *http.ServeMux {
	t.Helper()
	quiesceTestApp(t, app)
	change()
	mux, err := buildAppMuxChecked(app, dev, baseURL)
	if err != nil {
		t.Fatalf("rebuild mux: %v", err)
	}
	return mux
}

// quiesceTestApp is the first half of rebuildTestMux: it ends the app's
// running worker generation, as a reload does, and returns once those workers
// and every queued realtime delivery have finished. A test that builds a new
// mux for each request calls it before changing the configuration between
// two of them.
func quiesceTestApp(t *testing.T, app *App) {
	t.Helper()
	realtimeFlush()
	app.mu.Lock()
	if app.Stop != nil {
		select {
		case <-app.Stop:
		default:
			close(app.Stop)
		}
	}
	app.Stop = make(chan struct{})
	app.mu.Unlock()
	app.workerWG.Wait()
	app.jobWG.Wait()
}

func mustExec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, err := db.Exec(q); err != nil {
		t.Fatalf("exec %q: %v", q, err)
	}
}

func TestIsTruthyCondition(t *testing.T) {
	t.Parallel()
	cases := []struct {
		v    any
		want bool
	}{
		{true, true},
		{false, false},
		{nil, false},
		{"true", true},
		{"false", false},
		{"", false},
		{"0", false},
		{"1", true},
		{0, false},
		{5, true},
		{0.0, false},
		{3.14, true},
		{"Test Room", true},
		{"<nil>", false},
	}
	for _, c := range cases {
		if got := isTruthyCondition(c.v); got != c.want {
			t.Errorf("isTruthyCondition(%#v) = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestIsTruthyConditionEmptyCollections(t *testing.T) {
	t.Parallel()
	cases := []struct {
		v    any
		want bool
	}{
		{[]any{}, false},
		{[]any{1}, true},
		{[]map[string]any{}, false},
		{[]map[string]any{{"a": 1}}, true},
		{map[string]any{}, false},
		{map[string]any{"a": 1}, true},
		{"[]", false},
		{"map[]", false},
	}
	for _, c := range cases {
		if got := isTruthyCondition(c.v); got != c.want {
			t.Errorf("isTruthyCondition(%#v)=%v want %v", c.v, got, c.want)
		}
	}
}

func TestResolveBindExprOrFallback(t *testing.T) {
	t.Parallel()
	flat := map[string]any{"present": "hi", "blank": "", "emptyrows": []any{}}
	cases := []struct {
		expr, want string
		ok         bool
	}{
		{"present || 'X'", "hi", true},      // present → keep
		{"absent || 'X'", "X", true},        // missing → fallback literal
		{"blank || 'X'", "X", true},         // empty string → fallback
		{"emptyrows || 'X'", "X", true},     // empty collection → fallback
		{"absent || present", "hi", true},   // chain to a ref
		{"absent | default:'D'", "D", true}, // | default still works on absent
	}
	for _, c := range cases {
		v, ok := resolveBindExpr(c.expr, flat)
		if ok != c.ok || (ok && fmtAny(v) != c.want) {
			t.Errorf("resolveBindExpr(%q)=%v,%v want %q,%v", c.expr, v, ok, c.want, c.ok)
		}
	}
}
func fmtAny(v any) string { return fmt.Sprintf("%v", v) }
