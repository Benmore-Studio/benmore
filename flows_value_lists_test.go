//go:build !cli

package main

// Lists and objects keep their shape on every way through a flow: a strict
// JSON body, a `||` fallback in a JSON answer, and text.

import "testing"

func TestStrictJSONKeepsEmptyLists(t *testing.T) {
	app := expectRowsApp(t)
	writeTestFile(t, app.Dir, "static/echo.ts", "export function show(v: any) { return { text: JSON.stringify(v.a) + JSON.stringify(v.b) }; }\n")
	steps := `      - id: bind
        run: sql
        with:
          query: "SELECT :a AS a, :b AS b"
      - id: fn
        run: compute
        with: { module: echo, function: show, args: { a: "${{ params.a }}", b: "${{ params.b }}" } }
      - run: respond
        with:
          body:
            sql_a: "x${{ steps.bind.outputs.a }}"
            sql_b: "x${{ steps.bind.outputs.b }}"
            compute: "x${{ steps.fn.outputs.text }}"
            a: "${{ params.a }}"
            b: "${{ params.b }}"
`
	for _, strict := range []string{"", "    strict_json: true\n"} {
		rr := runProbeGHAFlow(t, app, responseValueFlow(strict, steps), `{"a":[],"b":{"c":[]}}`)
		want := `{"sql_a":"x[]","sql_b":"x{\"c\":[]}","compute":"x[]{\"c\":[]}","a":[],"b":{"c":[]}}`
		if rr.Code != 200 || !jsonEqual(t, rr.Body.String(), want) {
			t.Errorf("strict=%q: %d %s\nwant %s", strict, rr.Code, rr.Body.String(), want)
		}
	}
}

// `a || b` that picks a list or an object sends it as one. A scalar it picks
// stays text, and text the caller sent is never decoded.
func TestFallbackChainKeepsListsAndObjects(t *testing.T) {
	app := expectRowsApp(t)
	steps := `      - id: found
        query: "SELECT 1 AS id UNION ALL SELECT 2"
      - id: none
        query: "SELECT id FROM items WHERE 0"
      - run: respond
        with:
          body:
            rows: "${{ steps.found.outputs.rows || [] }}"
            empty: "${{ steps.none.outputs.rows || [] }}"
            second: "${{ steps.none.outputs.rows || steps.found.outputs.rows }}"
            missing: "${{ params.absent || [] }}"
            object: "${{ params.obj || {} }}"
            no_object: "${{ params.absent || {} }}"
            blank: "${{ params.blank || [] }}"
            sent_text: "${{ params.text || [] }}"
            scalar: "${{ params.n || 0 }}"
            in_text: "rows=${{ steps.found.outputs.rows }}"
`
	rr := runProbeGHAFlow(t, app, responseValueFlow("", steps), `{"obj":{"a":1},"blank":"","text":"[1]","n":7}`)
	want := `{"rows":[{"id":1},{"id":2}],"empty":[],"second":[{"id":1},{"id":2}],"missing":[],
		"object":{"a":1},"no_object":{},"blank":[],"sent_text":"[1]","scalar":"7",
		"in_text":"rows=[{\"id\":1},{\"id\":2}]"}`
	if rr.Code != 200 || !jsonEqual(t, rr.Body.String(), want) {
		t.Fatalf("%d %s\nwant %s", rr.Code, rr.Body.String(), want)
	}
}
