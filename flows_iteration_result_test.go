//go:build !cli

package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestLoopDiscardsSkippedResults(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, "CREATE TABLE selections (picked TEXT)")
	const flow = `on:
  request: {method: POST, path: /api/select}
jobs:
  select:
    steps:
      - run: set
        with: {trail: ''}
      - for_each: ${{ params.providers }}
        as: provider
        steps:
          - if: ${{ provider }} == 'a'
            steps:
              - id: first
                run: sql
                query: "SELECT 'A' AS code"
            else:
              - id: second
                run: sql
                query: "SELECT 'B' AS code"
          - run: set
            with: {trail: "${{ trail }}${{ provider }}"}
          - run: sql
            query: "INSERT INTO selections VALUES (:a || :b)"
            params:
              a: "${{ steps.first.outputs.code | default:'-' }}"
              b: "${{ steps.second.outputs.code | default:'-' }}"
      - run: respond
        with:
          status: 200
          body: {trail: "${{ trail }}", last: "${{ steps.first.outputs.code }}", sent: "${{ params.first }}"}
`
	rr := runProbeGHAFlow(t, app, flow, `{"providers":["a","b","a"],"first":"request"}`)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"trail":"aba"`) || !strings.Contains(rr.Body.String(), `"last":"A"`) || !strings.Contains(rr.Body.String(), `"sent":"request"`) {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	var rows string
	if err := app.DB.QueryRow("SELECT group_concat(picked, ',') FROM (SELECT picked FROM selections ORDER BY rowid)").Scan(&rows); err != nil || rows != "A-,-B,A-" {
		t.Fatalf("stored %q, want A-,-B,A- (%v)", rows, err)
	}
}

func TestRepeatedAPIOutputReplacesFields(t *testing.T) {
	ctx := &FlowContext{Data: map[string]any{"fetchExtra": "keep"}, Params: map[string]string{}}
	step := &FlowStep{Name: "fetch", API: &FlowAPICall{Method: "GET", URL: "https://8.8.8.8/"}}
	for i, body := range []string{`{"previous":"yes","items":[{"id":1}]}`, `{"items":[]}`} {
		client := &http.Client{Transport: apiStatusRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		if err := execAPIRequestWithClient(ctx, step, step.API, nil, client); err != nil {
			t.Fatal(err)
		}
		flat := flatDataForCtx(ctx)
		for _, k := range []string{"fetch.previous", "fetch.json.previous", "fetch.json.items.0.id"} {
			if _, ok := flat[k]; ok != (i == 0) {
				t.Errorf("response %d: %s present=%t", i, k, ok)
			}
		}
		if flat["fetchExtra"] != "keep" {
			t.Fatal("lost unrelated value")
		}
	}
}
