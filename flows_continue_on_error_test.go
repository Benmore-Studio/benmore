//go:build !cli

package main

// A step with `continue_on_error: true` that fails leaves its redacted error
// text behind and the run goes on.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// runUpstreamFlow runs a flow whose outbound calls answer receives, and
// returns the requested URLs in order.
func runUpstreamFlow(t *testing.T, app *App, source, body string, answer func(*http.Request) (int, string)) ([]string, *httptest.ResponseRecorder) {
	t.Helper()
	flows, err := parseGHAFlowFile("flows/probe.yaml", []byte(source))
	if err != nil {
		t.Fatal(err)
	}
	var sent []string
	client := &http.Client{Transport: apiStatusRoundTripper(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.URL.String())
		status, text := answer(r)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
	})}
	req := httptest.NewRequest(flows[0].Trigger.Method, flows[0].Trigger.Path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	_ = executeFlowHTTPAsWithAPIClient(app, &flows[0], rr, req, nil, client)
	return sent, rr
}

func continueLoop(key string) string {
	return `      - for_each: ${{ params.names }}
        as: name
        steps:
          - id: add
            run: sql
` + key + `            with:
              query: "INSERT INTO unique_names (name) VALUES (:name) RETURNING id"
              params: { name: "${{ name }}" }
          - if: ${{ steps.add.outputs.error }}
            run: sql
            with: { query: "INSERT INTO log (note) VALUES (:e)", params: { e: "${{ steps.add.outputs.error }}" } }
          - if: ${{ steps.add.outputs.rows }}
            run: sql
            with: { query: "INSERT INTO log (note) VALUES ('stored')" }
      - run: respond
        with: { body: { last_error: "${{ steps.add.outputs.error || 'none' }}" } }
`
}

func TestContinueOnErrorStepsOverOneItem(t *testing.T) {
	app := expectRowsApp(t)
	mustExec(t, app.DB, `CREATE TABLE unique_names (id INTEGER PRIMARY KEY, name TEXT UNIQUE)`)
	mustExec(t, app.DB, `INSERT INTO unique_names (name) VALUES ('b')`)
	const body = `{"names":["a","b","c"]}`
	count := func(query string) (n int) {
		t.Helper()
		if err := app.DB.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	var rrCode int
	var rrBody string
	logged := captureLog(t, func() {
		rr := runProbeGHAFlow(t, app, responseValueFlow("", continueLoop("            continue_on_error: true\n")), body)
		rrCode, rrBody = rr.Code, rr.Body.String()
	})
	// The last item succeeded, so its own outputs hold no error.
	if rrCode != 200 || !jsonEqual(t, rrBody, `{"last_error":"none"}`) {
		t.Errorf("answer: %d %s", rrCode, rrBody)
	}
	if n := count(`SELECT COUNT(*) FROM unique_names`); n != 3 {
		t.Errorf("%d names stored, want 3", n)
	}
	if n := count(`SELECT COUNT(*) FROM log WHERE note LIKE '%UNIQUE constraint failed%'`); n != 1 {
		t.Errorf("%d error rows, want 1", n)
	}
	if n := count(`SELECT COUNT(*) FROM log WHERE note = 'stored'`); n != 2 {
		t.Errorf("outputs.rows was true for %d items, want the 2 that were stored", n)
	}
	if !strings.Contains(logged, "FLOW STEP FAILED, CONTINUING [probe/add]") || strings.Contains(logged, "FLOW ERROR") {
		t.Errorf("app log: %s", logged)
	}

	mustExec(t, app.DB, `DELETE FROM unique_names WHERE name <> 'b'`)
	rr := runProbeGHAFlow(t, app, responseValueFlow("", continueLoop("")), body)
	if rr.Code != 500 || count(`SELECT COUNT(*) FROM unique_names`) != 2 {
		t.Errorf("without the key the run stops at b: %d %s", rr.Code, rr.Body.String())
	}
}

// The text is `${{ error }}`'s: redacted, and request input where the step
// read any.
func TestContinueOnErrorTextIsRedactedAndTainted(t *testing.T) {
	app := expectRowsApp(t)
	SetAppEnv(app.Dir, "CHAT_HOOK", "hook-value-4f1c9a7e2b")
	sent, rr := runUpstreamFlow(t, app, responseValueFlow("", `      - id: call
        run: api
        continue_on_error: true
        with: { method: POST, url: "https://example.com/${{ env.CHAT_HOOK }}/send", json: { text: hi } }
      - run: respond
        with: { status: 207, body: { why: "${{ steps.call.outputs.error }}" } }
`), `{}`, func(*http.Request) (int, string) { return 500, `{"error":"down"}` })
	if len(sent) != 1 || rr.Code != 207 || !strings.Contains(rr.Body.String(), "500") {
		t.Errorf("answer: %d %s (%d calls)", rr.Code, rr.Body.String(), len(sent))
	}
	if strings.Contains(rr.Body.String(), "hook-value") {
		t.Errorf("the env value is in the error text: %s", rr.Body.String())
	}

	rr = runProbeGHAFlow(t, app, responseValueFlow("", `      - id: call
        run: api
        continue_on_error: true
        with: { url: "https://127.0.0.1/${{ params.q }}" }
      - run: sql_dynamic
        with: { query: "SELECT '${{ steps.call.outputs.error }}' AS e" }
      - run: respond
        with: { body: { ok: true } }
`), `{"q":"x"}`)
	if rr.Code != 500 {
		t.Errorf("error text that quotes request input reached sql_dynamic: %d %s", rr.Code, rr.Body.String())
	}
}

func TestContinueOnErrorRefusals(t *testing.T) {
	const sqlStep = "      - id: s\n        run: sql\n        with: { query: \"SELECT 1 AS n\" }\n"
	const tail = "      - run: respond\n        with: { body: { ok: true } }\n"
	key := "        continue_on_error: true\n"
	for name, c := range map[string]struct {
		flow, want string
	}{
		"accepted":       {responseValueFlow("", sqlStep+key+tail), ""},
		"false":          {responseValueFlow("    transaction: true\n", sqlStep+"        continue_on_error: false\n"+tail), ""},
		"reads error":    {responseValueFlow("", sqlStep+key+"      - run: respond\n        with: { body: { e: \"${{ steps.s.outputs.error || '' }}\" } }\n"), ""},
		"not a boolean":  {responseValueFlow("", sqlStep+"        continue_on_error: \"true\"\n"+tail), "written out as `true` or `false`"},
		"yes":            {responseValueFlow("", sqlStep+"        continue_on_error: yes\n"+tail), "written out as `true` or `false`"},
		"transaction":    {responseValueFlow("    transaction: true\n", sqlStep+key+tail), "transaction: true"},
		"on respond":     {responseValueFlow("", sqlStep+tail+key), "answers the request"},
		"with on_error":  {responseValueFlow("", sqlStep+key+"        on_error:\n          - run: respond\n            with: { status: 409 }\n"+tail), "keep one"},
		"on a block":     {responseValueFlow("", sqlStep+"      - if: ${{ steps.s.outputs.n }}\n"+key+"        steps:\n          - run: sql\n            with: { query: \"SELECT 1\" }\n"+tail), "Put it on the step inside"},
		"parallel child": {responseValueFlow("", "      - run: parallel\n        steps:\n          - run: sql\n            continue_on_error: true\n            with: { query: \"SELECT 1\" }\n"+tail), "direct child of `run: parallel`"},
	} {
		got := ValidateOnWrite("flows/probe.yaml", c.flow)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A file that skipped the gate behaves as if the key were not there.
	flows, err := parseGHAFlowFile("flows/probe.yaml", []byte(responseValueFlow("", sqlStep+key+"        on_error:\n          - run: respond\n            with: { status: 409 }\n"+tail)))
	if err != nil || flows[0].Steps[0].ContinueOnError {
		t.Errorf("a refused use is live: %v", err)
	}
	if err := appMCPReadFlowPolicy(&Flow{Trigger: FlowTrigger{Type: "http"}, Steps: []FlowStep{{Type: "sql", SQL: "SELECT 1", ContinueOnError: true}}}); err == nil {
		t.Error("a connector read flow may not step over a failed read")
	}
}

func TestLogStepWritesOneCappedRedactedLine(t *testing.T) {
	app := expectRowsApp(t)
	SetAppEnv(app.Dir, "PARTNER_VALUE", "partner-value-77aa31")
	logged := captureLog(t, func() {
		rr := runProbeGHAFlow(t, app, responseValueFlow("", `      - for_each: ${{ params.list }}
        as: n
        steps:
          - id: note
            run: log
            with: { level: warn, message: "item ${{ n }} ${{ params.text }}" }
      - run: respond
        with: { body: { ok: true } }
`), `{"list":[`+strings.TrimSuffix(strings.Repeat("1,", 30), ",")+`],"text":"two\nlines partner-value-77aa31"}`)
		if rr.Code != 200 {
			t.Errorf("%d %s", rr.Code, rr.Body.String())
		}
	})
	if n := strings.Count(logged, "FLOW LOG WARNING [probe/note] item 1 two lines [redacted]"); n != flowLogMaxLines {
		t.Errorf("%d lines, want %d: %.600s", n, flowLogMaxLines, logged)
	}
	if strings.Contains(logged, "partner-value") {
		t.Error("an env value is in the app log")
	}
	const tail = "      - run: respond\n        with: { body: { ok: true } }\n"
	for with, want := range map[string]string{
		`{ message: "ok" }`:                 "",
		`{ level: info }`:                   "with.message",
		`{ message: ok, level: debug }`:     "with.level",
		`{ message: "${{ env.API_KEY }}" }`: "environment values",
	} {
		got := ValidateOnWrite("flows/probe.yaml", responseValueFlow("", "      - run: log\n        with: "+with+"\n"+tail))
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", with, got, want)
		}
	}
}
