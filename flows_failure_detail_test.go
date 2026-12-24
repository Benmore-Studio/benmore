//go:build !cli

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// flowFailureAnswer reads a failed flow's answer: one JSON object, the
// flow_no_response diagnostic, whose "message" is the server-error text.
// Nothing precedes the JSON, so res.json() parses the answer.
func flowFailureAnswer(t *testing.T, rr *httptest.ResponseRecorder) (string, map[string]any) {
	t.Helper()
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("failed flow answer Content-Type = %q, want JSON: %q", ct, rr.Body.String())
	}
	var diag map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &diag); err != nil {
		t.Fatalf("failed flow answer is not one JSON object: %v %q", err, rr.Body.String())
	}
	line, _ := diag["message"].(string)
	return line, diag
}

// A failing `run: sql` step answers 500 flow_no_response naming the step and
// why it failed. Every caller gets a fixed reason (never SQLite's text); the
// step's own error and hint are in the answer only in dev mode and for a
// signed-in app admin, and always in the request log and the journal
// (FLOW ERROR lines) under the answer's request id.
func TestFailedFlowStepNamesASafeReasonAndShowsTheErrorWherePolicyAllows(t *testing.T) {
	for _, mode := range []string{"anonymous", "member", "admin", "dev"} {
		t.Run(mode, func(t *testing.T) {
			f := newServerErrorFixture(t, mode == "dev")
			adminID, adminSID := gateUser(t, f.app, "admin@example.com")
			mustExec(t, f.app.DB, "UPDATE _benmore_users SET role = 'admin' WHERE id = "+strconv.FormatInt(adminID, 10))
			flow := &Flow{Name: "add-note", Trigger: FlowTrigger{Type: "http", Method: http.MethodPost, Path: "/api/add-note"},
				Steps: []FlowStep{
					{Name: "insert_note", Type: "sql", SQL: `INSERT INTO missing_notes (body) VALUES ('x')`},
					{Type: "respond", Respond: &FlowRespond{Status: 200, Body: "ok"}},
				}}
			f.handler = func(w http.ResponseWriter, r *http.Request) { executeFlowHTTP(f.app, flow, w, r) }
			r := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/add-note", strings.NewReader(`{}`))
			r.Header.Set("Content-Type", "application/json")
			switch mode {
			case "member":
				r.Header.Set("Authorization", "Bearer "+f.sid)
			case "admin":
				r.Header.Set("Authorization", "Bearer "+adminSID)
			}
			w := httptest.NewRecorder()
			journal := captureLog(t, func() { f.logged.ServeHTTP(w, r) })

			id := w.Header().Get(requestIDHeader)
			if w.Code != http.StatusInternalServerError || !requestIDPattern.MatchString(id) {
				t.Fatalf("status %d id %q: %s", w.Code, id, w.Body.String())
			}
			line, diag := flowFailureAnswer(t, w)
			if diag["error"] != "flow_no_response" || diag["failed_step"] != "insert_note" || diag["failed_type"] != "sql" || diag["request_id"] != id {
				t.Fatalf("diagnostic lost its fields: %v", diag)
			}
			if diag["reason"] != "the statement names a table that does not exist" {
				t.Fatalf("reason = %v", diag["reason"])
			}
			detail := mode == "admin" || mode == "dev"
			stepErr, _ := diag["step_error"].(string)
			if detail {
				if !strings.Contains(stepErr, "no such table: missing_notes") || !strings.Contains(line, "no such table: missing_notes") {
					t.Fatalf("%s must see the step's error: line %q step_error %q", mode, line, stepErr)
				}
				if hint, _ := diag["hint"].(string); !strings.Contains(hint, "insert_note") {
					t.Fatalf("%s must see the step hint: %v", mode, diag["hint"])
				}
			} else {
				if strings.Contains(w.Body.String(), "missing_notes") || strings.Contains(w.Body.String(), "no such") {
					t.Fatalf("%s caller got the database's text: %s", mode, w.Body.String())
				}
				if line != "Internal error (request id: "+id+")" || diag["step_error"] != nil || diag["hint"] != nil {
					t.Fatalf("%s answer changed shape: line %q diag %v", mode, line, diag)
				}
				if hint, _ := diag["error_detail"].(string); !strings.Contains(hint, "request_id") {
					t.Fatalf("%s answer does not say where the error is: %v", mode, diag["error_detail"])
				}
			}
			// The journal has the full error on one FLOW ERROR line with the
			// request id, as `benmore tail --grep <id>` finds it.
			found := false
			for _, l := range strings.Split(journal, "\n") {
				if strings.Contains(l, "FLOW ERROR [add-note]") && strings.Contains(l, "no such table: missing_notes") && strings.Contains(l, "(request "+id+")") {
					found = true
				}
			}
			if !found {
				t.Fatalf("journal has no FLOW ERROR line with the error and request id:\n%s", journal)
			}
			rows := f.rows()
			if len(rows) != 1 || rows[0].requestID != id || !strings.Contains(rows[0].errDetail, "no such table: missing_notes") {
				t.Fatalf("request log row: %+v", rows)
			}
		})
	}
}

// The reason is a fixed phrase per kind of failure and never quotes the
// error: no table, column, value or upstream text reaches it.
func TestFlowFailureReasonNeverQuotesTheError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		stepType, err, want string
	}{
		{"sql", "sql: no such table: secret_ledger", "the statement names a table that does not exist"},
		{"sql", "sql: no such column: ssn", "the statement names a column that does not exist"},
		{"sql", `sql: near "SELEC": syntax error`, "the statement has a syntax error"},
		{"sql", "sql: UNIQUE constraint failed: users.email", "a record with the same unique value already exists"},
		{"sql", "sql: NOT NULL constraint failed: notes.body", "a required value is missing"},
		{"sql", "sql: FOREIGN KEY constraint failed", "a referenced record does not exist"},
		{"sql", "sql: CHECK constraint failed: amount > 0", "a value is not allowed"},
		{"sql", `sql: expect_rows assertion failed on step "x": 0 row(s) affected, expected >0`, "the statement returned or changed a different number of rows than expect_rows allows"},
		{"sql_dynamic", "sql_dynamic: database is locked", "the database was busy"},
		{"sql", "sql: trigger raised: alice@example.com is banned", "the statement failed"},
		{"api", "api: GET https://api.example.com/v1?key=abc returned 500: {\"detail\":\"x\"}", "the upstream service answered with an error status"},
		{"api", "api: dial tcp: connection refused", "the outbound call failed"},
		{"compute", "compute: TypeError: cannot read property 'ssn' of undefined", "the compute module failed"},
		{"email", "email: 550 mailbox unavailable", "the email could not be sent"},
		{"sql", "unresolved template reference(s) in step \"x\": steps.y.outputs.z - ...", "a ${{ }} reference in the step had no value when it ran"},
		{"", "commit: database is locked", "the database was busy"},
		{"transcribe", "transcribe: whisper exited 1", "the transcribe step failed"},
	}
	for _, c := range cases {
		got := flowFailureReason(c.stepType, errors.New(c.err))
		if got != c.want {
			t.Errorf("flowFailureReason(%q, %q) = %q, want %q", c.stepType, c.err, got, c.want)
		}
		for _, word := range []string{"secret_ledger", "ssn", "users.email", "alice", "abc", "550", "whisper"} {
			if strings.Contains(c.err, word) && strings.Contains(got, word) {
				t.Errorf("reason %q quotes %q from the error", got, word)
			}
		}
	}
}

// The hint names the cause the error text gives, not the usual suspect of the
// step type.
func TestStepFailureHintNamesTheCause(t *testing.T) {
	t.Parallel()
	cases := []struct{ stepType, err, want, not string }{
		{"sql", `sql: expect_rows assertion failed on step "x": 0 row(s) affected, expected =1`, "WHERE values", "typo"},
		{"sql", "sql: database is locked", "Another write held the database", "typo"},
		{"sql", "sql: UNIQUE constraint failed: notes.slug", "ON CONFLICT", "typo"},
		{"sql", "sql: FOREIGN KEY constraint failed", "names a row that is not there", "typo"},
		{"api", `api https://api.example.com/v1: Get "https://api.example.com/v1": context canceled`, "The caller closed the connection", "describe_auth"},
		{"api", "api: https://api.example.com/v1 returned 422: {\"error\":\"field is blocked\"}", "with.handled_statuses", "SSRF"},
		{"api", "api: https://api.example.com/v1 returned 403: no", "refused the credentials", "busy"},
		{"api", "api: https://api.example.com/files/a%2Fb returned 404: ", "`%2F`", "credentials"},
		{"api", "api: https://api.example.com/files/b returned 404: ", "ids in it", "%2F"},
		{"api", "api: https://api.example.com/v1 returned 503: ", "`retry:`", "credentials"},
		{"api", "SECURITY: blocked API request to private URL: http://127.0.0.1/x", "SSRF", "DNS"},
		{"api", "api: the host api.example.com did not resolve; nothing was sent", "DNS", "SSRF"},
		{"api", "api: the url is empty, so nothing was sent; the value it is built from is not set", "benmore env set", "SSRF"},
		{"api", "api: nothing was sent: env.KEY had no value in scope", "benmore env set", "describe_auth"},
		{"compute", "compute: unresolved template reference(s) in args: steps.a.outputs.b", "the function did not run", "Read step_error"},
		{"email", "email: `to` is empty; there is no recipient, so nothing was sent", "rendered empty", "EMAIL_FROM"},
		{"email", "email: invalid email recipient list", "not a list of email addresses", "EMAIL_FROM"},
		{"email", "email: sending is paused for this app: bounces", "benmore email <app>", "EMAIL_FROM"},
		{"email", "email: 550 mailbox unavailable", "EMAIL_FROM", "paused"},
		{"sms", "sms: invalid recipient (expected E.164, e.g. +14155551234)", "E.164", "velocity"},
	}
	for _, c := range cases {
		hint := stepFailureHint("s", c.stepType, c.err)
		if !strings.Contains(hint, c.want) || strings.Contains(hint, c.not) {
			t.Errorf("%s %q:\n%s\nwant %q and not %q", c.stepType, c.err, hint, c.want, c.not)
		}
	}
	for _, c := range []struct{ stepType, err, want string }{
		{"api", "api x: context canceled", "the caller disconnected"},
		{"api", "api: the host h did not resolve; nothing was sent", "the upstream host could not be resolved"},
		{"api", "api: x returned 422: account blocked, private data", "the upstream service answered with an error status"},
		{"webhook", "webhook: nothing was sent: env.K had no value in scope", "a ${{ }} reference in the step had no value when it ran"},
		{"email", "email: `to` is empty; there is no recipient, so nothing was sent", "the email had no recipient"},
	} {
		if got := flowFailureReason(c.stepType, errors.New(c.err)); got != c.want {
			t.Errorf("flowFailureReason(%s, %q) = %q, want %q", c.stepType, c.err, got, c.want)
		}
	}
}

// Every refused URL sends nothing; the error says which kind it was.
func TestFlowOutboundURLErrorSaysWhy(t *testing.T) {
	t.Parallel()
	for url, want := range map[string]string{
		"":                          "the url is empty",
		"api.example.com/v1":        "not an absolute http(s) URL",
		"ftp://api.example.com/v1":  "not an absolute http(s) URL",
		"https://api.invalid/v1":    "the host api.invalid did not resolve",
		"http://127.0.0.1/v1":       "blocked API request to private URL",
		"http://169.254.169.254/v1": "blocked API request to private URL",
	} {
		err := flowOutboundURLError(&FlowContext{}, "api", "API request", url)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", url, err, want)
		}
	}
	ctx := &FlowContext{Data: map[string]any{}, Params: map[string]string{}}
	step := &FlowStep{Type: "api", API: &FlowAPICall{Method: "GET", URL: "{{env.API_BASE}}/v1"}}
	if err := execAPIRequestWithClient(ctx, step, step.API, nil, nil); err == nil || !strings.Contains(err.Error(), "API_BASE had no value in scope") {
		t.Errorf("an unset env in the URL: %v", err)
	}
}

// A reference to a column of a query that returned no row names the query, in
// a respond step, in any other step, and after a respond that was passed in a
// background run.
func TestUnresolvedReferenceNamesTheEmptyQuery(t *testing.T) {
	t.Parallel()
	ctx := &FlowContext{Data: map[string]any{"note": []map[string]any{}, "other": []map[string]any{{"id": 1}}}, Params: map[string]string{}}
	rr := httptest.NewRecorder()
	ctx.Writer = rr
	if err := executeStep(ctx, &FlowStep{Type: "respond", Respond: &FlowRespond{Status: 200, Body: `{"title":"{{note.title}}"}`}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rr.Body.String(), `step \"note\" returned no rows`) {
		t.Errorf("respond hint: %s", rr.Body.String())
	}
	if err := ctx.unresolvedStepRefsError(&FlowStep{Type: "email"}, []string{"other.title"}); strings.Contains(err.Error(), "returned no rows") {
		t.Errorf("a query with rows is called empty: %v", err)
	}
	background := &FlowContext{Data: map[string]any{"note": []map[string]any{}}, Params: map[string]string{}}
	if err := executeStep(background, &FlowStep{Type: "respond", Respond: &FlowRespond{Status: 404}}); err != nil {
		t.Fatal(err)
	}
	err := executeStep(background, &FlowStep{Type: "set", Set: map[string]string{"t": "{{note.title}}"}})
	if err == nil || !strings.Contains(err.Error(), `step "note" returned no rows`) || !strings.Contains(err.Error(), "does not stop the flow") {
		t.Errorf("background run: %v", err)
	}
}

// A run that answered nobody says whether it had an answer to give.
func TestFlowNoResponseHintKnowsConditionalAnswers(t *testing.T) {
	app := secretTaintApp(t)
	run := func(steps ...FlowStep) string {
		rr := httptest.NewRecorder()
		_ = executeFlowHTTP(app, &Flow{Name: "f", Trigger: FlowTrigger{Type: "http", Method: "GET", Path: "/api/f"}, Steps: steps}, rr, httptest.NewRequest("GET", "/api/f", nil))
		return rr.Body.String()
	}
	query := FlowStep{Name: "q", Type: "sql", SQL: "SELECT 1 AS id WHERE 0"}
	answer := FlowStep{Type: "if", Condition: "q", Steps: []FlowStep{{Type: "respond", Respond: &FlowRespond{Status: 200, Body: "ok"}}}}
	if got := run(query, answer); !strings.Contains(got, "behind an `if:` that did not hold") {
		t.Errorf("conditional answer: %s", got)
	}
	if got := run(query); !strings.Contains(got, "no step was a `run: respond`") {
		t.Errorf("no answer: %s", got)
	}
}
