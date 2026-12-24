//go:build !cli

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const queueFlowSource = `on:
  queue:
    transaction: true
    max_attempts: 2
    inputs:
      note: { type: text, required: true }
      extra: { type: text, default: usual }
      kind: { type: enum, values: [monthly, yearly], default: monthly }
jobs:
  j:
    steps:
      - run: sql
        with:
          query: "INSERT INTO charges (note) VALUES (:note || ' ' || :extra)"
          params: { note: "${{ params.note }}", extra: "${{ params.extra }}" }
`

func enqueueingFlow(with string) string {
	return "on:\n  request:\n    method: POST\n    path: /api/start\n    auth: none\njobs:\n  j:\n    steps:\n      - run: enqueue\n        with: { flow: bill, with: " + with + " }\n      - run: respond\n        with: { status: 202, body: { ok: true } }\n"
}

// A queue flow has no address. Only a job that names it runs it, with its
// declared inputs, defaults, transaction and number of attempts.
func TestQueueFlowRunsFromAJobAndHasNoRoute(t *testing.T) {
	app := newFlowAttemptsApp(t, map[string]string{"bill": queueFlowSource, "start": enqueueingFlow(`{ note: "${{ params.note }}", kind: "${{ params.kind }}" }`)})
	if msg := validateFlowsYAML(queueFlowSource); msg != "" {
		t.Fatalf("queue flow refused: %s", msg)
	}
	bill := flowByName(t, app, "bill")
	if bill.Trigger.Type != "queue" || bill.Trigger.Path != "" || bill.MaxAttempts != 2 || !bill.Transaction {
		t.Fatalf("loaded %+v", bill)
	}
	mux := buildAppMux(app, true, "http://localhost")
	for _, method := range []string{"GET", "POST"} {
		for _, path := range []string{"/bill", "/api/bill", "/api/_flows/bill"} {
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader("{}")))
			if rr.Code < 400 {
				t.Errorf("%s %s answered %d", method, path, rr.Code)
			}
		}
	}
	start := func(note, kind string) flowJobRow {
		req := httptest.NewRequest("POST", "/api/start", strings.NewReader(`{"note":"`+note+`","kind":"`+kind+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		if err := executeFlowHTTP(app, flowByName(t, app, "start"), rr, req); err != nil {
			t.Fatal(err)
		}
		FlushJobs(app)
		var id int64
		if err := app.DB.QueryRow("SELECT MAX(id) FROM _benmore_jobs").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return readFlowJob(t, app, id)
	}
	if job := start("march", "yearly"); job.status != "completed" || job.maxAttempts != 2 {
		t.Fatalf("job %+v", job)
	}
	var note string
	if err := app.DB.QueryRow("SELECT note FROM charges").Scan(&note); err != nil || note != "march usual" {
		t.Errorf("note %q, %v", note, err)
	}
	// A payload the inputs refuse is as wrong on a second run.
	if job := start("april", "weekly"); job.status != "failed" || job.attempts != 1 || !strings.Contains(job.err, "kind") {
		t.Errorf("a payload with an undeclared value: %+v", job)
	}
	if n := countRows(t, app, "charges"); n != 1 {
		t.Errorf("%d charges, want 1", n)
	}
}

// A cron.yaml job runs a queue flow by name.
func TestQueueFlowRunsFromCron(t *testing.T) {
	app := newFlowAttemptsApp(t, map[string]string{"bill": strings.Replace(queueFlowSource, "note: { type: text, required: true }", "note: { type: text, default: nightly }", 1)})
	app.Cron = &CronConfig{Jobs: []CronJob{{ID: "nightly", Schedule: "* * * * *", Flow: "bill"}}}
	at := time.Date(2026, 6, 19, 12, 34, 0, 0, time.UTC)
	if _, _, err := EnqueueCronJob(app.DB, "nightly", cronUniqueKey("nightly", at), cronPayload(app.Cron.Jobs[0], at), nil, 1); err != nil {
		t.Fatal(err)
	}
	if !processNextJob(app) {
		t.Fatal("no job claimed")
	}
	if n := countRows(t, app, "charges"); n != 1 {
		var why string
		_ = app.DB.QueryRow("SELECT COALESCE(error,'') FROM _benmore_jobs").Scan(&why)
		t.Errorf("%d charges, want 1 (%s)", n, why)
	}
}

func TestQueueTriggerValuesAreChecked(t *testing.T) {
	flow := func(queue string) string {
		return "on:\n  queue: " + queue + "\njobs:\n  j:\n    steps:\n      - run: sql\n        with: { query: \"DELETE FROM charges\" }\n"
	}
	for queue, want := range map[string]string{
		"{}":                                "",
		"{ max_attempts: 3 }":               "",
		"{ max_attempts: 9 }":               "on.queue.max_attempts",
		"{ path: /api/x }":                  "`on.queue`",
		"{ inputs: { a: { typ: text } } }":  "input \"a\"",
		"{ inputs: { a: { type: text } } }": "",
	} {
		if msg := validateFlowsYAML(flow(queue)); (want == "") != (msg == "") || !strings.Contains(msg, want) {
			t.Errorf("queue: %s: %q, want %q", queue, msg, want)
		}
	}
	// The identity rules of an enqueued payload are the same for a target
	// with no route.
	if msg := validateFlowsYAML(enqueueingFlow(`{ user_id: "7" }`)); !strings.Contains(msg, "user_id") {
		t.Errorf("an identity key in the payload: %q", msg)
	}
}
