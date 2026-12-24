//go:build !cli

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// How a failed request is grouped: a flow by its flow and step, a route by its
// pattern, and no group for a request that ended itself or for capacity.
func TestRequestFailureGroups(t *testing.T) {
	respond := func(status int, body map[string]any) FlowStep {
		return FlowStep{Type: "respond", Name: "answer", Respond: &FlowRespond{Status: status, JSON: body}}
	}
	broken := func(handler ...FlowStep) FlowStep {
		return FlowStep{Type: "sql", Name: "save", SQL: "INSERT INTO absent VALUES (1)", OnError: handler}
	}
	var app *App // the running case's
	flow := func(steps ...FlowStep) http.HandlerFunc {
		f := &Flow{Name: "checkout", Trigger: FlowTrigger{Type: "http", Method: "POST", Path: "/api/checkout"}, Steps: steps}
		return func(w http.ResponseWriter, r *http.Request) { _ = executeFlowHTTP(app, f, w, r) }
	}
	for _, c := range []struct {
		name     string
		handler  http.HandlerFunc
		cancel   bool
		culprit  string // "" when no group is made
		route    string
		logError string
	}{
		{"flow step", flow(broken()), false, "flow checkout / step save", "/api/orders/{id}", "failed_step=\"save\""},
		{"flow with no answer", flow(FlowStep{Type: "sql", SQL: "SELECT 1"}), false, "flow checkout", "/api/orders/{id}", "flow_no_response"},
		{"respond with an unresolved reference", flow(respond(200, map[string]any{"x": "{{steps.gone.outputs.id}}"})), false, "flow checkout / step answer", "/api/orders/{id}", "template_unresolved"},
		{"503 the flow's own handler answered", flow(broken(respond(503, map[string]any{"error": "try later"}))), false, "flow checkout / step save", "/api/orders/{id}", "failed_step=\"save\""},
		{"503 a flow answers on purpose", flow(respond(503, map[string]any{"error": "closed on Sundays"})), false, "", "", "flow checkout/answer answered 503: closed on Sundays"},
		{"4xx answer names its references, not their values", flow(respond(409, map[string]any{"error": "{{email}} is taken"})), false, "", "", "flow checkout/answer answered 409: {{email}} is taken"},
		{"4xx message", flow(respond(422, map[string]any{"message": "pick a date"})), false, "", "", "flow checkout/answer answered 422: pick a date"},
		{"plain route", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }, false, "/api/orders/{id}", "/api/orders/{id}", ""},
		{"cancelled list", func(w http.ResponseWriter, r *http.Request) {
			serverErrorJSON(w, r, app, "orders", fmt.Errorf("query: %w", context.Canceled), "query failed")
		}, true, "", "", "[orders] query: context canceled"},
		{"cancelled, but another fault", func(w http.ResponseWriter, r *http.Request) {
			serverErrorJSON(w, r, app, "orders", errors.New("no such column: total"), "query failed")
		}, true, "/api/orders/{id}", "/api/orders/{id}", "no such column"},
	} {
		t.Run(c.name, func(t *testing.T) {
			app = errorJournalApp(t)
			mux := http.NewServeMux()
			mux.HandleFunc("POST /api/orders/{id}", c.handler)
			r := httptest.NewRequest("POST", "/api/orders/211", strings.NewReader("email=jane%40example.com"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if c.cancel {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			requestLogMiddleware(app, mux).ServeHTTP(httptest.NewRecorder(), r)
			if err := flushErrorReports(t.Context(), app); err != nil {
				t.Fatal(err)
			}
			var groups int
			var culprit, route, message string
			if err := app.DB.QueryRow("SELECT COUNT(*), COALESCE(MAX(culprit),''), COALESCE(MAX(json_extract(sample,'$.route')),''), COALESCE(MAX(message),'') FROM _benmore_error_groups").Scan(&groups, &culprit, &route, &message); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(culprit, "server_error") || strings.Contains(culprit, ".go:") && !strings.Contains(c.name, "another fault") {
				t.Errorf("the culprit is a line of the runtime: %q", culprit)
			}
			if want := c.culprit != ""; (groups == 1) != want || groups > 1 {
				t.Fatalf("%d error groups (%q), want one: %v", groups, culprit, want)
			}
			if c.culprit != "" && !strings.Contains(c.name, "another fault") && culprit != c.culprit {
				t.Errorf("culprit %q, want %q", culprit, c.culprit)
			}
			if route != c.route || strings.Contains(message, "POST POST") {
				t.Errorf("route %q, want %q; message %q", route, c.route, message)
			}
			close(app.Stop)
			app.workerWG.Wait()
			var logged string
			if err := app.DB.QueryRow("SELECT error FROM _benmore_request_log").Scan(&logged); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(logged, c.logError) || c.logError == "" && logged != "" || strings.Contains(logged, "jane") {
				t.Errorf("request log error %q, want %q", logged, c.logError)
			}
		})
	}
}

// A failed job or cron run groups by its flow and step, not by a shared text.
func TestBackgroundFailureCulprits(t *testing.T) {
	app := newJobsTestApp(t)
	fail := []FlowStep{{Name: "save", Type: "sql", SQL: "INSERT INTO absent VALUES (1)"}}
	app.Flows = []Flow{{Name: "sync", Steps: fail}, {Name: "bill", Steps: fail}}
	app.Cron = &CronConfig{Jobs: []CronJob{{ID: "nightly", Schedule: "@daily", Flow: "bill"}, {ID: "inline", Schedule: "@daily", Steps: fail}}}
	if _, _, err := enqueueFlowJob(app.DB, "", "sync", nil, nil, 1); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"nightly", "inline"} {
		if _, _, err := EnqueueCronJob(app.DB, id, "cron:"+id, nil, nil, 1); err != nil {
			t.Fatal(err)
		}
	}
	for processNextJob(app) {
	}
	if err := flushErrorReports(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	for _, culprit := range []string{"flow sync / step save", "flow bill / step save", "cron inline / step save"} {
		var n int
		if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_error_groups WHERE culprit = ?", culprit).Scan(&n); err != nil || n != 1 {
			t.Errorf("%d groups for %q (%v)", n, culprit, err)
		}
	}
}

// One browser failure is one group whatever record ids its URL holds.
func TestClientErrorGroupIgnoresRecordIDs(t *testing.T) {
	event := func(message, path, url string) errorEvent {
		return clientReportedEvent(clientErrorBody{Kind: "http", Message: message, Path: path, URL: url})
	}
	for _, c := range []struct{ a, b errorEvent }{
		{event("GET failed", "/api/metrics/211/results", ""), event("GET failed", "/api/metrics/88/results", "")},
		{event("boom", "", "https://app.example/orders/211"), event("boom", "", "https://app.example/orders/88")},
		{event("boom", "", "https://app.example/o/0b6c2f8a-1111-4222-8333-0123456789ab"), event("boom", "", "https://app.example/o/77")},
	} {
		if errorGroupKey(c.a) != errorGroupKey(c.b) {
			t.Errorf("%s and %s are two groups", errorCulprit(c.a), errorCulprit(c.b))
		}
	}
	if errorGroupKey(event("GET failed", "/api/metrics/1/results", "")) == errorGroupKey(event("GET failed", "/api/orders/1/results", "")) {
		t.Error("two routes share a group")
	}
}

// A crash reported while its bundle has no source map joins the group the
// mapped report made; a crash with another message does not.
func TestUnmappedCrashJoinsItsGroup(t *testing.T) {
	app, entryPath, entry, line, col := errorMapFixture(t)
	app.DB = errorGroupsFixture(t).DB
	app.Stop = make(chan struct{})
	t.Cleanup(func() { close(app.Stop); app.workerWG.Wait() })
	report := func(message, version string) {
		t.Helper()
		body := clientErrorBody{Kind: "error", Message: "Error: " + message, host: "app.example",
			Stack: fmt.Sprintf("Error\n    at crash (https://app.example/static/app.js?v=%s:%d:%d)", version, line, col)}
		reportError(app, errorEvent{clientBody: &body})
		if err := flushErrorReports(t.Context(), app); err != nil {
			t.Fatal(err)
		}
	}
	report("item 1 is gone", entry.treeVersion)
	report("item 2 is gone", "old") // a page of an earlier version
	tsxCacheMu.Lock()
	delete(tsxCache, entryPath)
	tsxCacheMu.Unlock()
	report("item 3 is gone", entry.treeVersion) // a cold bundle cache
	report("another crash", entry.treeVersion)
	rows, err := queryMetadataRows(app.DB, "SELECT message, count, sample FROM _benmore_error_groups ORDER BY count DESC")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0]["count"] != int64(3) || rows[1]["message"] != "another crash" {
		t.Fatalf("groups: %v", rows)
	}
	if !strings.Contains(valueText(rows[0]["sample"]), "crash.ts") {
		t.Errorf("the group lost its mapped sample: %v", rows[0]["sample"])
	}
	// Resolved, the group is not reopened by a raw position.
	mustExec(t, app.DB, "UPDATE _benmore_error_groups SET resolved_at = CURRENT_TIMESTAMP")
	report("item 4 is gone", entry.treeVersion)
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_error_groups").Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d groups after the resolved crash came back unmapped (%v), want 3", n, err)
	}
}

// request_log: { client_ip: false } keeps the address out of the log; a value
// that is no switch is refused, and a deployed one stores no address.
func TestRequestLogClientIPSetting(t *testing.T) {
	for doc, want := range map[string]struct {
		stored  bool
		refused bool
	}{
		"site_name: X\n":                     {stored: true},
		"request_log:\n  client_ip: true\n":  {stored: true},
		"request_log:\n  client_ip:\n":       {stored: true},
		"request_log:\n  client_ip: false\n": {},
		"request_log:\n  client_ip: no\n":    {},
		"request_log:\n  client_ip: never\n": {refused: true},
		"request_log: false\n":               {stored: true, refused: true},
	} {
		if msg := validateAppYAML(doc); (msg != "") != want.refused {
			t.Errorf("%q: the write gate says %q", doc, msg)
		}
		if want.refused && want.stored {
			continue // does not load
		}
		app := errorJournalApp(t)
		writeTestFile(t, app.Dir, "app.yaml", doc)
		app.Design = LoadAppConfigYAML(app.Dir)
		r := httptest.NewRequest("GET", "/api/orders", nil)
		r.RemoteAddr = "192.0.2.77:5555"
		requestLogMiddleware(app, http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
		close(app.Stop)
		app.workerWG.Wait()
		var ip string
		if err := app.DB.QueryRow("SELECT COALESCE(ip,'') FROM _benmore_request_log").Scan(&ip); err != nil || (ip == "192.0.2.77") != want.stored || !want.stored && ip != "" {
			t.Errorf("%q stored the address %q (%v)", doc, ip, err)
		}
	}
}
