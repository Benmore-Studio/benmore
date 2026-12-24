//go:build !cli

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestErrorReportingSyntheticBypassesOnlyGroupThrottle(t *testing.T) {
	var sentry, slack atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/envelope/") {
			sentry.Add(1)
		} else {
			slack.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	app := errorGroupsFixture(t)
	t.Cleanup(func() { stopReportingTest(app) })
	storeAppEnv(app.Dir, map[string]string{"SENTRY_DSN": "https://test@93.184.216.34/1", "ERROR_SLACK_WEBHOOK": "https://93.184.216.34/slack"})
	r := app.getErrorReporter()
	r.client = reportingTestClient(server)
	for i := 0; i < 2; i++ {
		result, err := testErrorReporting(t.Context(), app)
		if err != nil || !result.Sentry.OK || !result.Slack.OK {
			t.Fatalf("test %d: %+v %v", i, result, err)
		}
	}
	if sentry.Load() != 2 || slack.Load() != 2 {
		t.Fatalf("group throttle blocked synthetic test: %d/%d", sentry.Load(), slack.Load())
	}
	// The test has its own budgets: exhausting the ones real failures use
	// does not mute it, and it never spends them.
	for r.limiter.Allow("forward") {
	}
	for r.limiter.Allow("slack") {
	}
	result, err := testErrorReporting(t.Context(), app)
	if err != nil || !result.Sentry.OK || !result.Slack.OK {
		t.Fatalf("test spent the real budgets: %+v %v", result, err)
	}
	var open int
	if err := app.DB.QueryRow(`SELECT count(*) FROM _benmore_error_groups WHERE type='error_reporting_test' AND resolved_at IS NULL`).Scan(&open); err != nil || open != 0 {
		t.Fatalf("test group left unresolved: %d %v", open, err)
	}
	for r.limiter.Allow("test") {
	}
	for r.limiter.Allow("test:slack") {
	}
	result, err = testErrorReporting(t.Context(), app)
	if err != nil || result.Sentry.OK || result.Slack.OK || !result.Sentry.Muted || !result.Slack.Muted {
		t.Fatalf("limiter bypassed: %+v %v", result, err)
	}
	if sentry.Load() != 3 || slack.Load() != 3 {
		t.Fatal("limiter allowed outbound delivery")
	}
	storeAppEnv(app.Dir, map[string]string{})
	result, err = testErrorReporting(t.Context(), app)
	if err != nil || result.Sentry.Configured || result.Slack.Configured {
		t.Fatalf("unconfigured result: %+v %v", result, err)
	}
}

// ERROR_EMAIL mails an error group once an hour, scrubbed, within its own
// budget, and a mail that cannot be sent starts nothing.
func TestErrorEmail(t *testing.T) {
	app := errorGroupsFixture(t)
	t.Cleanup(func() { stopReportingTest(app) })
	storeAppEnv(app.Dir, map[string]string{"ERROR_EMAIL": "alerts@example.test", "UPSTREAM_KEY": "privatevalue123"})
	var sent []EmailOpts
	var failure error
	registerAppMailSender(app.Dir, func(m EmailOpts) error { sent = append(sent, m); return failure })
	t.Cleanup(func() { appMailSenders.Delete(filepath.Clean(app.Dir)) })
	report := func(evs ...errorEvent) {
		t.Helper()
		for _, ev := range evs {
			reportError(app, ev)
		}
		if err := flushErrorReports(t.Context(), app); err != nil {
			t.Fatal(err)
		}
	}
	boom := errorEvent{Source: "server", Kind: "job", Level: "error", Culprit: "flow sync / step save", RequestID: "abcdef0123456789",
		Message: "upstream said <b>privatevalue123</b> for owner@example.com"}
	warning := boom
	warning.Level, warning.Message = "warning", "only a warning"
	report(boom, boom, warning)
	if len(sent) != 1 {
		t.Fatalf("%d mails, want 1: %+v", len(sent), sent)
	}
	mail := sent[0].Subject + sent[0].BodyText + sent[0].BodyHTML
	if sent[0].To != "alerts@example.test" || !strings.Contains(sent[0].Subject, "flow sync / step save") || !strings.Contains(mail, "abcdef0123456789") ||
		strings.Contains(mail, "privatevalue123") || strings.Contains(mail, "owner@example.com") || strings.Contains(sent[0].BodyHTML, "<b>") {
		t.Errorf("mail: %+v", sent[0])
	}
	app.getErrorReporter().now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	failure = errors.New("no provider for alerts@example.test")
	report(boom)
	var groups int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_error_groups WHERE level = 'error'").Scan(&groups); err != nil || len(sent) != 2 || groups != 1 {
		t.Errorf("an hour later, failing: %d mails, %d groups (%v)", len(sent), groups, err)
	}
	failure = nil
	for i := range 20 {
		next := boom
		next.Culprit = "flow other / step " + strings.Repeat("x", i+1)
		report(next)
	}
	if len(sent) != errorEmailBudget {
		t.Errorf("%d mails in an hour, want at most %d", len(sent), errorEmailBudget)
	}
	if result, err := testErrorReporting(t.Context(), app); err != nil || !result.Email.OK || result.Slack.Configured || len(sent) != errorEmailBudget+1 {
		t.Errorf("the delivery test: %+v %v", result.Email, err)
	}
	for value, ok := range map[string]bool{"": true, "a@example.test": true, "Ops <a@example.test>": true, "a@example.test, b@example.test": false, "nobody": false, " ": false} {
		if err := validateAppEnvValue("ERROR_EMAIL", value); (err == nil) != ok {
			t.Errorf("ERROR_EMAIL=%q: %v", value, err)
		}
	}
}
