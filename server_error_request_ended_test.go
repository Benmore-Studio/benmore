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
	"time"
)

// A lookup that ended because its request did leaves no SERVER ERROR line in
// the journal, whether the request was cancelled or ran into its own
// deadline: nobody is waiting for either, and under load one line per
// abandoned request buries the real errors. A deadline that is not the
// request's own (an operation with a timeout of its own) is a real failure
// and keeps its line.
func TestRequestEndedByItsOwnContextLeavesNoJournalLine(t *testing.T) {
	live := func() *http.Request { return httptest.NewRequest(http.MethodGet, "/api/notes", nil) }
	cancelled := func() *http.Request {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return live().WithContext(ctx)
	}
	timedOut := func() *http.Request {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		t.Cleanup(cancel)
		return live().WithContext(ctx)
	}
	innerTimeout := func() error {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		return fmt.Errorf("upstream call: %w", ctx.Err())
	}
	for name, tc := range map[string]struct {
		r    *http.Request
		err  error
		line bool
	}{
		"request cancelled, query cancelled":                     {cancelled(), fmt.Errorf("query: %w", context.Canceled), false},
		"request past its deadline, query ended by it":           {timedOut(), fmt.Errorf("query: %w", context.DeadlineExceeded), false},
		"request past its deadline, query cancelled":             {timedOut(), context.Canceled, false},
		"live request, an inner operation timed out":             {live(), innerTimeout(), true},
		"request cancelled, an inner operation timed out":        {cancelled(), innerTimeout(), true},
		"request past its deadline, another error":               {timedOut(), errors.New("no such table: notes"), true},
		"live request, a cancellation that is not the request's": {live(), context.Canceled, true},
	} {
		var id string
		journal := captureLog(t, func() { id = noteServerError(tc.r, "session", tc.err) })
		if id == "" {
			t.Errorf("%s: no request id", name)
		}
		if got := strings.Contains(journal, "SERVER ERROR [session]"); got != tc.line {
			t.Errorf("%s: journal line written = %v, want %v\n%s", name, got, tc.line, journal)
		}
		if requestEndedError(tc.r, tc.err) == tc.line {
			t.Errorf("%s: requestEndedError = %v", name, !tc.line)
		}
	}

	// The session lookup of a request that is past its deadline: no session,
	// no line.
	app, sid := readPoolTestApp(t)
	app.Design = &DesignConfig{Auth: map[string]string{}, SEO: map[string]string{}}
	r := timedOut()
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	var s *Session
	journal := captureLog(t, func() { s = resolveRequestSession(app, r) })
	if s != nil {
		t.Errorf("a request past its deadline resolved a session")
	}
	if strings.Contains(journal, "SERVER ERROR") {
		t.Errorf("a session lookup ended by its request's deadline wrote a journal line:\n%s", journal)
	}
}
