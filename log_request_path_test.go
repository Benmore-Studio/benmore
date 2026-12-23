//go:build !cli

package main

import (
	"bytes"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

// A visitor chooses the path. Written decoded, `%0a` in it started a log line
// of the visitor's own.
func TestALoggedPathStaysOnItsLine(t *testing.T) {
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(previous)
	r := httptest.NewRequest("POST", "/a%0aFORGED%1b[2J", nil)
	validateCSRF(r)
	requireCSRF(httptest.NewRecorder(), r)
	if text := out.String(); strings.Contains(text, "\nFORGED") || strings.Contains(text, "\x1b") || strings.Count(text, "%0aFORGED") < 2 {
		t.Fatalf("logged %q", text)
	}
}
