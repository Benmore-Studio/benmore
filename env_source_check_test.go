//go:build !cli

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestEnvSourceCheckMatchesRuntime(t *testing.T) {
	for _, data := range []string{"BAD-KEY: fixture-sensitive", "KEY: [fixture-sensitive]", "KEY: fixture-sensitive\n---\nOTHER: value", "KEY: \"fixture-sensitive\\0\""} {
		dir := t.TempDir()
		writeTestFile(t, dir, "env.yaml", data)
		if _, err := readAppEnv(dir); err == nil {
			t.Fatal("invalid fixture accepted at runtime")
		}
		if msg := ValidateOnWriteIn(dir, "env.yaml", data); msg == "" || strings.Contains(msg, "fixture-sensitive") {
			t.Errorf("expected safe rejection from validator for %q", data)
		}
		report := RunSourceCheck(dir, "")
		if report.Clean() || strings.Contains(fmt.Sprint(report), "fixture-sensitive") {
			t.Errorf("expected safe error in source check for %q", data)
		}
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "env.yaml", "KEY: 'fixture-sensitive'\nSENTRY_MIN_LEVEL: invalid\n")
	report := RunSourceCheck(dir, "")
	if !report.Clean() || !strings.Contains(fmt.Sprint(report), "SENTRY_MIN_LEVEL") || strings.Contains(fmt.Sprint(report), "fixture-sensitive") {
		t.Errorf("valid environment should preserve delivery warnings")
	}
}
