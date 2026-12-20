//go:build !cli

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalSourceCheckUsesSourceOnly(t *testing.T) {
	old := outboundLookupIP
	t.Cleanup(func() { outboundLookupIP = old })
	outboundLookupIP = func(context.Context, string) ([]net.IP, error) {
		t.Fatal("offline check attempted DNS")
		return nil, nil
	}
	files := map[string]string{
		"app.yaml":           "seo:\n  site_name: Sample\n",
		"schema.prisma":      "model Note {\n  id Int @id @default(autoincrement())\n  title String\n}\n",
		"env.yaml":           "ERROR_SLACK_WEBHOOK: https://example.invalid/sensitive\n",
		"data.db":            "not a sqlite database",
		".benmore/app":       "linked-app\n",
		"migrations/001.sql": "THIS MUST NOT EXECUTE",
	}
	dir := writeApp(t, files)
	t.Chdir(dir)
	var out, errs bytes.Buffer
	if code := runLocalSourceCheck([]string{"--local", "--json"}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s %s", code, out.String(), errs.String())
	}
	var report CheckReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Errors != 0 || report.Findings == nil || strings.Contains(out.String(), "sensitive") {
		t.Fatalf("invalid clean report: %s (%v)", out.String(), err)
	}
	for name, body := range files {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != body {
			t.Errorf("source changed: %s", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte("model Note {\n  id missing_type_keyword @id\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runLocalSourceCheck([]string{dir, "--local"}, &out, &errs); code != 1 || !strings.Contains(out.String(), "schema.prisma") {
		t.Fatalf("invalid source: exit %d: %s %s", code, out.String(), errs.String())
	}
}

func TestLocalSourceCheckRejectsAmbiguity(t *testing.T) {
	for _, args := range [][]string{{"--local", "--env", "prod"}, {"--local", "here", "there"}} {
		var out, errs bytes.Buffer
		if code := runLocalSourceCheck(args, &out, &errs); code != 2 || out.Len() != 0 {
			t.Errorf("args %v: exit %d", args, code)
		}
	}
	for _, dir := range []string{t.TempDir(), writeApp(t, map[string]string{"app.yaml": "{}\n", ".benmore/server-secret": "fixture"})} {
		if _, err := checkLocalSource(dir); err == nil {
			t.Fatal("invalid source directory reported clean")
		}
	}
}

func TestLocalSourceCheckJourneyContract(t *testing.T) {
	const journey = "tests/journeys/home.yaml"
	const good = "assertions: [{horizontal_overflow: false}]\n"
	for _, tc := range []struct{ label, contract, source, extra, file, problem string }{
		{"typo", "", "assertions: [{horizontal_overflwo: false}]", "", journey, "horizontal_overflwo"},
		{"contract", "uszrs: {}", good, "", "verify.yaml", "uszrs"},
		{"unknown user", "", "user: missing\n" + good, "", journey, "unknown named user"},
		{"duplicate", "", good, "name: home\n" + good, "tests/journeys/other.yml", "home"},
		{"empty", "", "path: /", "", journey, "zero assertions"},
		{"valid", "users: {staff: staff@example.com}", "user: staff\n" + good, "", "", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			files := map[string]string{"app.yaml": "site_name: Test\n", journey: tc.source}
			if tc.contract != "" {
				files["verify.yaml"] = tc.contract
			}
			if tc.extra != "" {
				files["tests/journeys/other.yml"] = tc.extra
			}
			dir := writeApp(t, files)
			r, err := checkLocalSource(dir)
			if err != nil {
				t.Fatal(err)
			}
			tests := sourceCheckTestResults(dir)
			if tc.problem == "" {
				if !r.Clean() || len(tests) != 0 {
					t.Fatalf("valid journey: %+v, %+v", r, tests)
				}
				return
			}
			if r.Errors != 1 || r.Findings[0].Docs != "qa.contract" || len(tests) != 1 || tests[0].File != tc.file || !strings.Contains(tests[0].Message, tc.problem) || strings.Contains(tests[0].Message, "push") || strings.Contains(tests[0].Message, "main.Verify") {
				t.Fatalf("report %+v, test results %+v", r, tests)
			}
			if err := firstDeploySourceError(dir); err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Fatalf("first deploy: %v", err)
			}
		})
	}
}

func TestRunAppTestsExplainsJourneyOnly(t *testing.T) {
	dir := writeApp(t, map[string]string{"tests/journeys/home.yaml": "assertions: [{visible: main}]"})
	r := RunAppTests(&App{Dir: dir})
	if len(r) != 1 || r[0].Pass || !strings.Contains(r[0].Message, "tests/journeys/") || strings.Contains(r[0].Message, dir) {
		t.Fatalf("missing discovery guidance: %+v", r)
	}
}
