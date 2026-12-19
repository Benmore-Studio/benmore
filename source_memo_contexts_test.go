//go:build !cli && !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func resetSourceCheckMemos() {
	flowFileAdvisoryMemo.reset()
	committedSecretMemo.reset()
	schemaTableNamesMemo.reset()
	yamlShapeMemo.reset()
	flowParseCacheReset()
}

func checkReportText(r CheckReport) string {
	var lines []string
	for _, f := range r.Findings {
		lines = append(lines, fmt.Sprintf("%s|%s|%s|%s", f.Severity, f.Source, f.File, f.Message))
	}
	sort.Strings(lines)
	return fmt.Sprintf("errors=%d warnings=%d\n%s", r.Errors, r.Warnings, strings.Join(lines, "\n"))
}

// A remembered result is used only for the same bytes of the same file, and never carries one context's verdict into another. Every scenario
// is judged once with nothing remembered (the answer working it out gives),
// then all scenarios are judged again in several orders with everything
// remembered; each answer must equal the first.
func TestSourceCheckVerdictsDoNotCrossContexts(t *testing.T) {
	t.Setenv("BENMORE_TEST_BOOT", "0")
	secret := "AKIA" + "ABCDEFGHIJKLMNOP"
	const invoices = "model Invoice {\n  id Int @id @default(autoincrement())\n  title String\n}\n"
	const payments = "model Payment {\n  id Int @id @default(autoincrement())\n  title String\n}\n"
	eventFlow := "on:\n  event:\n    table: invoices\n    op: insert\njobs:\n  note:\n    steps:\n      - run: sql\n        with: { query: \"UPDATE invoices SET title = title WHERE id = :id\" }\n"
	redirectFlow := "on:\n  request:\n    path: /api/go\n    method: GET\njobs:\n  go:\n    steps:\n      - id: out\n        run: redirect\n        with:\n          to: \"${{ request.next }}\"\n"
	pinnedFlow := strings.Replace(redirectFlow, `"${{ request.next }}"`, "/done", 1)
	secretFlow := "on:\n  request:\n    path: /api/key\n    method: GET\njobs:\n  key:\n    steps:\n      - run: respond\n        with: { status: 200, json: { key: \"" + secret + "\" } }\n"
	cleanFlow := strings.Replace(secretFlow, secret, "${{ env.AWS_KEY }}", 1)
	var wide strings.Builder
	wide.WriteString("notes:\n")
	for i := 0; i < 21000; i++ {
		fmt.Fprintf(&wide, "  k%d%s: 1\n", i, strings.Repeat("x", i%7))
	}

	appA, appB := t.TempDir(), t.TempDir() // same relative paths, different bytes
	for dir, schema := range map[string]string{appA: invoices, appB: payments} {
		writeTestFile(t, dir, "app.yaml", "frontend:\n  stack: html\n")
		writeTestFile(t, dir, "schema.prisma", schema)
	}
	writeTestFile(t, appA, "flows/shared.yaml", redirectFlow)
	writeTestFile(t, appB, "flows/shared.yaml", pinnedFlow)
	writeTestFile(t, appA, "flows/key.yaml", cleanFlow)
	writeTestFile(t, appB, "flows/key.yaml", secretFlow)
	writeTestFile(t, appA, "flows/event.yaml", eventFlow) // table exists in A
	writeTestFile(t, appB, "flows/event.yaml", eventFlow) // same bytes, no such table in B

	// A reviewed-connector app; the same files and review beside one flow
	// file the review does not cover (a stale review); and the same files with
	// no mcp.yaml at all.
	reviewed := newOwnedFieldFixture(t, ownedTaskDecl).app.Dir
	stale, unreviewed := t.TempDir(), t.TempDir()
	extra := reloadFlowKnobs{method: "GET", path: "/api/extra", auth: "none", marker: "x"}.yaml()
	for _, name := range []string{"schema.sql", "app.yaml", "env.yaml", "flows/complete_item.yaml", "mcp.yaml"} {
		data, err := os.ReadFile(filepath.Join(reviewed, name))
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, stale, name, string(data))
		if name != "mcp.yaml" {
			writeTestFile(t, unreviewed, name, string(data))
		}
	}
	writeTestFile(t, stale, "flows/extra.yaml", extra)
	writeTestFile(t, unreviewed, "flows/extra.yaml", extra)
	manifest, err := os.ReadFile(filepath.Join(reviewed, "mcp.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	type scenario struct {
		name string
		run  func() string
	}
	scenarios := []scenario{
		{"gate A flows/key.yaml secret", func() string { return ValidateOnWriteIn(appA, "flows/key.yaml", secretFlow) }},
		{"gate A flows/key.yaml clean", func() string { return ValidateOnWriteIn(appA, "flows/key.yaml", cleanFlow) }},
		{"gate B flows/key.yaml secret", func() string { return ValidateOnWriteIn(appB, "flows/key.yaml", secretFlow) }},
		{"gate B flows/key.yaml clean", func() string { return ValidateOnWriteIn(appB, "flows/key.yaml", cleanFlow) }},
		{"gate A hooks/key.yaml secret (other directory, same base name)", func() string { return ValidateOnWriteIn(appA, "hooks/key.yaml", secretFlow) }},
		{"gate A flows/other.yaml secret (other name)", func() string { return ValidateOnWriteIn(appA, "flows/other.yaml", secretFlow) }},
		{"gate A flows/event.yaml (table in schema)", func() string { return ValidateOnWriteIn(appA, "flows/event.yaml", eventFlow) }},
		{"gate B flows/event.yaml (table not in schema)", func() string { return ValidateOnWriteIn(appB, "flows/event.yaml", eventFlow) }},
		{"gate A flows/shared.yaml templated redirect", func() string { return ValidateOnWriteIn(appA, "flows/shared.yaml", redirectFlow) }},
		{"gate B flows/shared.yaml pinned redirect", func() string { return ValidateOnWriteIn(appB, "flows/shared.yaml", pinnedFlow) }},
		{"gate A hooks.yaml over the YAML budget", func() string { return ValidateOnWriteIn(appA, "hooks.yaml", wide.String()) }},
		{"gate B hooks.yaml small", func() string {
			return ValidateOnWriteIn(appB, "hooks.yaml", "notes:\n  after_insert:\n    - sql: \"UPDATE notes SET title = title\"\n")
		}},
		{"gate reviewed app flows/extra.yaml", func() string { return ValidateOnWriteIn(reviewed, "flows/extra.yaml", extra) }},
		{"gate unreviewed app flows/extra.yaml", func() string { return ValidateOnWriteIn(unreviewed, "flows/extra.yaml", extra) }},
		{"check A whole app", func() string { return checkReportText(RunSourceCheck(appA, "")) }},
		{"check B whole app", func() string { return checkReportText(RunSourceCheck(appB, "")) }},
		{"check A after flows/event.yaml", func() string { return checkReportText(RunSourceCheck(appA, "flows/event.yaml")) }},
		{"check B after flows/event.yaml", func() string { return checkReportText(RunSourceCheck(appB, "flows/event.yaml")) }},
		{"check A after flows/shared.yaml", func() string { return checkReportText(RunSourceCheck(appA, "flows/shared.yaml")) }},
		{"check B after flows/shared.yaml", func() string { return checkReportText(RunSourceCheck(appB, "flows/shared.yaml")) }},
		{"gate reviewed app mcp.yaml (its own review)", func() string { return ValidateOnWriteIn(reviewed, "mcp.yaml", string(manifest)) }},
		{"gate stale app mcp.yaml (same bytes, source moved on)", func() string { return ValidateOnWriteIn(stale, "mcp.yaml", string(manifest)) }},
		{"gate stale app flows/extra.yaml", func() string { return ValidateOnWriteIn(stale, "flows/extra.yaml", extra) }},
		{"check reviewed app", func() string { return checkReportText(RunSourceCheck(reviewed, "")) }},
		{"check stale app", func() string { return checkReportText(RunSourceCheck(stale, "")) }},
		{"check unreviewed app", func() string { return checkReportText(RunSourceCheck(unreviewed, "")) }},
		{"check stale app after flows/extra.yaml", func() string { return checkReportText(RunSourceCheck(stale, "flows/extra.yaml")) }},
		{"check unreviewed app after flows/extra.yaml", func() string { return checkReportText(RunSourceCheck(unreviewed, "flows/extra.yaml")) }},
		{"tables A", func() string { return fmt.Sprint(loadSchemaTableNames(appA)) }},
		{"tables B", func() string { return fmt.Sprint(loadSchemaTableNames(appB)) }},
		{"redirect warnings A", func() string { return fmt.Sprint(redirectWarnings(appA)) }},
		{"redirect warnings B", func() string { return fmt.Sprint(redirectWarnings(appB)) }},
	}
	want := make([]string, len(scenarios))
	for i, s := range scenarios {
		resetSourceCheckMemos()
		want[i] = s.run()
	}
	// The fixture separates the contexts: the pairs must answer differently.
	differ := func(a, b string) {
		t.Helper()
		var ia, ib = -1, -1
		for i, s := range scenarios {
			if s.name == a {
				ia = i
			}
			if s.name == b {
				ib = i
			}
		}
		if ia < 0 || ib < 0 {
			t.Fatalf("no scenario %q / %q", a, b)
		}
		if want[ia] == want[ib] {
			t.Errorf("fixture: %q and %q answer alike, so the pair proves nothing:\n%s", a, b, want[ia])
		}
	}
	differ("gate A flows/key.yaml secret", "gate A flows/key.yaml clean")
	differ("gate A flows/key.yaml secret", "gate A flows/other.yaml secret (other name)")
	differ("gate A flows/event.yaml (table in schema)", "gate B flows/event.yaml (table not in schema)")
	differ("check A whole app", "check B whole app")
	differ("check A after flows/shared.yaml", "check B after flows/shared.yaml")
	differ("check reviewed app", "check stale app")
	differ("check stale app", "check unreviewed app")
	differ("gate reviewed app mcp.yaml (its own review)", "gate stale app mcp.yaml (same bytes, source moved on)")
	differ("tables A", "tables B")
	differ("redirect warnings A", "redirect warnings B")
	differ("gate A hooks.yaml over the YAML budget", "gate B hooks.yaml small")
	for i, s := range scenarios {
		t.Logf("%-62s -> %s", s.name, strings.SplitN(strings.TrimSpace(want[i]), "\n", 2)[0][:min(110, len(strings.SplitN(strings.TrimSpace(want[i]), "\n", 2)[0]))])
	}

	orders := [][]int{nil, nil, nil, nil}
	for i := range scenarios {
		orders[0] = append(orders[0], i)                      // forward
		orders[1] = append(orders[1], len(scenarios)-1-i)     // backward
		orders[2] = append(orders[2], (i*7+3)%len(scenarios)) // 7 is coprime with the count below
		orders[3] = append(orders[3], (i*11+5)%len(scenarios))
	}
	if len(scenarios)%7 == 0 || len(scenarios)%11 == 0 {
		t.Fatal("fixture: orders are not permutations")
	}
	resetSourceCheckMemos()
	for pass, order := range orders {
		for round := 0; round < 2; round++ { // the second round is all hits
			for _, i := range order {
				if got := scenarios[i].run(); got != want[i] {
					t.Errorf("order %d round %d: %q answered differently with results remembered:\n--- remembered\n%s\n--- worked out\n%s", pass, round, scenarios[i].name, got, want[i])
				}
			}
		}
	}

	// The same path, its content changed between two checks, on disk.
	for i, step := range []struct {
		content string
		refused bool
	}{{cleanFlow, false}, {secretFlow, true}, {cleanFlow, false}, {secretFlow, true}} {
		writeTestFile(t, appA, "flows/key.yaml", step.content)
		report := RunSourceCheck(appA, "flows/key.yaml")
		got := false
		for _, f := range report.Findings {
			got = got || (f.File == "flows/key.yaml" && strings.Contains(f.Message, "[secrets]"))
		}
		if got != step.refused {
			t.Errorf("step %d: credential finding=%v, want %v:\n%s", i, got, step.refused, checkReportText(report))
		}
	}
}

// Each memo holds at most its limit of entries and of bytes, whatever is
// asked of it, and a credential refusal stays short.
func TestSourceCheckMemosStayWithinTheirLimits(t *testing.T) {
	resetSourceCheckMemos()
	t.Cleanup(resetSourceCheckMemos)
	type bounded interface {
		held() (int, int64)
	}
	fill := func(name string, m bounded, limit int, maxBytes int64, add func(i int)) {
		t.Helper()
		most := 0
		for i := 0; i < limit+limit/2+25; i++ {
			add(i)
			n, bytes := m.held()
			most = max(most, n)
			if n > limit || bytes > maxBytes {
				t.Fatalf("%s holds %d entries and %d bytes after %d distinct inputs; limits %d and %d", name, n, bytes, i+1, limit, maxBytes)
			}
		}
		if most < limit/2 {
			t.Errorf("%s never held more than %d entries of the %d allowed", name, most, limit)
		}
	}
	fill("committedSecretMemo", committedSecretMemo, committedSecretMemo.max, committedSecretMemo.maxBytes, func(i int) { validateNoCommittedSecrets("flows/a.yaml", fmt.Sprintf("n: %d\n", i)) })
	fill("yamlShapeMemo", yamlShapeMemo, yamlShapeMemo.max, yamlShapeMemo.maxBytes, func(i int) { checkYAMLShape([]byte(fmt.Sprintf("n: %d\n", i))) })
	fill("flowFileAdvisoryMemo", flowFileAdvisoryMemo, flowFileAdvisoryMemo.max, flowFileAdvisoryMemo.maxBytes, func(i int) { flowFileAdvisoryWarnings(fmt.Sprintf("n: %d\n", i)) })
	dir := t.TempDir()
	fill("schemaTableNamesMemo", schemaTableNamesMemo, schemaTableNamesMemo.max, schemaTableNamesMemo.maxBytes, func(i int) {
		writeTestFile(t, dir, "schema.prisma", fmt.Sprintf("model Thing%d {\n  id Int @id\n}\n", i))
		loadSchemaTableNames(dir)
	})
	if msg := validateNoCommittedSecrets("flows/a.yaml", "key: AKIA"+"ABCDEFGHIJKLMNOP\n"+strings.Repeat("x: 1\n", 100000)); len(msg) > 600 {
		t.Errorf("credential refusal kept is %d bytes", len(msg))
	}
}
