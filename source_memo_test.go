package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A kept result is the one working it out again would give, a different part
// list is a different entry, and a memo at its limit drops the entries that
// were not asked for again, not the ones in use.
func TestSourceMemoKeepsByParts(t *testing.T) {
	m := newSourceMemo[int](4, 1<<20)
	calls := 0
	get := func(parts ...string) int {
		return m.get(func() int { calls++; return calls }, parts...)
	}
	if a, b := get("x", "content"), get("x", "content"); a != 1 || b != 1 || calls != 1 {
		t.Fatalf("same parts: got %d then %d after %d computes, want 1, 1, 1", a, b, calls)
	}
	// The parts are hashed with their lengths: ("ab","c") is not ("a","bc").
	first := get("ab", "c")
	if b := get("a", "bc"); first == b {
		t.Fatalf("(ab,c) and (a,bc) share an entry: %d", first)
	}
	// Four entries, in two generations of two. One that is asked for again
	// survives any number of new ones; one that is not is dropped.
	for _, name := range []string{"fourth", "fifth", "sixth", "seventh", "eighth"} {
		before := calls
		get(name)
		if got := get("x", "content"); got != 1 || calls != before+1 {
			t.Fatalf("after %q the entry in use was worked out again: got %d after %d computes", name, got, calls-before)
		}
		if n, _ := m.held(); n > 4 {
			t.Fatalf("after %q the memo holds %d entries, limit 4", name, n)
		}
	}
	before := calls
	if again := get("ab", "c"); again == first || calls != before+1 {
		t.Fatalf("an entry not asked for while six others were added was kept: got %d (first %d)", again, first)
	}
}

// A memo is bounded by the heap its values keep, not only by their number: a
// value over a sixteenth of the budget is not kept, the total never passes
// the budget, and an entry in use survives the others coming and going.
func TestSourceMemoByteBudget(t *testing.T) {
	const budget = 64 << 10
	m := newSourceMemo[string](1000, budget)
	computes := map[string]int{}
	get := func(name string, size int) string {
		return m.get(func() string { computes[name]++; return strings.Repeat("w", size) }, name)
	}
	// 5000 bytes is over budget/16 = 4096.
	for range 3 {
		if v := get("large", 5000); len(v) != 5000 {
			t.Fatalf("large value answered with %d bytes", len(v))
		}
	}
	if n, bytes := m.held(); computes["large"] != 3 || n != 0 || bytes != 0 {
		t.Fatalf("a value over a sixteenth of the budget was kept: %d computes, %d entries, %d bytes", computes["large"], n, bytes)
	}
	get("hot", 2000)
	most := int64(0)
	for i := range 400 {
		get(fmt.Sprintf("cold %d", i), 2000)
		get("hot", 2000)
		n, bytes := m.held()
		most = max(most, bytes)
		if bytes > budget || n > 1000 {
			t.Fatalf("after %d values of 2000 bytes the memo holds %d entries and %d bytes, budget %d", i+1, n, bytes, budget)
		}
	}
	if most < budget/2 {
		t.Errorf("the memo never held more than %d of its %d bytes", most, budget)
	}
	if computes["hot"] != 1 {
		t.Errorf("the entry in use was worked out %d times while 400 others came and went", computes["hot"])
	}
	if get("cold 0", 2000); computes["cold 0"] != 2 {
		t.Errorf("an entry not asked for while 800 KB of others were added was kept (%d computes)", computes["cold 0"])
	}
}

// A flow file's advisory warnings are the same on a hit, and an edited file
// is judged by its own bytes.
func TestFlowFileAdvisoryWarningsFollowContent(t *testing.T) {
	flowFileAdvisoryMemo.reset()
	templated := "on:\n  request:\n    path: /api/go\n    method: GET\njobs:\n  go:\n    steps:\n      - id: out\n        run: redirect\n        with:\n          to: \"${{ request.next }}\"\n"
	pinned := strings.Replace(templated, `"${{ request.next }}"`, "/done", 1)

	first := flowFileAdvisoryWarnings(templated)
	if !slices.ContainsFunc(first, func(m string) bool { return strings.Contains(m, "redirects to a templated") }) {
		t.Fatalf("templated redirect not reported: %q", first)
	}
	if again := flowFileAdvisoryWarnings(templated); !slices.Equal(first, again) {
		t.Fatalf("a hit answered differently:\n%q\n%q", first, again)
	}
	if fixed := flowFileAdvisoryWarnings(pinned); slices.ContainsFunc(fixed, func(m string) bool { return strings.Contains(m, "redirects to a templated") }) {
		t.Fatalf("the corrected file still carries the old file's warning: %q", fixed)
	}
	// And through the check's own entry point, from the files on disk.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "flows"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "flows", "go.yaml")
	for _, step := range []struct {
		content string
		want    bool
	}{{templated, true}, {pinned, false}, {templated, true}} {
		if err := os.WriteFile(path, []byte(step.content), 0o644); err != nil {
			t.Fatal(err)
		}
		got := slices.ContainsFunc(redirectWarnings(dir), func(f CheckFinding) bool {
			return f.File == filepath.Join("flows", "go.yaml") && strings.Contains(f.Message, "redirects to a templated")
		})
		if got != step.want {
			t.Fatalf("redirect warning reported=%v, want %v", got, step.want)
		}
	}
}

// The credential refusal names the file it was asked about, also when the
// same bytes were scanned before under another name, and a clean answer for
// one content is not given for another.
func TestCommittedSecretScanKeptByNameAndContent(t *testing.T) {
	committedSecretMemo.reset()
	secret := "key: " + "AKIA" + "ABCDEFGHIJKLMNOP" + "\n"
	for range 2 {
		if msg := validateNoCommittedSecrets("flows/a.yaml", secret); !strings.Contains(msg, "a.yaml") {
			t.Fatalf("refusal for a.yaml = %q", msg)
		}
		if msg := validateNoCommittedSecrets("hooks/b.yaml", secret); !strings.Contains(msg, "b.yaml") || strings.Contains(msg, "a.yaml") {
			t.Fatalf("refusal for b.yaml = %q", msg)
		}
		if msg := validateNoCommittedSecrets("flows/a.yaml", "key: ${{ env.AWS_KEY }}\n"); msg != "" {
			t.Fatalf("clean file refused: %q", msg)
		}
	}
}

// An over-budget document is refused every time it is checked, with the same
// words, and a document within the budget keeps passing.
func TestYAMLShapeVerdictKept(t *testing.T) {
	yamlShapeMemo.reset()
	var b strings.Builder
	for i := 0; i < 21000; i++ {
		b.WriteString("k")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString(string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + string(rune('a'+(i/17576)%26)))
		b.WriteString(": 1\n")
	}
	wide := []byte(b.String())
	first := checkYAMLShape(wide)
	if first == nil {
		t.Fatal("a 21,000-key mapping passed the shape budget")
	}
	for range 2 {
		if again := checkYAMLShape(wide); again == nil || again.Error() != first.Error() {
			t.Fatalf("a repeated check answered %v, want %v", again, first)
		}
	}
	for range 2 {
		if err := checkYAMLShape([]byte("a: 1\nb: [1, 2]\n")); err != nil {
			t.Fatalf("small document refused: %v", err)
		}
	}
}

// The table names follow the schema file's bytes, and a caller that changes
// the map it was handed does not change what the next caller reads.
func TestSchemaTableNamesFollowSchemaBytes(t *testing.T) {
	schemaTableNamesMemo.reset()
	dir := t.TempDir()
	write := func(schema string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte(schema), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("model Invoice {\n  id Int @id @default(autoincrement())\n}\n")
	names := loadSchemaTableNames(dir)
	if !names["invoices"] || len(names) != 1 {
		t.Fatalf("tables = %v, want invoices", names)
	}
	names["injected"] = true
	if again := loadSchemaTableNames(dir); again["injected"] || !again["invoices"] {
		t.Fatalf("a caller's change reached the kept map: %v", again)
	}
	write("model Invoice {\n  id Int @id @default(autoincrement())\n}\n\nmodel Payment {\n  id Int @id @default(autoincrement())\n}\n")
	if changed := loadSchemaTableNames(dir); !changed["payments"] || !changed["invoices"] {
		t.Fatalf("tables after the schema changed = %v", changed)
	}
}
