//go:build !cli

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A reload parses only the flow files whose bytes changed, and loads exactly
// what a full parse loads: the same flows, the same warnings at every load,
// and the parser's own error for a file that does not parse, every time.
func TestFlowReloadParsesOnlyChangedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "flows"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "flows", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	flowFile := func(path, status string) string {
		return fmt.Sprintf("on:\n  request:\n    method: GET\n    path: %s\njobs:\n  %s:\n    steps:\n      - run: respond\n        with: { status: %s, json: { ok: true } }\n", path, strings.TrimPrefix(path, "/api/"), status)
	}
	// A deployed file the write gate would refuse: it loads, and the load
	// logs what it loads with (TestLoaderLogsExpectRowsTheWriteGateRefuses).
	const warned = `on:
  request:
    method: POST
    path: /api/warned
jobs:
  warned:
    steps:
      - id: unquoted
        run: sql
        with: { query: "UPDATE items SET qty = 2" }
        expect_rows: !=0
`
	const warning = "`expect_rows` has no value"
	write("a.yaml", flowFile("/api/a", "200"))
	write("b.yaml", flowFile("/api/b", "200"))
	write("warned.yaml", warned)

	load := func() ([]Flow, []string) {
		t.Helper()
		var logged []string
		flows, err := loadFlowsCheckedFromSourcesSkipping(dir, true, nil, false, func(format string, args ...any) {
			logged = append(logged, fmt.Sprintf(format, args...))
		})
		if err != nil {
			t.Fatal(err)
		}
		return flows, logged
	}
	countWarning := func(logged []string) int {
		n := 0
		for _, line := range logged {
			if strings.Contains(line, "flows/warned.yaml") && strings.Contains(line, warning) {
				n++
			}
		}
		return n
	}
	byName := func(flows []Flow) map[string]Flow {
		m := map[string]Flow{}
		for _, f := range flows {
			m[f.Name] = f
		}
		return m
	}

	first, logged := load()
	if len(first) != 3 || countWarning(logged) != 1 {
		t.Fatalf("first load: %d flows, warning logged %d times: %q", len(first), countWarning(logged), logged)
	}
	// Change one file. The others come from the cache (same steps slice),
	// the changed one is parsed again, and the warning is logged again.
	write("b.yaml", flowFile("/api/b", "201"))
	second, logged := load()
	if countWarning(logged) != 1 {
		t.Fatalf("second load logged the warning %d times: %q", countWarning(logged), logged)
	}
	before, after := byName(first), byName(second)
	if &before["a"].Steps[0] != &after["a"].Steps[0] {
		t.Error("an unchanged file was parsed again")
	}
	if after["b"].Steps[0].Respond == nil || reflect.DeepEqual(before["b"], after["b"]) {
		t.Errorf("the changed file was not parsed again: %+v", after["b"].Steps)
	}

	// What the cache loads is what a full parse loads.
	flowParseCacheReset()
	fresh, freshLogged := load()
	if !reflect.DeepEqual(second, fresh) {
		t.Errorf("cached load differs from a full parse:\ncached %+v\nfull   %+v", second, fresh)
	}
	if countWarning(freshLogged) != 1 {
		t.Errorf("full parse logged the warning %d times", countWarning(freshLogged))
	}

	// A file that does not parse is refused at every load with the
	// parser's own error, and is not kept.
	write("b.yaml", "on: {}\njobs:\n  b:\n    steps:\n      - run: respond\n        with: { status: 200 }\n")
	for i := 0; i < 2; i++ {
		_, err := loadFlowsCheckedFromSourcesSkipping(dir, true, nil, false, nil)
		if err == nil || !strings.Contains(err.Error(), "flows/b.yaml") || !strings.Contains(err.Error(), "at least one trigger") {
			t.Fatalf("load %d of a broken file: %v", i, err)
		}
	}
}

// BenchmarkFlowReload measures one reload of 500 flow files after one of
// them changed, with every other file already parsed (warm) and with the
// cache emptied first (cold, the cost before the cache).
func BenchmarkFlowReload(b *testing.B) {
	dir := b.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "flows"), 0o755); err != nil {
		b.Fatal(err)
	}
	var steps strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&steps, "      - id: s%d\n        run: sql\n        with: { query: \"SELECT id, name FROM items WHERE id = :id AND org_id = :org\", params: { id: \"${{ inputs.id }}\", org: \"${{ user.org_id }}\" } }\n", i)
	}
	steps.WriteString("      - run: respond\n        with: { status: 200, json: { ok: true } }\n")
	for i := 0; i < 500; i++ {
		body := fmt.Sprintf("on:\n  request:\n    method: GET\n    path: /api/f%d\njobs:\n  f%d:\n    steps:\n%s", i, i, steps.String())
		if err := os.WriteFile(filepath.Join(dir, "flows", fmt.Sprintf("f%d.yaml", i)), []byte(body), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	reset := flowParseCacheReset
	touch := func(n int) {
		path := filepath.Join(dir, "flows", "f0.yaml")
		data, err := os.ReadFile(path)
		if err != nil {
			b.Fatal(err)
		}
		data = append(data, []byte(fmt.Sprintf("# edit %d\n", n))...)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	for _, mode := range []string{"cold", "warm"} {
		b.Run(mode, func(b *testing.B) {
			reset()
			if _, err := loadFlowsCheckedFromSourcesSkipping(dir, true, nil, false, nil); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				touch(i)
				if mode == "cold" {
					reset()
				}
				b.StartTimer()
				if _, err := loadFlowsCheckedFromSourcesSkipping(dir, true, nil, false, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
