//go:build !cli

package main

import (
	"fmt"
	"strings"
	"testing"
)

// The estimate the flow parse cache budgets with is checked against the live
// heap a kept parse really holds, for the shapes that keep the most heap per
// byte of YAML: it must not come out below what is held, and should not be
// far above it (a parse counted at twice its size would halve the budget).
func TestHeapEstimateCoversMeasuredHeap(t *testing.T) {
	if raceEnabled {
		t.Skip("measures the live heap, which the race detector inflates")
	}
	steps := func(step string, n int) string { return largeFlowFile(step, n) }
	var wide strings.Builder
	wide.WriteString("on:\n  request:\n    method: POST\n    path: /api/big\njobs:\n  big:\n    steps:\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&wide, "      - id: call%d\n        run: api\n        with:\n          url: https://api.example.com/v1/items\n          method: POST\n          headers:\n", i)
		for h := 0; h < 12; h++ {
			fmt.Fprintf(&wide, "            X-Header-%d: \"value ${{ inputs.h%d }}\"\n", h, h)
		}
		wide.WriteString("          json:\n")
		for k := 0; k < 40; k++ {
			fmt.Fprintf(&wide, "            field_%d: { name: \"${{ inputs.f%d }}\", tags: [a, b, c], n: %d }\n", k, k, k)
		}
	}
	wide.WriteString("      - run: respond\n        with: { status: 200, json: { ok: true } }\n")
	var nested strings.Builder
	nested.WriteString("on:\n  request:\n    method: POST\n    path: /api/big\njobs:\n  big:\n    steps:\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&nested, "      - if: ${{ inputs.n > %d }}\n        steps:\n          - for_each: ${{ inputs.rows }}\n            as: row\n            steps:\n              - run: set\n                with: { last%d: \"${{ row.title }}\" }\n        else:\n          - run: set\n            with: { last%d: none }\n", i, i, i)
	}
	nested.WriteString("      - run: respond\n        with: { status: 200, json: { ok: true } }\n")
	var long strings.Builder
	long.WriteString("on:\n  request:\n    method: POST\n    path: /api/big\njobs:\n  big:\n    steps:\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&long, "      - id: q%d\n        run: sql\n        with: { query: \"SELECT id FROM items WHERE name IN (%s'z')\" }\n", i, strings.Repeat("'abcdefgh', ", 2000))
	}
	long.WriteString("      - run: respond\n        with: { status: 200, json: { ok: true } }\n")
	// An alias stands for a whole step in five bytes of YAML.
	aliased := "on:\n  request:\n    method: GET\n    path: /api/big\njobs:\n  big:\n    steps:\n      - &s\n        run: set\n        with: { a: b }\n" + strings.Repeat("      - *s\n", 20000) + "      - run: respond\n        with: { status: 200, json: { ok: true } }\n"
	// Many small flows in one file.
	var jobs strings.Builder
	jobs.WriteString("on:\n  request:\n    method: GET\n    path: /api/big\njobs:\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&jobs, "  job%d:\n    steps:\n      - run: respond\n        with: { status: 200, json: { n: %d } }\n", i, i)
	}

	for _, shape := range []struct{ name, body string }{
		{"sql steps", steps(bigSQLStepYAML, 4000)},
		{"small steps", steps(bigSetStepYAML, 20000)},
		{"flow-style steps", steps("      - {run: set, with: {a%d: b}}\n", 20000)},
		{"aliased steps", aliased},
		{"nested steps", nested.String()},
		{"api steps with wide maps", wide.String()},
		{"long strings", long.String()},
		{"many jobs", jobs.String()},
	} {
		t.Run(shape.name, func(t *testing.T) {
			t.Cleanup(flowParseCacheReset)
			dir := t.TempDir()
			writeTestFile(t, dir, "flows/big.yaml", shape.body)
			load := func() {
				t.Helper()
				if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) == 0 {
					t.Fatalf("%d flows, %v", len(flows), err)
				}
			}
			load() // what a first parse of this shape allocates for good (type tables, the YAML verdict)
			flowParseCacheReset()
			empty := testLiveHeap()
			load()
			measured := testLiveHeap() - empty
			estimate := flowParseCacheBytes()
			if flowParseCacheEntryCount() != 1 {
				t.Fatalf("the parse was not kept (estimate %d bytes)", estimate)
			}
			ratio := float64(estimate) / float64(measured)
			t.Logf("%-26s %5.2f MB of YAML keeps %6.2f MB of heap (%5.1fx); estimated %6.2f MB (%.2f of measured)",
				shape.name, float64(len(shape.body))/(1<<20), float64(measured)/(1<<20), float64(measured)/float64(len(shape.body)), float64(estimate)/(1<<20), ratio)
			if ratio < 1.0 {
				t.Errorf("the estimate is %.2f of the heap really held: the cache would hold more than its budget", ratio)
			}
			if ratio > 1.5 {
				t.Errorf("the estimate is %.2f of the heap really held: the cache would use far less than its budget", ratio)
			}
		})
	}
}
