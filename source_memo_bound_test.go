//go:build !cli

package main

import (
	"fmt"
	"strings"
	"testing"
)

// redirectFlowFile is a flow file of n templated redirects: each is one
// advisory warning of about 340 bytes, the most warning text a file can
// produce for its size.
func redirectFlowFile(n int, tag string) string {
	var steps strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&steps, "      - run: redirect\n        with: { to: \"${{ a%d }}\" }\n", i)
	}
	return "# " + tag + "\non:\n  request:\n    path: /api/go\n    method: GET\njobs:\n  go:\n    steps:\n" + steps.String()
}

// The advisory-warning memo is bounded by the text it keeps, not only by its
// 8192 entries: many pushed files with many warnings each no longer pile up
// (6.8 MB of warning text was measured for one 1.1 MB file).
func TestFlowFileAdvisoryMemoIsBoundedByBytes(t *testing.T) {
	flowFileAdvisoryMemo.reset()
	t.Cleanup(flowFileAdvisoryMemo.reset)
	budget := flowFileAdvisoryMemo.maxBytes
	text := func(warnings []string) (n int64) {
		for _, w := range warnings {
			n += int64(len(w))
		}
		return n
	}
	flowFileAdvisoryWarnings(redirectFlowFile(1, "warm")) // what a first call allocates for good
	flowFileAdvisoryMemo.reset()
	empty := testLiveHeap()

	// 150 distinct files of about 100 KB of warnings each: 15 MB of text.
	var asked int64
	for i := 0; i < 150; i++ {
		asked += text(flowFileAdvisoryWarnings(redirectFlowFile(300, fmt.Sprintf("medium %d", i))))
	}
	held := testLiveHeap() - empty
	t.Logf("150 flow files with %.1f MB of warning text between them: the memo keeps %.1f MB of live heap (budget %d MB)", float64(asked)/(1<<20), float64(held)/(1<<20), budget>>20)
	// (Not under the race detector, which inflates the heap.)
	if !raceEnabled && held > budget {
		t.Errorf("the memo keeps %.1f MB of live heap after 150 files, over its %d MB budget", float64(held)/(1<<20), budget>>20)
	}
	if n, estimate := flowFileAdvisoryMemo.held(); estimate > budget || n == 0 {
		t.Errorf("the memo holds %d entries and an estimated %d bytes, budget %d", n, estimate, budget)
	}

	// One file whose warnings alone are a large part of the budget is not
	// kept at all, and is answered the same every time.
	flowFileAdvisoryMemo.reset()
	empty = testLiveHeap()
	large := redirectFlowFile(3000, "large")
	first := flowFileAdvisoryWarnings(large)
	size := text(first)
	first = nil
	held = testLiveHeap() - empty
	t.Logf("one %.1f MB flow file with %.1f MB of warning text: the memo keeps %.2f MB of live heap", float64(len(large))/(1<<20), float64(size)/(1<<20), float64(held)/(1<<20))
	if !raceEnabled && held > size/2 {
		t.Errorf("a file with %.1f MB of warnings left %.1f MB of live heap in the memo", float64(size)/(1<<20), float64(held)/(1<<20))
	}
	if n, _ := flowFileAdvisoryMemo.held(); n != 0 {
		t.Errorf("a file whose warnings are over a sixteenth of the budget was kept (%d entries)", n)
	}
	if again := flowFileAdvisoryWarnings(large); text(again) != size || len(again) != 3000 {
		t.Errorf("the file's warnings changed between two calls: %d warnings, %d bytes (first %d bytes)", len(again), text(again), size)
	}
}
