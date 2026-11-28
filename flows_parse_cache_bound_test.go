//go:build !cli

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// testLiveHeap is the live heap after a full collection.
func testLiveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// largeFlowFile is one flow of n steps, each built from step (one %d).
func largeFlowFile(step string, n int) string {
	var steps strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&steps, step, i)
	}
	return "on:\n  request:\n    method: GET\n    path: /api/big\njobs:\n  big:\n    steps:\n" + steps.String() + "      - run: respond\n        with: { status: 200, json: { ok: true } }\n"
}

const (
	// BenchmarkFlowReload's step, about 190 bytes of YAML.
	bigSQLStepYAML = "      - id: s%d\n        run: sql\n        with: { query: \"SELECT id, name FROM items WHERE id = :id AND org_id = :org\", params: { id: \"${{ inputs.id }}\", org: \"${{ user.org_id }}\" } }\n"
	// The smallest step a block-style file can hold, about 43 bytes.
	bigSetStepYAML = "      - run: set\n        with: { a%d: b }\n"
)

// Editing one large flow file over and over keeps one parse of it, not one
// per edit. Before the cache was bounded by what it holds, every edit left
// the previous parse live (22 MB per edit of a 3.5 MB file of SQL steps, 98 MB
// per edit of a 4.3 MB file of small steps) until 4096 entries existed.
func TestFlowParseCacheKeepsOneParsePerEditedFile(t *testing.T) {
	for _, shape := range []struct {
		name, step string
		steps      int
	}{
		{"sql steps", bigSQLStepYAML, 4000},
		{"small steps", bigSetStepYAML, 20000},
	} {
		t.Run(shape.name, func(t *testing.T) {
			flowParseCacheReset()
			t.Cleanup(flowParseCacheReset)
			dir := t.TempDir()
			body := largeFlowFile(shape.step, shape.steps)
			edit := func(n int) {
				t.Helper()
				writeTestFile(t, dir, "flows/big.yaml", body+fmt.Sprintf("# edit %d\n", n))
				if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != 1 || len(flows[0].Steps) != shape.steps+1 {
					t.Fatalf("edit %d: %d flows, %v", n, len(flows), err)
				}
			}
			empty := testLiveHeap()
			edit(0)
			one := testLiveHeap() - empty
			const edits = 8
			for n := 1; n <= edits; n++ {
				edit(n)
			}
			grown := testLiveHeap() - empty - one
			entries := flowParseCacheEntryCount()
			t.Logf("%s: a %.1f MB file keeps %.1f MB; %d more edits left %d entries and %.1f MB more live heap",
				shape.name, float64(len(body))/(1<<20), float64(one)/(1<<20), edits, entries, float64(grown)/(1<<20))
			if entries != 1 {
				t.Errorf("%d edits of one file left %d parses, want 1", edits, entries)
			}
			// One parse is kept whatever the number of edits: the heap after
			// eight more is the heap after the first, within half a parse.
			// (Not under the race detector, which inflates the heap.)
			if !raceEnabled && grown > one/2 {
				t.Errorf("%d edits of one file left %.1f MB more live heap than the first load's %.1f MB", edits, float64(grown)/(1<<20), float64(one)/(1<<20))
			}
		})
	}
}

// A flow file that is deleted leaves nothing behind, whether or not the load
// that notices succeeds.
func TestFlowParseCacheDropsDeletedFile(t *testing.T) {
	flowParseCacheReset()
	t.Cleanup(flowParseCacheReset)
	dir := t.TempDir()
	flow := func(name string) string {
		return fmt.Sprintf("on:\n  request:\n    method: GET\n    path: /api/%s\njobs:\n  %s:\n    steps:\n      - run: respond\n        with: { status: 200, json: { ok: true } }\n", name, name)
	}
	for _, name := range []string{"a", "b", "c"} {
		writeTestFile(t, dir, "flows/"+name+".yaml", flow(name))
	}
	if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != 3 {
		t.Fatalf("first load: %d flows, %v", len(flows), err)
	}
	if n := flowParseCacheEntryCount(); n != 3 {
		t.Errorf("three files keep %d parses, want 3", n)
	}
	if err := os.Remove(filepath.Join(dir, "flows", "b.yaml")); err != nil {
		t.Fatal(err)
	}
	if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != 2 {
		t.Fatalf("load after delete: %d flows, %v", len(flows), err)
	}
	if n := flowParseCacheEntryCount(); n != 2 {
		t.Errorf("after one of three files was deleted the cache keeps %d parses, want 2", n)
	}
	// A load that fails still lets go of a file that is gone.
	if err := os.Remove(filepath.Join(dir, "flows", "a.yaml")); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, dir, "flows/c.yaml", "on: {}\njobs:\n  c:\n    steps:\n      - run: respond\n        with: { status: 200 }\n")
	if _, err := loadFlowsChecked(dir, true); err == nil {
		t.Fatal("a flow file with no trigger loaded")
	}
	// c's bytes are no longer the ones that parsed, so nothing is held for
	// it either.
	if n := flowParseCacheEntryCount(); n != 0 {
		t.Errorf("after a failed load with a second file deleted the cache keeps %d parses, want 0", n)
	}
	// The whole directory goes.
	if err := os.RemoveAll(filepath.Join(dir, "flows")); err != nil {
		t.Fatal(err)
	}
	if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != 0 {
		t.Fatalf("load of an app with no flows: %d flows, %v", len(flows), err)
	}
	if n := flowParseCacheEntryCount(); n != 0 {
		t.Errorf("an app with no flow files keeps %d parses", n)
	}
}

// The process that runs the source check after every write (the hosted
// router) keeps one parse of a pushed flow file, not one per push, and none
// once the file is deleted.
func TestFlowParseCacheSourceCheckKeepsOneParsePerPushedFile(t *testing.T) {
	flowParseCacheReset()
	t.Cleanup(flowParseCacheReset)
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", "frontend:\n  stack: html\n")
	writeTestFile(t, dir, "schema.sql", "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT);\n")
	version := func(n int) string {
		return fmt.Sprintf("on:\n  request:\n    method: GET\n    path: /api/big\n    auth: none\njobs:\n  big:\n    steps:\n      - run: respond\n        with: { status: 200, json: { v: %d } }\n", n)
	}
	writeTestFile(t, dir, "flows/big.yaml", version(0))
	writeTestFile(t, dir, "flows/other.yaml", strings.ReplaceAll(version(0), "big", "other"))
	RunSourceCheck(dir, "")
	start := flowParseCacheEntryCount()
	if start != 2 {
		t.Errorf("a check of two flow files keeps %d parses, want 2", start)
	}
	for n := 1; n <= 6; n++ {
		if msg := ValidateOnWriteIn(dir, "flows/big.yaml", version(n)); msg != "" {
			t.Fatalf("gate refused version %d: %s", n, msg)
		}
		writeTestFile(t, dir, "flows/big.yaml", version(n))
		RunSourceCheck(dir, "flows/big.yaml")
	}
	if n := flowParseCacheEntryCount(); n != start {
		t.Errorf("6 pushes of one flow file took the cache from %d to %d parses", start, n)
	}
	if err := os.Remove(filepath.Join(dir, "flows", "big.yaml")); err != nil {
		t.Fatal(err)
	}
	RunSourceCheck(dir, "")
	if n := flowParseCacheEntryCount(); n != 1 {
		t.Errorf("after the pushed file was deleted and the app checked the cache keeps %d parses, want 1", n)
	}
}

// smallFlowApp writes n flow files (f000.yaml ...) of about the same parse
// size to a new app directory and returns it.
func smallFlowApp(t *testing.T, tag string, n int) string {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("%s%03d", tag, i)
		writeTestFile(t, dir, "flows/"+name+".yaml", fmt.Sprintf("on:\n  request:\n    method: GET\n    path: /api/%s\njobs:\n  %s:\n    steps:\n      - id: rows\n        run: sql\n        with: { query: \"SELECT id FROM items WHERE tag = 'tag-%s'\" }\n      - run: respond\n        with: { status: 200, json: { ok: true } }\n", name, name, tag))
	}
	return dir
}

// loadFlowSteps loads dir and returns, per flow name, the address of its
// first step: the same address after another load means the file was not
// parsed again.
func loadFlowSteps(t *testing.T, dir string, want int) map[string]*FlowStep {
	t.Helper()
	flows, err := loadFlowsChecked(dir, true)
	if err != nil || len(flows) != want {
		t.Fatalf("%s: %d flows, want %d: %v", filepath.Base(dir), len(flows), want, err)
	}
	steps := map[string]*FlowStep{}
	for i := range flows {
		steps[flows[i].Name] = &flows[i].Steps[0]
	}
	return steps
}

func parsedAgain(before, after map[string]*FlowStep) int {
	n := 0
	for name, step := range after {
		if before[name] != step {
			n++
		}
	}
	return n
}

// flowParseCostOf is the estimated cost of one of smallFlowApp's files.
func flowParseCostOf(t *testing.T) int64 {
	t.Helper()
	flowParseCacheReset()
	dir := smallFlowApp(t, "probe", 1)
	loadFlowSteps(t, dir, 1)
	cost := flowParseCacheBytes()
	flowParseCacheReset()
	if cost <= flowParseEntryOverhead {
		t.Fatalf("a parsed flow file is costed at %d bytes", cost)
	}
	return cost
}

// A parse larger than the entry limit is not kept: its file is parsed at
// every load, and the other files of the app are still kept.
func TestFlowParseCacheDoesNotKeepAnOversizedParse(t *testing.T) {
	cost := flowParseCostOf(t)
	limits := flowParseLimits
	limits.entryBytes = 4 * cost
	setFlowParseLimits(t, limits)
	dir := smallFlowApp(t, "f", 3)
	// About forty times a small file's parse.
	writeTestFile(t, dir, "flows/big.yaml", largeFlowFile(bigSetStepYAML, 60))
	first := loadFlowSteps(t, dir, 4)
	if n := flowParseCacheEntryCount(); n != 3 {
		t.Errorf("the cache keeps %d parses, want the 3 small files", n)
	}
	if got := flowParseCacheBytes(); got != 3*cost {
		t.Errorf("the cache holds %d bytes, want %d", got, 3*cost)
	}
	second := loadFlowSteps(t, dir, 4)
	if first["big"] == second["big"] {
		t.Error("a parse over the entry limit was kept")
	}
	if n := parsedAgain(first, second); n != 1 {
		t.Errorf("%d files were parsed again, want only the oversized one", n)
	}
	if len(second["big"].Set) != 1 {
		t.Errorf("the oversized file's flow is not what the file says: %+v", second["big"])
	}
}

// One app directory holds at most its own limit, the same files at every
// load, and what it loads beyond that takes nothing from another app.
func TestFlowParseCacheAppHoldsAtMostItsShare(t *testing.T) {
	cost := flowParseCostOf(t)
	limits := flowParseLimits
	limits.appBytes = 5*cost + cost/2
	limits.totalBytes = 100 * cost
	setFlowParseLimits(t, limits)

	small := smallFlowApp(t, "small", 4)
	smallFirst := loadFlowSteps(t, small, 4)

	greedy := smallFlowApp(t, "greedy", 30)
	first := loadFlowSteps(t, greedy, 30)
	paths, held := flowParseCacheHeldBy(greedy)
	if paths != 5 || held > limits.appBytes {
		t.Errorf("an app with 30 files and room for 5 holds %d parses, %d bytes (limit %d)", paths, held, limits.appBytes)
	}
	// The same five are held at every load, so they are never parsed again.
	for round := 0; round < 3; round++ {
		again := loadFlowSteps(t, greedy, 30)
		if n := parsedAgain(first, again); n != 25 {
			t.Errorf("round %d: %d of 30 files parsed again, want 25", round, n)
		}
		for i := 0; i < 5; i++ {
			name := fmt.Sprintf("greedy%03d", i)
			if first[name] != again[name] {
				t.Errorf("round %d: %s, one of the first five files, was parsed again", round, name)
			}
		}
		if paths, held := flowParseCacheHeldBy(greedy); paths != 5 || held > limits.appBytes {
			t.Errorf("round %d: holds %d parses, %d bytes", round, paths, held)
		}
	}
	// Edits of the greedy app's files do not grow what it holds either.
	for n := 0; n < 10; n++ {
		writeTestFile(t, greedy, "flows/greedy000.yaml", fmt.Sprintf("on:\n  request:\n    method: GET\n    path: /api/greedy000\njobs:\n  greedy000:\n    steps:\n      - run: respond\n        with: { status: 200, json: { n: %d } }\n", n))
		loadFlowSteps(t, greedy, 30)
		if _, held := flowParseCacheHeldBy(greedy); held > limits.appBytes {
			t.Fatalf("edit %d: the app holds %d bytes, limit %d", n, held, limits.appBytes)
		}
	}
	// The small app lost nothing to it.
	if n := parsedAgain(smallFirst, loadFlowSteps(t, small, 4)); n != 0 {
		t.Errorf("%d of the small app's 4 files were parsed again after another app loaded 30", n)
	}
	if total := flowParseCacheBytes(); total > limits.appBytes+4*cost {
		t.Errorf("the cache holds %d bytes for two apps, more than one app's limit and the small app's four files", total)
	}
}

// The process limit: room is made from the app loaded longest ago, never
// from the one loading, and an app that loses its parses pays one parse of
// those files at its next load and gets the same flows.
func TestFlowParseCacheProcessLimitTakesFromTheOldestLoad(t *testing.T) {
	cost := flowParseCostOf(t)
	limits := flowParseLimits
	limits.appBytes = 4 * cost
	limits.totalBytes = 10 * cost // two and a half apps
	setFlowParseLimits(t, limits)

	a, b, c := smallFlowApp(t, "a", 4), smallFlowApp(t, "b", 4), smallFlowApp(t, "c", 4)
	aFirst := loadFlowSteps(t, a, 4)
	bFirst := loadFlowSteps(t, b, 4)
	fresh, err := loadFlowsChecked(a, true) // a's flows as parsed, to compare after it is parsed again
	if err != nil {
		t.Fatal(err)
	}
	loadFlowSteps(t, b, 4) // b is now the most recent, a the oldest
	cFirst := loadFlowSteps(t, c, 4)
	if total := flowParseCacheBytes(); total > limits.totalBytes {
		t.Fatalf("the cache holds %d bytes, limit %d", total, limits.totalBytes)
	}
	if paths, _ := flowParseCacheHeldBy(c); paths != 4 {
		t.Errorf("the loading app holds %d of its 4 files", paths)
	}
	if paths, _ := flowParseCacheHeldBy(b); paths != 4 {
		t.Errorf("the more recently loaded app holds %d of its 4 files, want all (room comes from the oldest)", paths)
	}
	if paths, _ := flowParseCacheHeldBy(a); paths != 2 {
		t.Errorf("the app loaded longest ago holds %d of its 4 files, want 2 (two made room)", paths)
	}
	if n := parsedAgain(bFirst, loadFlowSteps(t, b, 4)); n != 0 {
		t.Errorf("%d of b's files were parsed again", n)
	}
	// a pays for the two it lost, once, and serves the same flows.
	aSecond := loadFlowSteps(t, a, 4)
	if n := parsedAgain(aFirst, aSecond); n != 2 {
		t.Errorf("%d of a's files were parsed again, want the 2 it lost", n)
	}
	again, err := loadFlowsChecked(a, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, fresh) {
		t.Errorf("a's flows after losing two parses differ from its first load")
	}
	// a's load took its room from c, now the oldest, and b is untouched.
	if paths, _ := flowParseCacheHeldBy(a); paths != 4 {
		t.Errorf("a holds %d of its 4 files after loading", paths)
	}
	if n := parsedAgain(cFirst, loadFlowSteps(t, c, 4)); n != 2 {
		t.Errorf("%d of c's files were parsed again, want 2", n)
	}
	if total := flowParseCacheBytes(); total > limits.totalBytes {
		t.Errorf("the cache holds %d bytes, limit %d", total, limits.totalBytes)
	}

	// However many apps load, the process limit holds.
	for i := 0; i < 12; i++ {
		loadFlowSteps(t, smallFlowApp(t, fmt.Sprintf("x%d-", i), 4), 4)
		if total := flowParseCacheBytes(); total > limits.totalBytes {
			t.Fatalf("after %d more apps the cache holds %d bytes, limit %d", i+1, total, limits.totalBytes)
		}
	}
}

// Two directories with the same file (an app's dev and prod copies) share
// one parse; it stays while either holds it.
func TestFlowParseCacheSharedParseStaysWhileHeld(t *testing.T) {
	flowParseCacheReset()
	t.Cleanup(flowParseCacheReset)
	dev := smallFlowApp(t, "twin", 3)
	prod := t.TempDir()
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("flows/twin%03d.yaml", i)
		data, err := os.ReadFile(filepath.Join(dev, name))
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, prod, name, string(data))
	}
	devFirst := loadFlowSteps(t, dev, 3)
	if n := parsedAgain(devFirst, loadFlowSteps(t, prod, 3)); n != 0 {
		t.Errorf("%d of the copy's files were parsed although the same path and bytes were kept", n)
	}
	if n := flowParseCacheEntryCount(); n != 3 {
		t.Errorf("two directories with the same three files keep %d parses", n)
	}
	// dev's files go; prod still holds the parses.
	if err := os.RemoveAll(filepath.Join(dev, "flows")); err != nil {
		t.Fatal(err)
	}
	loadFlowSteps(t, dev, 0)
	if n := parsedAgain(devFirst, loadFlowSteps(t, prod, 3)); n != 0 {
		t.Errorf("%d of prod's files were parsed again after dev deleted its copies", n)
	}
	if err := os.RemoveAll(filepath.Join(prod, "flows")); err != nil {
		t.Fatal(err)
	}
	loadFlowSteps(t, prod, 0)
	if n, total := flowParseCacheEntryCount(), flowParseCacheBytes(); n != 0 || total != 0 {
		t.Errorf("with every file gone the cache keeps %d parses, %d bytes", n, total)
	}
}

// The entry counts bound files that parse to almost nothing, per app and
// for the process.
func TestFlowParseCacheEntryCountLimits(t *testing.T) {
	limits := flowParseLimits
	limits.appEntries = 8
	limits.totalEntries = 20
	setFlowParseLimits(t, limits)
	empty := func(tag string, n int) string {
		dir := t.TempDir()
		for i := 0; i < n; i++ {
			writeTestFile(t, dir, fmt.Sprintf("flows/%s%03d.yaml", tag, i), fmt.Sprintf("# %s %d: nothing declared\n", tag, i))
		}
		return dir
	}
	one := empty("one", 30)
	loadFlowSteps(t, one, 0)
	if paths, _ := flowParseCacheHeldBy(one); paths != 8 {
		t.Errorf("an app with 30 empty flow files holds %d entries, limit 8", paths)
	}
	two, three := empty("two", 8), empty("three", 8)
	loadFlowSteps(t, two, 0)
	loadFlowSteps(t, three, 0)
	if n := flowParseCacheEntryCount(); n > 20 {
		t.Errorf("the cache keeps %d entries, limit 20", n)
	}
	if paths, _ := flowParseCacheHeldBy(three); paths != 8 {
		t.Errorf("the loading app holds %d entries, want 8", paths)
	}
	if paths, _ := flowParseCacheHeldBy(two); paths != 8 {
		t.Errorf("the second app holds %d entries, want 8", paths)
	}
	if paths, _ := flowParseCacheHeldBy(one); paths != 4 {
		t.Errorf("the app loaded longest ago holds %d entries, want 4", paths)
	}
}

// The limits in force, against the heap really held: an app that pushes
// more large flow files than its limit holds, over and over and in several
// shapes, never makes the cache hold more live heap than one directory's
// limit.
func TestFlowParseCacheHeldHeapStaysUnderAppLimit(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("parses about 40 MB of YAML and measures the live heap, which the race detector inflates")
	}
	flowParseCacheReset()
	t.Cleanup(flowParseCacheReset)
	dir := t.TempDir()
	empty := testLiveHeap()
	var peak, peakEstimate int64
	leastHeld := 99
	shapes := []struct {
		step string
		n    int
	}{{bigSQLStepYAML, 12000}, {bigSetStepYAML, 30000}, {"      - {run: set, with: {a%d: b}}\n", 30000}}
	const files = 5 // five parses of 30000 small steps are about 165 MB
	for round := 0; round < 2; round++ {
		for i, shape := range shapes {
			for file := 0; file < files; file++ {
				body := strings.ReplaceAll(strings.ReplaceAll(largeFlowFile(shape.step, shape.n), "/api/big", fmt.Sprintf("/api/big%d", file)), "  big:", fmt.Sprintf("  big%d:", file))
				writeTestFile(t, dir, fmt.Sprintf("flows/big%d.yaml", file), body+fmt.Sprintf("# round %d shape %d\n", round, i))
			}
			if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != files {
				t.Fatalf("round %d shape %d: %d flows, %v", round, i, len(flows), err)
			}
			held := testLiveHeap() - empty
			peak = max(peak, held)
			paths, estimate := flowParseCacheHeldBy(dir)
			peakEstimate = max(peakEstimate, estimate)
			leastHeld = min(leastHeld, paths)
			if estimate > flowParseLimits.appBytes {
				t.Fatalf("round %d shape %d: the app holds an estimated %d bytes, limit %d", round, i, estimate, flowParseLimits.appBytes)
			}
		}
	}
	t.Logf("6 loads of %d large flow files in three shapes: at most %.1f MB of live heap held, estimated %.1f MB (limit %d MB); at least %d of the %d files held",
		files, float64(peak)/(1<<20), float64(peakEstimate)/(1<<20), flowParseLimits.appBytes>>20, leastHeld, files)
	if peak > flowParseLimits.appBytes {
		t.Errorf("the cache held %.1f MB of live heap for one app, over its %d MB limit", float64(peak)/(1<<20), flowParseLimits.appBytes>>20)
	}
	if leastHeld >= files {
		t.Errorf("fixture: every file was held, so the limit was never reached")
	}
}

// A directory that has been removed (the staging directory of an archive
// deploy, a deleted app) does not keep its share: what it held goes before
// any live app's parses when room is needed, and within flowParseSweepEvery
// loads in any case.
func TestFlowParseCacheLetsGoOfRemovedDirectories(t *testing.T) {
	cost := flowParseCostOf(t)
	limits := flowParseLimits
	limits.appBytes = 4 * cost
	limits.totalBytes = 8 * cost // two apps
	setFlowParseLimits(t, limits)

	live := smallFlowApp(t, "live", 4)
	liveFirst := loadFlowSteps(t, live, 4)
	// Three deploys are staged, validated and removed, after the live app's
	// last load: by age alone the live app would make room first.
	for i := 0; i < 3; i++ {
		stage := smallFlowApp(t, fmt.Sprintf("stage%d-", i), 4)
		loadFlowSteps(t, stage, 4)
		if err := os.RemoveAll(stage); err != nil {
			t.Fatal(err)
		}
	}
	if total := flowParseCacheBytes(); total > limits.totalBytes {
		t.Errorf("the cache holds %d bytes, limit %d", total, limits.totalBytes)
	}
	if n := parsedAgain(liveFirst, loadFlowSteps(t, live, 4)); n != 0 {
		t.Errorf("%d of the live app's 4 files were parsed again: removed staging directories kept their parses and the live app made room", n)
	}

	// With room to spare nothing asks for it, and the sweep still comes.
	limits.totalBytes = 100 * cost
	setFlowParseLimits(t, limits)
	stage := smallFlowApp(t, "stage", 4)
	loadFlowSteps(t, stage, 4)
	if err := os.RemoveAll(stage); err != nil {
		t.Fatal(err)
	}
	if paths, _ := flowParseCacheHeldBy(stage); paths != 4 {
		t.Fatalf("fixture: the staging directory holds %d parses", paths)
	}
	other := smallFlowApp(t, "other", 1)
	for i := 0; i < flowParseSweepEvery; i++ {
		loadFlowSteps(t, other, 1)
	}
	if paths, _ := flowParseCacheHeldBy(stage); paths != 0 {
		t.Errorf("a removed directory still holds %d parses after %d loads", paths, flowParseSweepEvery)
	}
	if n := flowParseCacheEntryCount(); n != 1 {
		t.Errorf("the cache keeps %d parses, want the one live file", n)
	}
}
