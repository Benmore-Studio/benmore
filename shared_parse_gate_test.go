//go:build !cli

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

// limitSharedParses turns the shared-process parse gate on for one test,
// with empty lanes and nothing remembered.
func limitSharedParses(t *testing.T) {
	t.Helper()
	reset := func() {
		for _, lane := range []*parseLane{&sharedParse.small, &sharedParse.large} {
			lane.mu.Lock()
			if lane.used != 0 || len(lane.waiters) != 0 {
				t.Errorf("a parse lane is still held: %d bytes, %d waiting", lane.used, len(lane.waiters))
			}
			lane.used, lane.waiters, lane.waited, lane.refused, lane.peak = 0, nil, 0, 0, 0
			lane.mu.Unlock()
		}
		resetSourceCheckMemos()
	}
	reset()
	sharedParseLimited.Store(true)
	t.Cleanup(func() {
		sharedParseLimited.Store(false)
		reset()
	})
}

func laneState(l *parseLane) (used, waited, refused, peak int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.used, l.waited, l.refused, l.peak
}

// setSharedParseWait sets how long work waits for room, for one test. A test
// that is not about the wait running out sets it to an hour, so no machine
// is too slow for it.
func setSharedParseWait(t *testing.T, wait time.Duration) {
	t.Helper()
	old := sharedParseWait
	sharedParseWait = wait
	t.Cleanup(func() { sharedParseWait = old })
}

// waitForLane waits until the lane itself reports holders operations holding
// room and waiting queued. The state asked for must be one the test holds
// still (work it has not released yet); the limit is only there so a broken
// gate fails the test instead of hanging it.
func waitForLane(t *testing.T, l *parseLane, holders, waiting int) {
	t.Helper()
	var gotHolders, gotWaiting int
	for limit := time.Now().Add(5 * time.Minute); time.Now().Before(limit); time.Sleep(time.Millisecond) {
		l.mu.Lock()
		gotHolders, gotWaiting = l.holders, len(l.waiters)
		l.mu.Unlock()
		if gotHolders == holders && gotWaiting == waiting {
			return
		}
	}
	t.Fatalf("the lane holds %d operations with %d waiting; want %d and %d", gotHolders, gotWaiting, holders, waiting)
}

// pushedApp is a new app directory with one small flow file.
func pushedApp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", "frontend:\n  stack: html\n")
	writeTestFile(t, dir, "schema.sql", "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, org_id TEXT);\n")
	writeTestFile(t, dir, "flows/ping.yaml", "on:\n  request:\n    method: GET\n    path: /api/ping\njobs:\n  ping:\n    steps:\n      - run: respond\n        with: { status: 200, json: { ok: true } }\n")
	return dir
}

// pushFlowFile does what write_file does with a flow file in the shared
// process: takes room, runs the write gate, writes, runs the check that
// follows a write, and gives the room back.
func pushFlowFile(dir, name, content string) error {
	release, err := acquireSharedParse(dir, name, []byte(content))
	if err != nil {
		return err
	}
	defer release()
	if msg := ValidateOnWriteIn(dir, name, content); msg != "" {
		return fmt.Errorf("write gate: %.200s", msg)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(content), 0o644); err != nil {
		return err
	}
	if report := RunSourceCheck(dir, name); report.Errors != 0 {
		return fmt.Errorf("check: %d errors: %+v", report.Errors, report.Findings)
	}
	return nil
}

// peakLiveHeapDuring returns the most heap that was live at once while run
// executed, above what was live before it.
//
// A sample is one forced collection: what was live when it started is the
// heap in use when it ends less everything allocated meanwhile (the
// collector keeps all of that until the next cycle). The plain "collect,
// then read the heap in use" counts that as live, and how much is allocated
// during a cycle depends on how many processors the collector gets: with
// one, a push that holds 61 MB read as 159 MB. The background collector is
// off meanwhile, so each sample starts its own cycle at once.
//
// A slow machine takes fewer samples and may miss the peak, and with a
// single processor the workload allocates between a sample's first reading
// and the start of its cycle, which reads as less. Both can only make the
// result lower: an upper limit asserted on it never fails for want of speed
// or processors. measured reports whether the result is at least what was
// still held when run returned; a caller that needs the peak itself, not a
// limit on it, skips when it is not.
const peakSampleHeadroom = 512 << 20

func peakLiveHeapDuring(run func()) (peak int64, measured bool) {
	base := testLiveHeap()
	// With the background collector off, only the samples below collect, and
	// on a small machine one sample can take long enough for the workload to
	// allocate past what the machine has (a CI runner killed the test binary
	// that way). A soft limit keeps the collector as a backstop: it runs by
	// itself when the process nears the limit, which changes no sample (a
	// sample counts what is live, not what was collected in between).
	var sys runtime.MemStats
	runtime.ReadMemStats(&sys)
	limit := debug.SetMemoryLimit(int64(sys.Sys-sys.HeapReleased) + peakSampleHeadroom)
	defer debug.SetMemoryLimit(limit)
	percent := debug.SetGCPercent(-1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var before, after runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
			}
			runtime.ReadMemStats(&before)
			runtime.GC()
			runtime.ReadMemStats(&after)
			live := int64(after.HeapAlloc) - int64(after.TotalAlloc-before.TotalAlloc)
			peak = max(peak, live-base)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	run()
	close(stop)
	wg.Wait()
	debug.SetGCPercent(percent)
	return peak, peak >= testLiveHeap()-base
}

const aliasedFlowHead = "on:\n  request:\n    method: GET\n    path: /api/big\njobs:\n  big:\n    steps:\n      - &s\n        run: set\n        with: { a: b }\n"

func TestYAMLUsesAlias(t *testing.T) {
	for content, want := range map[string]bool{
		aliasedFlowHead + "      - *s\n":                           true,
		"a: &base { x: 1 }\nb:\n  <<: *base\n":                     true,
		"list: [&one 1, *one]\n":                                   true,
		"a: &base 1\nb: *other\n":                                  false, // no such anchor
		"query: \"SELECT * FROM items WHERE a = 1 AND b = 2\"\n":   false,
		"query: \"SELECT COUNT(*) FROM items\"\n":                  false,
		"if: ${{ inputs.a && inputs.b }}\n":                        false,
		"url: https://example.com/x?a=1&b=2\ntext: \"**bold**\"\n": false,
		"html: \"a &amp; b\"\npath: /api/*\n":                      false,
		"":                                                         false,
	} {
		if got := yamlUsesAlias([]byte(content)); got != want {
			t.Errorf("yamlUsesAlias(%q) = %v, want %v", content, got, want)
		}
	}
}

// The room a pushed file is given is more than the live heap its push really
// holds at its peak, for the shapes that hold the most per byte of YAML.
func TestSharedParseWeightCoversMeasuredPeak(t *testing.T) {
	if raceEnabled {
		t.Skip("measures the live heap, which the race detector inflates")
	}
	var nested strings.Builder
	nested.WriteString("on:\n  request:\n    method: POST\n    path: /api/big\njobs:\n  big:\n    steps:\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&nested, "      - if: ${{ inputs.n > %d }}\n        steps:\n          - for_each: ${{ inputs.rows }}\n            as: row\n            steps:\n              - run: set\n                with: { last%d: \"${{ row.title }}\" }\n        else:\n          - run: set\n            with: { last%d: none }\n", i, i, i)
	}
	nested.WriteString("      - run: respond\n        with: { status: 200, json: { ok: true } }\n")
	for _, shape := range []struct{ name, body string }{
		{"sql steps", largeFlowFile(bigSQLStepYAML, 4000)},
		{"small steps", largeFlowFile(bigSetStepYAML, 20000)},
		{"flow-style steps", largeFlowFile("      - {run: set, with: {a%d: b}}\n", 20000)},
		{"nested steps", nested.String()},
		{"aliased steps", aliasedFlowHead + strings.Repeat("      - *s\n", 20000) + "      - run: respond\n        with: { status: 200, json: { ok: true } }\n"},
	} {
		t.Run(shape.name, func(t *testing.T) {
			resetSourceCheckMemos()
			t.Cleanup(resetSourceCheckMemos)
			dir := pushedApp(t)
			RunSourceCheck(dir, "") // what a first check allocates for good
			var err error
			peak, measured := peakLiveHeapDuring(func() { err = pushFlowFile(dir, "flows/big.yaml", shape.body) })
			if err != nil {
				t.Fatal(err)
			}
			if !measured {
				t.Skipf("the samples show %.1f MB live at the peak, less than is still held after the push: this machine gives the sampler too little processor to measure a push while it runs", float64(peak)/(1<<20))
			}
			weight := flowParseWeight([]byte(shape.body))
			t.Logf("%-17s %.2f MB of YAML: the push holds %.1f MB live at its peak (%.0fx); room taken %.0f MiB (%.2f of the peak)",
				shape.name, float64(len(shape.body))/(1<<20), float64(peak)/(1<<20), float64(peak)/float64(len(shape.body)), float64(weight)/(1<<20), float64(weight)/float64(peak))
			if weight < peak {
				t.Errorf("the push holds %d bytes live and is given %d bytes of room", peak, weight)
			}
		})
	}
}

// Small pushes take their own lane: fifty of them go through the write gate
// and the check without waiting for room while three large operations hold
// the large lane and two more wait for it. The large operations are room the
// test holds itself, so the state is the same on any machine.
func TestSharedParseSmallPushesDoNotWaitBehindLargeOnes(t *testing.T) {
	limitSharedParses(t)
	setSharedParseWait(t, time.Hour)
	weight := flowParseWeight([]byte(largeFlowFile(bigSetStepYAML, 12000)))
	if weight <= sharedParseSmallMax || 3*weight > sharedParseLargeLane || 4*weight <= sharedParseLargeLane {
		t.Fatalf("fixture: a large file weighs %d MiB; three must fit the large lane and four must not", weight>>20)
	}
	const smalls = 50
	var smallDirs []string
	for i := 0; i < smalls; i++ {
		smallDirs = append(smallDirs, pushedApp(t))
	}
	var running []func()
	for i := 0; i < 3; i++ {
		release, err := sharedParseTake(weight, fmt.Sprintf("large-app-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		running = append(running, release)
	}
	queued := make(chan error, 2)
	for i := 3; i < 5; i++ {
		go func() {
			release, err := sharedParseTake(weight, fmt.Sprintf("large-app-%d", i))
			if err == nil {
				release()
			}
			queued <- err
		}()
	}
	waitForLane(t, &sharedParse.large, 3, 2)

	smallErrs := make([]error, smalls)
	var wg sync.WaitGroup
	start := time.Now()
	for i, dir := range smallDirs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			smallErrs[i] = pushFlowFile(dir, "flows/small.yaml", fmt.Sprintf("on:\n  request:\n    method: GET\n    path: /api/small%d\njobs:\n  small%d:\n    steps:\n      - run: respond\n        with: { status: 200, json: { n: %d } }\n", i, i, i))
		}()
	}
	wg.Wait()
	took := time.Since(start)
	for i, err := range smallErrs {
		if err != nil {
			t.Fatalf("small push %d: %v", i, err)
		}
	}
	// Nothing large has moved: the small pushes ran beside it.
	waitForLane(t, &sharedParse.large, 3, 2)
	_, smallWaited, smallRefused, smallPeak := laneState(&sharedParse.small)
	t.Logf("%d small pushes finished in %v beside 3 large operations (%d MiB of room each) with 2 more queued; small lane: %d waited, %d refused, at most %d KiB in use",
		smalls, took.Round(time.Millisecond), weight>>20, smallWaited, smallRefused, smallPeak>>10)
	if smallWaited != 0 || smallRefused != 0 {
		t.Errorf("%d small pushes waited for room and %d were refused while large operations held and queued for the large lane", smallWaited, smallRefused)
	}
	for _, release := range running {
		release()
	}
	for i := 0; i < 2; i++ {
		if err := <-queued; err != nil {
			t.Errorf("a queued large operation: %v", err)
		}
	}
	if _, _, refused, peak := laneState(&sharedParse.large); refused != 0 || peak > sharedParseLargeLane {
		t.Errorf("large lane: %d refused, at most %d bytes in use (room %d)", refused, peak, sharedParseLargeLane)
	}
}

// Eight large pushes at once: without the gate they all parse together;
// with it only as many as fit the large lane do, and the live heap stays
// under the lane's room. The wait is an hour: this is about memory, and
// every push must complete however slow the machine
// (TestSharedParseBusyAfterBoundedWait is about the wait running out).
func TestSharedParseBoundsConcurrentLargePushes(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("parses about 14 MB of YAML and measures the live heap, which the race detector inflates")
	}
	setSharedParseWait(t, time.Hour)
	large := largeFlowFile(bigSetStepYAML, 20000)
	weight := flowParseWeight([]byte(large))
	const pushes = 8
	run := func() (int64, bool) {
		resetSourceCheckMemos()
		var dirs []string
		for i := 0; i < pushes; i++ {
			dirs = append(dirs, pushedApp(t))
		}
		errs := make([]error, pushes)
		peak, measured := peakLiveHeapDuring(func() {
			var wg sync.WaitGroup
			for i, dir := range dirs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs[i] = pushFlowFile(dir, "flows/big.yaml", large)
				}()
			}
			wg.Wait()
		})
		for i, err := range errs {
			if err != nil {
				t.Fatalf("push %d: %v", i, err)
			}
		}
		return peak, measured
	}
	// The comparison without the gate is what the gate exists to prevent:
	// eight large parses at once, about 300 MB live and more in garbage. It
	// asserts nothing, so it runs only when asked for
	// (BENMORE_TEST_UNGATED_PARSES=1), not on every machine that runs the suite.
	var open int64
	openMeasured := false
	compare := os.Getenv("BENMORE_TEST_UNGATED_PARSES") == "1"
	if compare {
		open, openMeasured = run()
	}
	limitSharedParses(t)
	gated, gatedMeasured := run()
	_, waited, refused, lanePeak := laneState(&sharedParse.large)
	t.Logf("%d pushes at once of a %.2f MB flow file (%d MiB of room each): %.0f MB of live heap at the peak with the gate (large lane %d MiB; %d waited, %d refused, at most %d MiB of room in use)",
		pushes, float64(len(large))/(1<<20), weight>>20, float64(gated)/(1<<20), sharedParseLargeLane>>20, waited, refused, lanePeak>>20)
	if compare {
		t.Logf("without the gate: %.0f MB of live heap at the peak (measured: %v)", float64(open)/(1<<20), openMeasured)
	}
	if gated > sharedParseLargeLane {
		t.Errorf("with the gate %d concurrent large pushes held %.0f MB of live heap, over the large lane's %d MiB", pushes, float64(gated)/(1<<20), sharedParseLargeLane>>20)
	}
	// The gate's own count, which no scheduling changes: never more room
	// in use than the lane has, so never three of these at once.
	if 3*weight <= sharedParseLargeLane {
		t.Fatalf("fixture: three pushes of %d MiB fit the large lane", weight>>20)
	}
	if lanePeak > sharedParseLargeLane || lanePeak >= 3*weight {
		t.Errorf("large lane: at most %d MiB of room in use; the lane has %d and three pushes weigh %d", lanePeak>>20, sharedParseLargeLane>>20, 3*weight>>20)
	}
	if refused != 0 {
		t.Errorf("%d pushes were refused with an hour to wait", refused)
	}
	if !gatedMeasured {
		// Whether the sampler gets enough processor to see the peak is the
		// machine's business. The lane's own count above is not.
		t.Logf("the samples of this run are below what was still held after the pushes: the live-heap figure is a lower bound here")
	}
}

// Room is given first come first served, work too large for its lane runs
// alone, a full lane answers busy after the wait, and a loader that holds
// no room takes it for itself.
func TestSharedParseBusyAfterBoundedWait(t *testing.T) {
	limitSharedParses(t)
	setSharedParseWait(t, 40*time.Millisecond)

	// More than the lane: capped, so it runs, alone.
	huge, err := sharedParseTake(10*sharedParseLargeLane, "huge-app")
	if err != nil {
		t.Fatalf("work larger than the lane never runs: %v", err)
	}
	start := time.Now()
	_, err = sharedParseTake(sharedParseSmallMax+1, "other-app")
	if !errors.Is(err, errSharedParseBusy) {
		t.Fatalf("a full lane answered %v, want busy", err)
	}
	// Not before the wait is over (a timer never fires early). How long
	// after is the machine's business.
	if waited := time.Since(start); waited < sharedParseWait {
		t.Errorf("busy after %v, before the wait of %v was over", waited, sharedParseWait)
	}
	// The answer says what is ahead and how long to wait.
	var busy *sharedParseBusy
	if !errors.As(err, &busy) || busy.ahead != 1 || busy.retryAfter < 5*time.Second || busy.retryAfter > 2*time.Minute {
		t.Errorf("busy answer: %+v", busy)
	}
	if text := err.Error(); !strings.Contains(text, "busy") || !strings.Contains(text, "1 ahead") || !strings.Contains(text, "retry in about "+sharedParseRetryAfter(err)+" seconds") {
		t.Errorf("busy answer reads %q", text)
	}
	// The small lane is not affected.
	if release, err := sharedParseTake(sharedParseSmallMax, "other-app"); err != nil {
		t.Errorf("small work refused while the large lane is full: %v", err)
	} else {
		release()
	}

	// A load by a caller that holds no room: refused while the lane is
	// full, without parsing; served once the directory's operation holds
	// room, and again when there is room.
	dir := pushedApp(t)
	writeTestFile(t, dir, "flows/big.yaml", largeFlowFile(bigSetStepYAML, 2000))
	if _, err := loadFlowsChecked(dir, true); !errors.Is(err, errSharedParseBusy) {
		t.Fatalf("a load of an uncached large flow file with the lane full: %v, want busy", err)
	}
	if n := flowParseCacheEntryCount(); n != 0 {
		t.Errorf("a refused load kept %d parses", n)
	}
	sharedParseWait = time.Hour
	done := make(chan error, 1)
	go func() {
		release, err := acquireSharedParse(dir, "", nil) // waits for the huge one
		if err != nil {
			done <- err
			return
		}
		defer release()
		flows, err := loadFlowsChecked(dir, true) // admitted: asks for nothing more
		if err == nil && len(flows) != 2 {
			err = fmt.Errorf("%d flows", len(flows))
		}
		done <- err
	}()
	waitForLane(t, &sharedParse.large, 1, 1) // the huge one holds, the operation is queued
	select {
	case err := <-done:
		t.Fatalf("an operation ran while the lane was held by work that runs alone: %v", err)
	default:
	}
	huge()
	if err := <-done; err != nil {
		t.Fatalf("the waiting operation: %v", err)
	}
	// Kept now: a load without room asks for none.
	if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != 2 {
		t.Fatalf("load of cached files: %d flows, %v", len(flows), err)
	}

	// Not the shared process: nothing waits, whatever is held.
	hold, err := sharedParseTake(sharedParseLargeLane, "holder-app")
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	sharedParseLimited.Store(false)
	flowParseCacheReset()
	sharedParseWait = time.Millisecond
	if flows, err := loadFlowsChecked(dir, true); err != nil || len(flows) != 2 {
		t.Errorf("an app's own process waited for room: %d flows, %v", len(flows), err)
	}
	if release, err := acquireSharedParse(dir, "flows/big.yaml", []byte(largeFlowFile(bigSetStepYAML, 2000))); err != nil {
		t.Errorf("an app's own process was refused: %v", err)
	} else {
		release()
	}
	sharedParseLimited.Store(true)
}

// Room goes to the app that holds the least of it: one app's burst queues
// behind itself, and another app's push gets the next room that comes free,
// ahead of the burst's own waiting operations that arrived before it.
func TestSharedParseOneAppsBurstDoesNotHoldBackAnother(t *testing.T) {
	limitSharedParses(t)
	setSharedParseWait(t, time.Hour)
	half := sharedParseLargeLane / 2
	var burst []func()
	for i := 0; i < 2; i++ {
		release, err := sharedParseTake(half, "burst-app")
		if err != nil {
			t.Fatal(err)
		}
		burst = append(burst, release)
	}
	type granted struct {
		who     string
		release func()
	}
	grants := make(chan granted)
	take := func(owner, who string, queued int) {
		go func() {
			release, err := sharedParseTake(half, owner)
			if err != nil {
				t.Errorf("%s: %v", who, err)
				release = func() {}
			}
			grants <- granted{who, release}
		}()
		waitForLane(t, &sharedParse.large, 2, queued) // queued before the next one arrives
	}
	take("burst-app", "burst 3", 1)
	take("burst-app", "burst 4", 2)
	take("burst-app", "burst 5", 3)
	take("other-app", "other", 4)

	burst[0]() // one of the burst's two operations finishes
	first := <-grants
	if first.who != "other" {
		t.Errorf("the room one burst operation freed went to %q, want the other app's push (the burst holds half the lane, the other app nothing)", first.who)
	}
	waitForLane(t, &sharedParse.large, 2, 3)
	// The burst's own waiters are served in the order they came.
	burst[1]()
	second := <-grants
	first.release()
	third := <-grants
	second.release()
	fourth := <-grants
	if order := second.who + ", " + third.who + ", " + fourth.who; order != "burst 3, burst 4, burst 5" {
		t.Errorf("the burst's waiting operations were served as %s", order)
	}
	third.release()
	fourth.release()
	if _, _, refused, peak := laneState(&sharedParse.large); refused != 0 || peak > sharedParseLargeLane {
		t.Errorf("large lane: %d refused, at most %d bytes in use", refused, peak)
	}
}
