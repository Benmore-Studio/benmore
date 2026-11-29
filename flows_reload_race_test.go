//go:build !cli && !windows

package main

import (
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Flow files are edited and the app reloaded while requests are served and
// while the source check and a second loader read the same directory (the
// parse cache is shared by all of them). Run under -race. Every request is
// answered by a whole generation: 200, with a version that was on disk at
// some reload and never an older one than the same caller saw before; after
// a reload returns, the next request sees exactly what it loaded.
func TestFlowReloadWhileRequestsAreServed(t *testing.T) {
	const flows = 6
	body := func(i, version int) string {
		return reloadFlowKnobs{method: "GET", path: fmt.Sprintf("/api/r%d", i), auth: "none", marker: fmt.Sprintf("v%d", version)}.yaml()
	}
	files := map[string]string{}
	for i := 0; i < flows; i++ {
		files[fmt.Sprintf("flows/r%d.yaml", i)] = body(i, 0)
	}
	flowParseCacheReset()
	t.Cleanup(flowParseCacheReset)
	f := newFlowReloadFixture(t, files)
	marker := regexp.MustCompile(`"v":"v(\d+)"`)
	var loaded [flows]atomic.Int64 // per file, the version the last finished reload loaded
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var served atomic.Int64
	fail := func(format string, args ...any) {
		t.Errorf(format, args...)
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			last := make([]int, flows)
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				i := n % flows
				floor := int(loaded[i].Load())
				// An address of its own per request, so no limiter joins two.
				remote := fmt.Sprintf("198.%d.%d.%d:4000", 18+g%2, 1+g/2+2*((n/250)%120), n%250+1)
				code, out := f.doFrom(remote, "GET", fmt.Sprintf("/api/r%d", i), "", "", nil)
				m := marker.FindStringSubmatch(out)
				if code != 200 || m == nil {
					fail("request %d of caller %d during reloads: %d %s", n, g, code, out)
					return
				}
				version, _ := strconv.Atoi(m[1])
				if version < last[i] || version < floor {
					fail("caller %d saw /api/r%d go back to v%d (it saw v%d before; a finished reload had loaded v%d)", g, i, version, last[i], floor)
					return
				}
				last[i] = version
				served.Add(1)
			}
		}(g)
	}
	// Two readers of the same directory beside the app's own reload: the
	// check the router runs after a write, and a plain loader.
	for _, read := range []func(){
		func() { RunSourceCheck(f.app.Dir, "flows/r0.yaml") },
		func() { loadFlowsChecked(f.app.Dir, true) },
	} {
		wg.Add(1)
		go func(read func()) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					read()
				}
			}
		}(read)
	}
	// The reloads start once requests are being served, so they race them
	// on any machine (the limit only keeps a broken handler from hanging).
	for limit := time.Now().Add(5 * time.Minute); served.Load() == 0 && !t.Failed() && time.Now().Before(limit); {
		time.Sleep(time.Millisecond)
	}
	const reloads = 25
	for version := 1; version <= reloads; version++ {
		// One file changes, then three, then all of them.
		changed := []int{version % flows}
		if version%3 == 0 {
			changed = []int{0, 2, 4}
		}
		if version%5 == 0 {
			changed = []int{0, 1, 2, 3, 4, 5}
		}
		for _, i := range changed {
			writeTestFile(t, f.app.Dir, fmt.Sprintf("flows/r%d.yaml", i), body(i, version))
		}
		if err := hotReloadApp(f.app, false); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("reload %d: %v", version, err)
		}
		for _, i := range changed {
			code, out := f.doFrom(fmt.Sprintf("203.0.113.%d:1", version), "GET", fmt.Sprintf("/api/r%d", i), "", "", nil)
			if want := fmt.Sprintf(`"v%d"`, version); code != 200 || !regexp.MustCompile(want).MatchString(out) {
				t.Errorf("after reload %d, /api/r%d answers %d %s", version, i, code, out)
			}
		}
		// The reload has returned: from here no caller may see less.
		for _, i := range changed {
			loaded[i].Store(int64(version))
		}
	}
	close(stop)
	wg.Wait()
	if served.Load() == 0 {
		t.Error("no request was served during the reloads")
	}
	t.Logf("%d requests served across %d reloads; the cache holds %d parses", served.Load(), reloads, flowParseCacheEntryCount())
	if n := flowParseCacheEntryCount(); n != flows {
		t.Errorf("after %d reloads of %d files the cache holds %d parses", reloads, flows, n)
	}
}
