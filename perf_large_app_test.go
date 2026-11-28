//go:build !cli

package main

// Large-app performance harness: boot load, hot reload and steady-state load
// against the served handler. Skipped unless BENMORE_PERF_APP names a
// disposable copy of an app's source (the load resets its data.db; on macOS
// use the canonical /private/tmp path). The app-specific part - seed SQL,
// membership insert and the request mix - comes from the JSON plan named by
// BENMORE_PERF_PLAN, so no app's schema lives here.
//
//	BENMORE_PERF_OUT      directory for profiles (default: a temp dir)
//	BENMORE_PERF_FLOW     TestLargeAppLoad: flow file (relative) to touch for the reload
//	BENMORE_PERF_STEPS    concurrent clients per step (default 100,1000,10000)
//	BENMORE_PERF_SECONDS  seconds per step (default 15)
//	BENMORE_PERF_THINK_MS mean pause between a client's requests (default 0: saturation)
//	BENMORE_PERF_HOLD_MS  hold the write lock this long every 5 s during each step
//	BENMORE_PERF_SSE      also open this many SSE streams and report their cost
//	BENMORE_PERF_MAX_CONNS cap the client connections (users share them, as behind the router)
//	BENMORE_PERF_WARM_MS  leave requests sent in this first part of a step out of its numbers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type perfPlan struct {
	Groups        int      `json:"groups"`
	Users         int      `json:"users"`
	Seed          []string `json:"seed"`
	CountSQL      string   `json:"count_sql"`
	MembershipSQL string   `json:"membership_sql"`
	AdminRole     string   `json:"admin_role"`
	MemberRole    string   `json:"member_role"`
	HoldWriterSQL string   `json:"hold_writer_sql"`
	Ops           []perfOp `json:"ops"`
}

// perfOp is one request kind. Path and body may hold {user} (the caller's
// index + 1), {group} (the caller's tenant), {row} (a row id dealt
// round-robin over tenants, four per tenant) and {i} (the request number).
type perfOp struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   string `json:"body"`
	Admin  bool   `json:"admin"` // sent as the tenant's admin
}

func perfAppDir(t *testing.T) (string, string) {
	dir := os.Getenv("BENMORE_PERF_APP")
	if dir == "" {
		t.Skip("BENMORE_PERF_APP not set")
	}
	t.Setenv("BENMORE_TEST_RESET", "1")
	out := os.Getenv("BENMORE_PERF_OUT")
	if out == "" {
		out = t.TempDir()
	}
	return dir, out
}

func perfEnvInt(key string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return n
	}
	return def
}

func heapMB() (alloc, sys float64) {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20), float64(m.Sys) / (1 << 20)
}

func totalAllocMB() float64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.TotalAlloc) / (1 << 20)
}

func perfProfile(t *testing.T, path string) func() {
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		t.Fatal(err)
	}
	return func() { pprof.StopCPUProfile(); f.Close() }
}

// TestLargeAppLoad measures the boot load, the route build, and a hot reload
// after one flow file changes.
func TestLargeAppLoad(t *testing.T) {
	dir, out := perfAppDir(t)
	a0, _ := heapMB()
	stop := perfProfile(t, filepath.Join(out, "load.cpu.pprof"))
	alloc0 := totalAllocMB()
	start := time.Now()
	app, err := loadAppForServerTests(dir)
	loadDur := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	buildAppMux(app, false, "http://localhost")
	muxDur := time.Since(start) - loadDur
	stop()
	alloc1 := totalAllocMB()
	a1, sys := heapMB()
	hf, _ := os.Create(filepath.Join(out, "load.heap.pprof"))
	pprof.WriteHeapProfile(hf)
	hf.Close()
	t.Logf("LOAD load=%s buildAppMux=%s retainedHeap=%.1fMB (before %.1fMB) sys=%.1fMB allocated=%.0fMB tables=%d flows=%d",
		loadDur.Round(time.Millisecond), muxDur.Round(time.Millisecond), a1, a0, sys, alloc1-alloc0, len(app.Tables), len(app.Flows))

	flow := os.Getenv("BENMORE_PERF_FLOW")
	if flow == "" {
		return
	}
	path := filepath.Join(dir, flow)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer os.WriteFile(path, orig, 0644)
	if err := os.WriteFile(path, append(append([]byte{}, orig...), []byte("\n# perf touch\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	stop = perfProfile(t, filepath.Join(out, "reload.cpu.pprof"))
	alloc0 = totalAllocMB()
	start = time.Now()
	if err := reloadAppConfig(app); err != nil {
		t.Fatal(err)
	}
	reloadDur := time.Since(start)
	buildAppMux(app, false, "http://localhost")
	stop()
	t.Logf("RELOAD one flow changed: reloadAppConfig=%s +buildAppMux=%s allocated=%.0fMB",
		reloadDur.Round(time.Millisecond), (time.Since(start) - reloadDur).Round(time.Millisecond), totalAllocMB()-alloc0)
}

type perfSession struct {
	sid   string
	group int
	user  int
}

// perfSeed runs the plan's seed SQL with the app's own triggers dropped (they
// validate real records; synthetic rows skip them) and put back for the load,
// then creates one signed-in user per session: sessions[0:groups] are the
// tenants' admins, then one in ten.
func perfSeed(t *testing.T, app *App, plan perfPlan) []perfSession {
	t.Helper()
	db := app.DB
	exec := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %.80s: %v", q, err)
		}
	}
	var names, triggers []string
	rows, err := db.Query(`SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND sql IS NOT NULL AND tbl_name NOT LIKE '\_benmore%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name, s string
		rows.Scan(&name, &s)
		names, triggers = append(names, name), append(triggers, s)
	}
	rows.Close()
	for _, name := range names {
		exec(`DROP TRIGGER "` + name + `"`)
	}
	for _, s := range plan.Seed {
		exec(s)
	}
	if err := EnsureUsersTable(db); err != nil {
		t.Fatal(err)
	}
	EnsureSessionsTable(db)
	sessions := make([]perfSession, 0, plan.Users)
	for i := 0; i < plan.Users; i++ {
		group := i%plan.Groups + 1
		email := fmt.Sprintf("user%d@example.com", i)
		role := plan.MemberRole
		if (i/plan.Groups)%10 == 0 {
			role = plan.AdminRole
		}
		res, err := db.Exec(`INSERT INTO _benmore_users (username, email, role, verified) VALUES (?, ?, 'user', 1)`, fmt.Sprintf("u%d", i), email)
		if err != nil {
			t.Fatal(err)
		}
		uid, _ := res.LastInsertId()
		exec(plan.MembershipSQL, email, group, role)
		sid := CreateSession(db, uid, email, strconv.Itoa(group), 24*time.Hour)
		sessions = append(sessions, perfSession{sid: sid, group: group, user: i + 1})
	}
	for _, s := range triggers {
		exec(s)
	}
	var n int
	if plan.CountSQL != "" {
		db.QueryRow(plan.CountSQL).Scan(&n)
	}
	t.Logf("SEED groups=%d hotRows=%d users=%d triggersRestored=%d", plan.Groups, n, plan.Users, len(triggers))
	return sessions
}

func openFDs() int {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	return sorted[i]
}

// perfLogCounter counts SQLite lock refusals in the server's log while a
// step runs; error bodies are sanitized in production mode, so the log is
// where they show.
type perfLogCounter struct {
	out    io.Writer
	locked atomic.Int64
}

func (c *perfLogCounter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("database is locked")) || bytes.Contains(p, []byte("SQLITE_BUSY")) {
		c.locked.Add(1)
	}
	return c.out.Write(p)
}

// TestLargeAppSteadyState drives the served handler (wrapMiddleware over the
// app mux, as `benmore serve` builds it) over real loopback sockets.
func TestLargeAppSteadyState(t *testing.T) {
	dir, out := perfAppDir(t)
	raw, err := os.ReadFile(os.Getenv("BENMORE_PERF_PLAN"))
	if err != nil {
		t.Skipf("BENMORE_PERF_PLAN: %v", err)
	}
	var plan perfPlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	app, err := loadAppForServerTests(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	sessions := perfSeed(t, app, plan)
	// Every simulated client shares one loopback address; the per-address
	// limiter would refuse them as one visitor.
	SetAppEnv(dir, "RATE_LIMIT_PER_MIN", "0")
	mux := buildAppMux(app, false, "http://localhost")
	srv := httptest.NewUnstartedServer(wrapMiddleware(mux, app, false))
	srv.Config.ReadHeaderTimeout = 10 * time.Second
	srv.Config.IdleTimeout = appServerIdleTimeout
	srv.Start()
	defer srv.Close()
	var weighted []int
	for i, op := range plan.Ops {
		for j := 0; j < op.Weight; j++ {
			weighted = append(weighted, i)
		}
	}
	// Every op answers before load, so a broken route never counts as a fast one.
	smoke := &http.Client{Timeout: 60 * time.Second}
	for i, op := range plan.Ops {
		code, body, _ := perfDo(smoke, srv.URL, op, perfCaller(op, sessions[1], sessions), plan.Groups, i)
		t.Logf("SMOKE %-24s %d %.200s", op.Name, code, body)
		if code >= 400 || code < 0 {
			t.Fatalf("op %q answered %d before load", op.Name, code)
		}
	}
	counter := &perfLogCounter{out: log.Writer()}
	log.SetOutput(counter)
	defer log.SetOutput(counter.out)
	runtime.SetMutexProfileFraction(5)
	runtime.SetBlockProfileRate(100000) // about one sample per 100µs blocked
	defer runtime.SetMutexProfileFraction(0)
	defer runtime.SetBlockProfileRate(0)
	steps := []int{100, 1000, 10000}
	if s := os.Getenv("BENMORE_PERF_STEPS"); s != "" {
		steps = nil
		for _, f := range strings.Split(s, ",") {
			n, _ := strconv.Atoi(f)
			steps = append(steps, n)
		}
	}
	for _, n := range steps {
		perfStep(t, app, out, srv.URL, n, plan, weighted, sessions, counter)
	}
	for _, name := range []string{"mutex", "block", "heap", "goroutine"} {
		f, _ := os.Create(filepath.Join(out, "steady."+name+".pprof"))
		pprof.Lookup(name).WriteTo(f, 0)
		f.Close()
	}
	if n := perfEnvInt("BENMORE_PERF_SSE", 0); n > 0 {
		perfSSE(t, srv.URL, n, sessions)
	}
}

func perfCaller(op perfOp, s perfSession, sessions []perfSession) perfSession {
	if op.Admin {
		return sessions[s.group-1]
	}
	return s
}

type perfResult struct {
	op      int
	status  int
	latency time.Duration
	held    bool // sent while the write lock was held
}

func perfStep(t *testing.T, app *App, out, base string, n int, plan perfPlan, weighted []int, sessions []perfSession, counter *perfLogCounter) {
	seconds := perfEnvInt("BENMORE_PERF_SECONDS", 15)
	think := time.Duration(perfEnvInt("BENMORE_PERF_THINK_MS", 0)) * time.Millisecond
	hold := time.Duration(perfEnvInt("BENMORE_PERF_HOLD_MS", 0)) * time.Millisecond
	stop := perfProfile(t, filepath.Join(out, fmt.Sprintf("steady-%d.cpu.pprof", n)))
	// Users reach a hosted app through the router's pooled connections, not
	// one socket each; BENMORE_PERF_MAX_CONNS caps the connections the way
	// that pool does (default: one per client).
	conns := n
	if c := perfEnvInt("BENMORE_PERF_MAX_CONNS", 0); c > 0 && c < n {
		conns = c
	}
	transport := &http.Transport{MaxIdleConns: conns, MaxIdleConnsPerHost: conns, MaxConnsPerHost: conns, IdleConnTimeout: time.Minute}
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	results := make([][]perfResult, n)
	var peakGoroutines, peakFDs atomic.Int64
	var holding atomic.Bool
	var firstErr atomic.Value
	var wg sync.WaitGroup
	stopSample := make(chan struct{})
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopSample:
				return
			case <-tick.C:
				if g := int64(runtime.NumGoroutine()); g > peakGoroutines.Load() {
					peakGoroutines.Store(g)
				}
				if f := int64(openFDs()); f > peakFDs.Load() {
					peakFDs.Store(f)
				}
			}
		}
	}()
	if hold > 0 && plan.HoldWriterSQL != "" {
		// A long write transaction (a batch job) holding SQLite's one
		// writer: every 5 s, for hold.
		go func() {
			for time.Now().Add(hold).Before(deadline) {
				tx, err := app.DB.BeginTx(context.Background(), nil)
				if err != nil {
					t.Errorf("hold writer: %v", err)
					return
				}
				if _, err := tx.Exec(plan.HoldWriterSQL); err != nil {
					t.Errorf("hold writer: %v", err)
				}
				holding.Store(true)
				time.Sleep(hold / 2)
				// Where requests wait while the writer is held.
				if f, err := os.Create(filepath.Join(out, fmt.Sprintf("held-%d.goroutine.txt", n))); err == nil {
					pprof.Lookup("goroutine").WriteTo(f, 1)
					f.Close()
				}
				time.Sleep(hold - hold/2)
				holding.Store(false)
				tx.Commit()
				time.Sleep(5*time.Second - hold%(5*time.Second))
			}
		}()
	}
	locked0 := counter.locked.Load()
	db0 := app.DB.Stats()
	start := time.Now()
	// BENMORE_PERF_WARM_MS: requests sent before this much time has passed
	// (connections opening, first think time) are not counted.
	warmUntil := start.Add(time.Duration(perfEnvInt("BENMORE_PERF_WARM_MS", 0)) * time.Millisecond)
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			s := sessions[w%len(sessions)]
			rnd := uint32(w)*2654435761 + 1
			next := func() uint32 {
				rnd ^= rnd << 13
				rnd ^= rnd >> 17
				rnd ^= rnd << 5
				return rnd
			}
			if think > 0 { // spread the first requests over one think time
				time.Sleep(time.Duration(next() % uint32(think)))
			}
			for i := 0; time.Now().Before(deadline); i++ {
				op := weighted[int(next()%uint32(len(weighted)))]
				held := holding.Load()
				t0 := time.Now()
				code, body, _ := perfDo(client, base, plan.Ops[op], perfCaller(plan.Ops[op], s, sessions), plan.Groups, i)
				if code < 0 {
					firstErr.CompareAndSwap(nil, body)
				}
				if !t0.Before(warmUntil) {
					results[w] = append(results[w], perfResult{op: op, status: code, latency: time.Since(t0), held: held || holding.Load()})
				}
				if think > 0 {
					time.Sleep(think/2 + time.Duration(next()%uint32(think)))
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	measured := elapsed - warmUntil.Sub(start)
	close(stopSample)
	stop()
	transport.CloseIdleConnections()
	var all, held []time.Duration
	perOp := make([][]time.Duration, len(plan.Ops))
	statuses := map[int]int{}
	for _, rs := range results {
		for _, r := range rs {
			all = append(all, r.latency)
			perOp[r.op] = append(perOp[r.op], r.latency)
			statuses[r.status]++
			if r.held {
				held = append(held, r.latency)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	sort.Slice(held, func(i, j int) bool { return held[i] < held[j] })
	heap, sys := heapMB()
	ms := func(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000) }
	t.Logf("STEP clients=%d think=%s reqs=%d rps=%.0f p50=%s p95=%s p99=%s max=%s statuses=%v lockedInLog=%d peakGoroutines=%d peakFDs=%d heap=%.0fMB sys=%.0fMB",
		n, think, len(all), float64(len(all))/measured.Seconds(), ms(percentile(all, .5)), ms(percentile(all, .95)), ms(percentile(all, .99)),
		ms(percentile(all, 1)), statuses, counter.locked.Load()-locked0, peakGoroutines.Load(), peakFDs.Load(), heap, sys)
	if e := firstErr.Load(); e != nil {
		t.Logf("  first client error: %.200s", e)
	}
	if len(held) > 0 {
		t.Logf("  during held writer (%s): reqs=%d p50=%s p95=%s p99=%s", hold, len(held), ms(percentile(held, .5)), ms(percentile(held, .95)), ms(percentile(held, .99)))
	}
	db1 := app.DB.Stats()
	t.Logf("  db pool: maxOpen=%d reopenedAfterIdleCap=%d closedIdleTime=%d closedLifetime=%d waits=%d waitTotal=%s",
		db1.MaxOpenConnections, db1.MaxIdleClosed-db0.MaxIdleClosed, db1.MaxIdleTimeClosed-db0.MaxIdleTimeClosed,
		db1.MaxLifetimeClosed-db0.MaxLifetimeClosed, db1.WaitCount-db0.WaitCount, (db1.WaitDuration - db0.WaitDuration).Round(time.Millisecond))
	for i, lat := range perOp {
		sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
		t.Logf("  op %-24s n=%-7d p50=%-9s p95=%-9s p99=%s", plan.Ops[i].Name, len(lat), ms(percentile(lat, .5)), ms(percentile(lat, .95)), ms(percentile(lat, .99)))
	}
}

func perfDo(client *http.Client, base string, op perfOp, s perfSession, groups, i int) (int, string, error) {
	r := strings.NewReplacer("{user}", strconv.Itoa(s.user), "{group}", strconv.Itoa(s.group),
		"{row}", strconv.Itoa(s.group+groups*(i%4)), "{i}", strconv.Itoa(i))
	req, _ := http.NewRequest(op.Method, base+r.Replace(op.Path), strings.NewReader(r.Replace(op.Body)))
	if op.Method == http.MethodGet {
		req.AddCookie(&http.Cookie{Name: devSessionCookieName, Value: s.sid})
	} else {
		req.Header.Set("Authorization", "Bearer "+s.sid)
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return -1, err.Error(), err
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 400 {
		return resp.StatusCode, "", nil
	}
	return resp.StatusCode, string(data), nil
}

// perfSSE opens n server-sent-event streams and reports what they hold.
func perfSSE(t *testing.T, base string, n int, sessions []perfSession) {
	g0 := runtime.NumGoroutine()
	h0, _ := heapMB()
	fd0 := openFDs()
	transport := &http.Transport{MaxIdleConns: n, MaxIdleConnsPerHost: n, MaxConnsPerHost: n}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var opened atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/sse/events", nil)
			req.AddCookie(&http.Cookie{Name: devSessionCookieName, Value: sessions[i%len(sessions)].sid})
			resp, err := transport.RoundTrip(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				opened.Add(1)
			}
			bufio.NewReader(resp.Body).ReadString('\n')
			<-ctx.Done()
		}(i)
	}
	for opened.Load() < int64(n) && time.Since(start) < 60*time.Second {
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second)
	h1, _ := heapMB()
	g1, fd1 := runtime.NumGoroutine(), openFDs()
	o := opened.Load()
	t.Logf("SSE streams=%d opened=%d in %s goroutines=+%d heap=+%.1fMB fds=+%d (per stream: %.1f goroutines, %.1fKB heap; client and server share this process)",
		n, o, time.Since(start).Round(time.Millisecond), g1-g0, h1-h0, fd1-fd0,
		float64(g1-g0)/math.Max(1, float64(o)), (h1-h0)*1024/math.Max(1, float64(o)))
	cancel()
	wg.Wait()
	transport.CloseIdleConnections()
}
