//go:build linux && cgo && !cli

package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/metrics"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The arena tests run this test binary again as a child process with a chosen
// environment: glibc reads MALLOC_ARENA_MAX and GLIBC_TUNABLES once, when the
// process starts, and the constructor decides then.
const (
	mallocArenaChildEnv     = "BENMORE_MALLOC_ARENA_CHILD"
	mallocArenaResultPrefix = "MALLOC_ARENA_RESULT "
)

// mallocArenaChildResult is what a child reports on one line of its output.
type mallocArenaChildResult struct {
	State     string `json:"state"`
	Late      bool   `json:"late"`
	Arenas    int    `json:"arenas"`
	HeldBytes int64  `json:"held_bytes"`
	FreeBytes int64  `json:"free_bytes"`
	// The SQLite workload ("sqlite" mode) only.
	Queries       int64   `json:"queries"`
	Seconds       float64 `json:"seconds"`
	P50Ms         float64 `json:"p50_ms"`
	P99Ms         float64 `json:"p99_ms"`
	PeakRSSBytes  int64   `json:"peak_rss_bytes"`
	PeakAnonBytes int64   `json:"peak_anon_bytes"`
	GoBytes       int64   `json:"go_bytes"`
	Threads       int     `json:"threads"`
	GOMAXPROCS    int     `json:"gomaxprocs"`
	CPUMax        string  `json:"cpu_max"`
}

// runMallocArenaChild runs TestMallocArenaChild in mode with env added to
// this process's environment minus every MALLOC_* and GLIBC_TUNABLES value.
func runMallocArenaChild(t *testing.T, mode string, env ...string) mallocArenaChildResult {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMallocArenaChild$", "-test.count=1", "-test.v", "-test.timeout=10m")
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "MALLOC_") || strings.HasPrefix(kv, "GLIBC_TUNABLES=") || strings.HasPrefix(kv, mallocArenaChildEnv+"=") {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.Env = append(cmd.Env, mallocArenaChildEnv+"="+mode)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child %s %v: %v\n%s", mode, env, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, mallocArenaResultPrefix); ok {
			var r mallocArenaChildResult
			if err := json.Unmarshal([]byte(rest), &r); err != nil {
				t.Fatalf("child %s %v: %v in %q", mode, env, err, rest)
			}
			return r
		}
	}
	t.Fatalf("child %s %v printed no result:\n%s", mode, env, out)
	return mallocArenaChildResult{}
}

// TestMallocArenaChild is the child process; it does nothing in a normal run.
func TestMallocArenaChild(t *testing.T) {
	mode := os.Getenv(mallocArenaChildEnv)
	if mode == "" {
		t.Skip("the child process of the malloc arena tests")
	}
	var r mallocArenaChildResult
	switch mode {
	case "threads":
		mallocFromThreads(32)
	case "sqlite":
		r = runMallocArenaWorkload(t)
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	state, late := mallocArenaStatus()
	r.State, r.Late = state.String(), late
	info, err := parseMallocInfo(mallocInfoXML())
	if err != nil {
		t.Fatalf("malloc_info: %v", err)
	}
	r.Arenas, r.HeldBytes, r.FreeBytes = info.arenas, info.heldBytes, info.freeBytes
	line, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(mallocArenaResultPrefix + string(line))
}

// With the cap, 32 threads calling malloc at once share at most 2 arenas.
// The controls are the operator's choice through MALLOC_ARENA_MAX and through
// GLIBC_TUNABLES: the same threads then make more arenas, so the capped count
// is the cap's doing, and the environment's value wins.
func TestMallocArenaCapHoldsAcrossThreads(t *testing.T) {
	if state, _ := mallocArenaStatus(); state == mallocArenaNotGlibc {
		t.Skip("the C library is not glibc")
	}
	capped := runMallocArenaChild(t, "threads")
	if capped.State != "capped" || capped.Late {
		t.Fatalf("capped child: state %s late %v, want capped by the constructor", capped.State, capped.Late)
	}
	if capped.Arenas < 1 || capped.Arenas > mallocArenaCap {
		t.Fatalf("capped child: %d arenas after 32 threads, want 1 to %d", capped.Arenas, mallocArenaCap)
	}
	for _, env := range []string{"MALLOC_ARENA_MAX=8", "GLIBC_TUNABLES=glibc.malloc.arena_max=8"} {
		r := runMallocArenaChild(t, "threads", env)
		if r.State != "environment" {
			t.Fatalf("%s: state %s, want environment", env, r.State)
		}
		if r.Arenas <= mallocArenaCap || r.Arenas > 8 {
			t.Fatalf("%s: %d arenas after 32 threads, want 3 to 8 (the environment's limit, not the cap)", env, r.Arenas)
		}
	}
}

// mallocArenaBenchQuery is one statement of the read workload.
type mallocArenaBenchQuery struct {
	name string
	sql  string
	args func(worker, i int) []any
}

func noBenchArgs(int, int) []any { return nil }

// Exercise grouping, sorting, JSON and a recursive calendar join.
var mallocArenaBenchQueries = []mallocArenaBenchQuery{
	{"group_by", `SELECT grp, count(*), sum(amount), max(name) FROM bench_items GROUP BY grp ORDER BY 3 DESC`, noBenchArgs},
	{"order_by", `SELECT id, name, amount FROM bench_items ORDER BY name DESC, amount LIMIT 100 OFFSET ?`,
		func(w, i int) []any { return []any{(w*131 + i*37) % 1000} }},
	{"json_each", `SELECT j.value, count(*), avg(b.amount) FROM bench_items b, json_each(b.payload, '$.tags') j
		WHERE b.grp % 4 = ? GROUP BY j.value ORDER BY 2 DESC`,
		func(w, i int) []any { return []any{(w + i) % 4} }},
	{"recursive_cte", `WITH RECURSIVE d(day) AS (SELECT '2026-01-01' UNION ALL SELECT date(day, '+1 day') FROM d WHERE day < '2026-03-31')
		SELECT d.day, count(b.id), coalesce(sum(b.amount), 0) FROM d LEFT JOIN bench_items b ON b.created_at = d.day
		GROUP BY d.day ORDER BY d.day`, noBenchArgs},
}

func mallocArenaBenchInt(t *testing.T, key string, def int) int {
	t.Helper()
	raw := os.Getenv(key)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		t.Fatalf("%s=%q: want a positive whole number", key, raw)
	}
	return n
}

// procStatus reads numeric fields of /proc/self/status, kB values in bytes;
// a field it cannot read is missing.
func procStatus(fields ...string) map[string]int64 {
	out := map[string]int64{}
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		for _, want := range fields {
			if name != want {
				continue
			}
			parts := strings.Fields(rest)
			if len(parts) > 0 {
				n, _ := strconv.ParseInt(parts[0], 10, 64)
				if len(parts) > 1 && parts[1] == "kB" {
					n <<= 10
				}
				out[name] = n
			}
		}
	}
	return out
}

// ownCgroupCPUMax is this process's cgroup v2 cpu.max ("<quota> <period>" or
// "max <period>"), "-" when it cannot be read.
func ownCgroupCPUMax() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "-"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok {
			if v, err := os.ReadFile("/sys/fs/cgroup" + path + "/cpu.max"); err == nil {
				return strings.TrimSpace(string(v))
			}
		}
	}
	return "-"
}

// goRuntimeBytes is the memory the Go runtime has mapped and not released.
func goRuntimeBytes() int64 {
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(samples)
	return int64(samples[0].Value.Uint64()) - int64(samples[1].Value.Uint64())
}

// runBenchQuery runs one statement and reads every row; a statement that
// returns no row is a broken workload, not a fast one.
func runBenchQuery(ctx context.Context, db *sql.DB, q mallocArenaBenchQuery, worker, i int) error {
	rows, err := db.QueryContext(ctx, q.sql, q.args(worker, i)...)
	if err != nil {
		return fmt.Errorf("%s: %w", q.name, err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for k := range vals {
		ptrs[k] = &vals[k]
	}
	n := 0
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return fmt.Errorf("%s: %w", q.name, err)
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: %w", q.name, err)
	}
	if n == 0 {
		return fmt.Errorf("%s returned no rows", q.name)
	}
	return nil
}

// runMallocArenaWorkload loads a table into an app database opened the way a
// served app opens its own (OpenDB, the sqlite3_benmore driver and DSN, the
// pool limits from the environment) and runs the read workload from several
// goroutines for a fixed time.
func runMallocArenaWorkload(t *testing.T) mallocArenaChildResult {
	seconds := mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_SECONDS", 20)
	workers := mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_WORKERS", 8)
	rowCount := mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_ROWS", 50000)
	db, err := OpenDB(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE bench_items (id INTEGER PRIMARY KEY, grp INTEGER NOT NULL, name TEXT NOT NULL,
		amount REAL NOT NULL, created_at TEXT NOT NULL, payload TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO bench_items (id, grp, name, amount, created_at, payload)
		SELECT i, i % 97, printf('item-%06d-%s', (i * 7919) % 50000, hex(randomblob(8))), (i * 37 % 10000) / 100.0,
			date('2026-01-01', '+' || (i % 365) || ' days'),
			json_object('id', i, 'score', i % 101, 'tags', json_array('t' || (i % 13), 't' || (i % 7), 't' || (i % 5)))
		FROM n`, rowCount); err != nil {
		t.Fatal(err)
	}
	var loaded int
	if err := db.QueryRow(`SELECT count(*) FROM bench_items`).Scan(&loaded); err != nil || loaded != rowCount {
		t.Fatalf("loaded %d rows (%v), want %d", loaded, err, rowCount)
	}

	var peakAnon atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			if anon := procStatus("RssAnon")["RssAnon"]; anon > peakAnon.Load() {
				peakAnon.Store(anon)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()

	ctx := context.Background()
	var (
		mu        sync.Mutex
		durations []time.Duration
		firstErr  error
		wg        sync.WaitGroup
	)
	start := time.Now()
	deadline := start.Add(time.Duration(seconds) * time.Second)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			local := make([]time.Duration, 0, 1024)
			for i := 0; time.Now().Before(deadline); i++ {
				q := mallocArenaBenchQueries[(w+i)%len(mallocArenaBenchQueries)]
				began := time.Now()
				if err := runBenchQuery(ctx, db, q, w, i); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				local = append(local, time.Since(began))
			}
			mu.Lock()
			durations = append(durations, local...)
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	close(stop)
	<-sampled
	if firstErr != nil {
		t.Fatal(firstErr)
	}
	if len(durations) == 0 {
		t.Fatal("the workload completed no query")
	}
	sort.Slice(durations, func(a, b int) bool { return durations[a] < durations[b] })
	pct := func(p float64) float64 {
		return float64(durations[int(p*float64(len(durations)-1))]) / float64(time.Millisecond)
	}
	status := procStatus("VmHWM", "RssAnon", "Threads")
	if status["VmHWM"] == 0 {
		t.Fatal("cannot read VmHWM from /proc/self/status")
	}
	if status["RssAnon"] > peakAnon.Load() {
		peakAnon.Store(status["RssAnon"])
	}
	return mallocArenaChildResult{
		Queries:       int64(len(durations)),
		Seconds:       elapsed.Seconds(),
		P50Ms:         pct(0.50),
		P99Ms:         pct(0.99),
		PeakRSSBytes:  status["VmHWM"],
		PeakAnonBytes: peakAnon.Load(),
		GoBytes:       goRuntimeBytes(),
		Threads:       int(status["Threads"]),
		GOMAXPROCS:    runtime.GOMAXPROCS(0),
		CPUMax:        ownCgroupCPUMax(),
	}
}

// What the cap costs: the read workload in child processes, one per arena
// setting, alternating for each round, with a hosted tenant's pool settings.
// Off the default test path: it takes about (rounds x settings x seconds)
// plus start-up. Evidence, not a gate: it fails only when the workload or the
// cap is broken.
//
//	BENMORE_MALLOC_ARENA_BENCH=1 go test -tags sqlite_fts5 -count=1 -v -run '^TestMallocArenaSQLiteWorkload$' .
//
// BENMORE_MALLOC_ARENA_BENCH_SETTINGS lists the settings, comma-separated
// (default "cap,default"): cap is the binary's own 2-arena cap (no MALLOC_*
// in the environment), default is glibc's own limit (MALLOC_ARENA_MAX = 8 per
// CPU, which the constructor leaves alone) and a number N is
// MALLOC_ARENA_MAX=N. BENMORE_MALLOC_ARENA_BENCH_SECONDS (20), _WORKERS (8),
// _ROWS (50000) and _ROUNDS (2) change the shape, _LABEL names the run in the
// table's heading (a CPU limit around the test binary, say) and _OUT names a
// file for the Markdown table. Each child reports the GOMAXPROCS the runtime
// chose and its cgroup's cpu.max, so a CPU limit shows in the table.
func TestMallocArenaSQLiteWorkload(t *testing.T) {
	if os.Getenv("BENMORE_MALLOC_ARENA_BENCH") != "1" {
		t.Skip("set BENMORE_MALLOC_ARENA_BENCH=1 to measure the arena cap's cost (about 2 minutes)")
	}
	if state, _ := mallocArenaStatus(); state == mallocArenaNotGlibc {
		t.Skip("the C library is not glibc")
	}
	rounds := mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_ROUNDS", 2)
	cpus := runtime.NumCPU()
	type setting struct {
		name, state string
		limit       int // most arenas the setting allows
		env         []string
	}
	var settings []setting
	list := os.Getenv("BENMORE_MALLOC_ARENA_BENCH_SETTINGS")
	if list == "" {
		list = "cap,default"
	}
	for _, token := range strings.Split(list, ",") {
		switch token = strings.TrimSpace(token); token {
		case "cap":
			settings = append(settings, setting{fmt.Sprintf("cap (%d arenas)", mallocArenaCap), "capped", mallocArenaCap, nil})
		case "default":
			n := 8 * cpus
			settings = append(settings, setting{fmt.Sprintf("glibc default (MALLOC_ARENA_MAX=%d, 8 x %d CPUs)", n, cpus), "environment", n, []string{fmt.Sprintf("MALLOC_ARENA_MAX=%d", n)}})
		default:
			n, err := strconv.Atoi(token)
			if err != nil || n < 1 {
				t.Fatalf("BENMORE_MALLOC_ARENA_BENCH_SETTINGS entry %q: want cap, default or a positive number", token)
			}
			settings = append(settings, setting{fmt.Sprintf("MALLOC_ARENA_MAX=%d", n), "environment", n, []string{fmt.Sprintf("MALLOC_ARENA_MAX=%d", n)}})
		}
	}
	// A hosted tenant's pool (db_pool.go); the children inherit the
	// BENMORE_MALLOC_ARENA_BENCH_* shape from this environment.
	pool := []string{"BENMORE_DB_MAX_OPEN=10", "BENMORE_DB_MAX_IDLE=10", "BENMORE_DB_IDLE_TIMEOUT=2m", "BENMORE_DB_CACHE_KIB=16000"}
	mib := func(n float64) string { return fmt.Sprintf("%.1f", n/(1<<20)) }
	var table strings.Builder
	workers := mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_WORKERS", 8)
	label := os.Getenv("BENMORE_MALLOC_ARENA_BENCH_LABEL")
	if label == "" {
		label = "no CPU limit"
	}
	fmt.Fprintf(&table, "**%s.** Parallel SQLite reads through OpenDB (sqlite3_benmore), %d goroutines, %d rows, %d CPUs, hosted pool (10 open, 16 MB cache), %d rounds of %d s.\n\n",
		label, workers, mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_ROWS", 50000), cpus, rounds, mallocArenaBenchInt(t, "BENMORE_MALLOC_ARENA_BENCH_SECONDS", 20))
	table.WriteString("| setting | round | queries/s | p50 ms | p99 ms | peak RSS MiB | peak anon MiB | Go MiB | threads | GOMAXPROCS | cpu.max | arenas | glibc held MiB | retained free MiB |\n")
	table.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	type sum struct{ qps, p99, anon, held, free float64 }
	totals := make([]sum, len(settings))
	for round := 1; round <= rounds; round++ {
		for i, s := range settings {
			r := runMallocArenaChild(t, "sqlite", append(append([]string{}, pool...), s.env...)...)
			if r.State != s.state {
				t.Fatalf("%s: state %s, want %s", s.name, r.State, s.state)
			}
			if r.Arenas > s.limit {
				t.Fatalf("%s: %d arenas, want at most %d", s.name, r.Arenas, s.limit)
			}
			qps := float64(r.Queries) / r.Seconds
			totals[i].qps += qps
			totals[i].p99 += r.P99Ms
			totals[i].anon += float64(r.PeakAnonBytes)
			totals[i].held += float64(r.HeldBytes)
			totals[i].free += float64(r.FreeBytes)
			fmt.Fprintf(&table, "| %s | %d | %.1f | %.1f | %.1f | %s | %s | %s | %d | %d | %s | %d | %s | %s |\n", s.name, round, qps, r.P50Ms, r.P99Ms,
				mib(float64(r.PeakRSSBytes)), mib(float64(r.PeakAnonBytes)), mib(float64(r.GoBytes)), r.Threads, r.GOMAXPROCS, r.CPUMax, r.Arenas,
				mib(float64(r.HeldBytes)), mib(float64(r.FreeBytes)))
		}
	}
	n := float64(rounds)
	var base float64
	for i, s := range settings {
		if s.state == "environment" && s.limit == 8*cpus {
			base = totals[i].qps / n
		}
	}
	table.WriteString("\nMeans over the rounds:\n\n| setting | queries/s | vs glibc default | p99 ms | peak anon MiB | glibc held MiB | retained free MiB |\n|---|---|---|---|---|---|---|\n")
	for i, s := range settings {
		rel := "-"
		if base > 0 {
			rel = fmt.Sprintf("%.1f%%", 100*totals[i].qps/n/base)
		}
		fmt.Fprintf(&table, "| %s | %.1f | %s | %.1f | %s | %s | %s |\n", s.name, totals[i].qps/n, rel, totals[i].p99/n,
			mib(totals[i].anon/n), mib(totals[i].held/n), mib(totals[i].free/n))
	}
	t.Log("\n" + table.String())
	if out := os.Getenv("BENMORE_MALLOC_ARENA_BENCH_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(table.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
