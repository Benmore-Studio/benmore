//go:build !cli

package main

// Hosted pool idle cap measurement (issue #1192, item 3). Skipped unless
// BENMORE_PERF_POOL_IDLE=1. For each idle cap it runs the same mixed load on
// a hosted tenant's pool (db_pool.go: 10 open, 16 MB cache per connection),
// then reports throughput, connection reopens, PATCH-like write latency and
// the process RSS right after the load and again once the idle lifetime has
// passed. The idle lifetime is shortened to BENMORE_PERF_POOL_IDLE_TIMEOUT
// (default 5s) so the second sample does not take two minutes; what it shows
// is that idle connections are released, not how long the hosted 2m takes.
//
//	BENMORE_PERF_POOL_IDLE_CAPS     comma-separated caps (default 2,10)
//	BENMORE_PERF_POOL_IDLE_CLIENTS  concurrent clients (default 20)
//	BENMORE_PERF_POOL_IDLE_SECONDS  seconds of load per cap (default 10)
//	BENMORE_PERF_POOL_IDLE_TABLES   extra tables, three triggers each, so a new
//	                                connection parses a large app's schema
//	                                (default 250)
//	BENMORE_PERF_POOL_IDLE_PAUSE_US longest pause between a request's queries,
//	                                the request's own work (default 2000)
//
// Each request is three queries with a random pause before each, so
// connections are released and taken back in bursts as a served app's are.

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostedPoolIdleCap(t *testing.T) {
	if os.Getenv("BENMORE_PERF_POOL_IDLE") != "1" {
		t.Skip("BENMORE_PERF_POOL_IDLE not set")
	}
	envInt := func(key string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(key)); err == nil && n > 0 {
			return n
		}
		return def
	}
	caps := []int{2, 10}
	if s := os.Getenv("BENMORE_PERF_POOL_IDLE_CAPS"); s != "" {
		caps = nil
		for _, f := range strings.Split(s, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(f))
			if err != nil || n < 1 {
				t.Fatalf("BENMORE_PERF_POOL_IDLE_CAPS entry %q", f)
			}
			caps = append(caps, n)
		}
	}
	clients := envInt("BENMORE_PERF_POOL_IDLE_CLIENTS", 20)
	seconds := envInt("BENMORE_PERF_POOL_IDLE_SECONDS", 10)
	tables := envInt("BENMORE_PERF_POOL_IDLE_TABLES", 250)
	pauseUS := envInt("BENMORE_PERF_POOL_IDLE_PAUSE_US", 2000)
	idleTimeout := 5 * time.Second
	if d, err := time.ParseDuration(os.Getenv("BENMORE_PERF_POOL_IDLE_TIMEOUT")); err == nil && d > 0 {
		idleTimeout = d
	}
	t.Setenv("BENMORE_DB_CACHE_KIB", "16000")

	var table strings.Builder
	fmt.Fprintf(&table, "%d clients, %d s per cap, %d extra tables (3 triggers each), pauses up to %d us, %d CPUs, hosted pool (10 open, 16 MB cache), %s.\n\n", clients, seconds, tables, pauseUS, runtime.NumCPU(), runtime.GOOS)
	table.WriteString("| idle cap | requests/s | reopens | write p50 ms | write p99 ms | read p99 ms | RSS after load MiB | RSS after idle MiB |\n|---|---|---|---|---|---|---|---|\n")
	for _, idle := range caps {
		dir := t.TempDir()
		db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
		if err != nil {
			t.Fatal(err)
		}
		limits := defaultAppDBPoolLimits(true)
		limits.maxIdle, limits.idleTimeout = idle, idleTimeout
		applyAppDBPoolLimits(db, limits)
		perfPoolSeed(t, db, tables)
		runtime.GC()

		var reads, writes []time.Duration
		var mu sync.Mutex
		var total atomic.Int64
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
		var wg sync.WaitGroup
		for c := 0; c < clients; c++ {
			wg.Add(1)
			go func(seed int64) {
				defer wg.Done()
				rng := rand.New(rand.NewSource(seed))
				for ctx.Err() == nil {
					var err error
					start := time.Now()
					write := rng.Intn(10) == 0
					for q := 0; q < 2 && err == nil; q++ {
						time.Sleep(time.Duration(rng.Intn(pauseUS+1)) * time.Microsecond)
						lo := 1 + rng.Intn(49800)
						var rows *sql.Rows
						rows, err = db.Query("SELECT id, owner FROM items WHERE id BETWEEN ? AND ?", lo, lo+50)
						if err == nil {
							for rows.Next() {
							}
							err = rows.Close()
						}
					}
					time.Sleep(time.Duration(rng.Intn(pauseUS+1)) * time.Microsecond)
					if write {
						_, err = db.Exec("UPDATE items SET body = body || 'x', updated_at = CURRENT_TIMESTAMP WHERE id = ?", 1+rng.Intn(50000))
					} else {
						lo := 1 + rng.Intn(49800)
						var rows *sql.Rows
						rows, err = db.Query("SELECT id, owner, body FROM items WHERE id BETWEEN ? AND ?", lo, lo+200)
						if err == nil {
							for rows.Next() {
							}
							err = rows.Close()
						}
					}
					if err != nil && ctx.Err() == nil && !strings.Contains(err.Error(), "context") {
						t.Errorf("idle %d: %v", idle, err)
						return
					}
					d := time.Since(start)
					mu.Lock()
					if write {
						writes = append(writes, d)
					} else {
						reads = append(reads, d)
					}
					mu.Unlock()
					total.Add(1)
				}
			}(int64(c))
		}
		wg.Wait()
		cancel()
		stats := db.Stats()
		afterLoad := perfProcessRSS(t)
		time.Sleep(idleTimeout + 2*time.Second)
		db.Stats() // the cleaner runs on its own timer; give it one more pass
		time.Sleep(time.Second)
		runtime.GC()
		afterIdle := perfProcessRSS(t)
		fmt.Fprintf(&table, "| %d | %.0f | %d | %.1f | %.1f | %.1f | %.0f | %.0f |\n", idle,
			float64(total.Load())/float64(seconds), stats.MaxIdleClosed,
			perfPercentileMS(writes, 50), perfPercentileMS(writes, 99), perfPercentileMS(reads, 99),
			afterLoad/(1<<20), afterIdle/(1<<20))
		db.Close()
	}
	t.Log("\n" + table.String())
}

func perfPoolSeed(t *testing.T, db *sql.DB, tables int) {
	t.Helper()
	if _, err := db.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, owner INTEGER, body TEXT, updated_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < tables; i++ {
		stmts := []string{
			fmt.Sprintf(`CREATE TABLE t%d (id INTEGER PRIMARY KEY, user_id INTEGER, org_id TEXT, name TEXT, status TEXT, amount REAL, created_at TEXT, updated_at TEXT, deleted_at TEXT)`, i),
			fmt.Sprintf(`CREATE INDEX t%d_org ON t%d (org_id, status)`, i, i),
			fmt.Sprintf(`CREATE TRIGGER t%d_ins AFTER INSERT ON t%d BEGIN UPDATE t%d SET created_at = CURRENT_TIMESTAMP WHERE id = NEW.id; END`, i, i, i),
			fmt.Sprintf(`CREATE TRIGGER t%d_upd AFTER UPDATE OF name, status, amount ON t%d BEGIN UPDATE t%d SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id; END`, i, i, i),
			fmt.Sprintf(`CREATE TRIGGER t%d_del BEFORE DELETE ON t%d WHEN OLD.status = 'locked' BEGIN SELECT RAISE(ABORT, 'locked'); END`, i, i),
		}
		for _, stmt := range stmts {
			if _, err := db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("lorem ipsum ", 40)
	for i := 1; i <= 50000; i++ {
		if _, err := tx.Exec("INSERT INTO items (id, owner, body) VALUES (?, ?, ?)", i, i%500, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// perfProcessRSS is this process's resident set in bytes, from ps (works on
// macOS and Linux).
func perfProcessRSS(t *testing.T) float64 {
	t.Helper()
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		t.Fatal(err)
	}
	kib, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil {
		t.Fatal(err)
	}
	return kib * 1024
}

func perfPercentileMS(ds []time.Duration, p int) float64 {
	if len(ds) == 0 {
		return 0
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	i := len(ds) * p / 100
	if i >= len(ds) {
		i = len(ds) - 1
	}
	return float64(ds[i].Microseconds()) / 1000
}
