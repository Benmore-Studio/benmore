//go:build !cli

package main

// Connection-pool and page-cache sizing for an app's own data.db pool.
//
// Each SQLite connection owns a page cache. WAL permits concurrent readers
// but only one writer. Bound aggregate cache memory while leaving room for
// writers waiting on the busy timeout. Keeping the hosted idle cap equal to
// the open cap avoids reopening connections and parsing the schema on each
// burst. The idle lifetime releases caches when traffic stops.
// Self-hosted defaults are 25 open, 10 idle and a 64 MB cache per connection.
// Every value can be overridden through
// the process environment:
//
//	BENMORE_DB_MAX_OPEN        max open connections   (hosted 10, else 25)
//	BENMORE_DB_MAX_IDLE        max idle connections   (hosted 10, else 10)
//	BENMORE_DB_IDLE_TIMEOUT    idle lifetime, Go duration; 0 = keep forever
//	                           (hosted 2m, else 0)
//	BENMORE_DB_CACHE_KIB       page cache per connection in KiB
//	                           (hosted 16000, else 64000)
//	BENMORE_DB_MAX_LIFETIME    longest a connection is reused, Go duration;
//	                           0 = forever (default 30m)
//
// A connection is also recycled after 30 minutes however busy it is. Every
// RegisterAuthorizer call (each hook `when:`, each read-only SQL tool call,
// each connector read) leaves a callback the driver frees only when the
// connection closes, so a pool that stays busy would never release them and
// the process would grow for as long as it runs. Reopening costs a
// ConnectHook run.

import (
	"database/sql"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

// appDBConnMaxLifetime is the default for BENMORE_DB_MAX_LIFETIME.
const appDBConnMaxLifetime = 30 * time.Minute

type appDBPoolLimits struct {
	maxOpen     int
	maxIdle     int
	idleTimeout time.Duration
	maxLifetime time.Duration
	cacheKiB    int
}

func defaultAppDBPoolLimits(hosted bool) appDBPoolLimits {
	if hosted {
		return appDBPoolLimits{maxOpen: 10, maxIdle: 10, idleTimeout: 2 * time.Minute, maxLifetime: appDBConnMaxLifetime, cacheKiB: 16000}
	}
	return appDBPoolLimits{maxOpen: 25, maxIdle: 10, idleTimeout: 0, maxLifetime: appDBConnMaxLifetime, cacheKiB: 64000}
}

// resolveAppDBPoolLimits applies the BENMORE_DB_* overrides from getenv to the
// defaults for this process kind. Malformed values are ignored with a log
// line rather than failing the open.
func resolveAppDBPoolLimits(hosted bool, getenv func(string) string) appDBPoolLimits {
	l := defaultAppDBPoolLimits(hosted)
	posInt := func(key string, dst *int) {
		raw := strings.TrimSpace(getenv(key))
		if raw == "" {
			return
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000000 {
			log.Printf("db: ignoring %s=%q (want a positive integer)", key, raw)
			return
		}
		*dst = n
	}
	posInt("BENMORE_DB_MAX_OPEN", &l.maxOpen)
	posInt("BENMORE_DB_MAX_IDLE", &l.maxIdle)
	posInt("BENMORE_DB_CACHE_KIB", &l.cacheKiB)
	if raw := strings.TrimSpace(getenv("BENMORE_DB_IDLE_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
			l.idleTimeout = d
		} else {
			log.Printf("db: ignoring BENMORE_DB_IDLE_TIMEOUT=%q (want a Go duration such as 2m)", raw)
		}
	}
	if raw := strings.TrimSpace(getenv("BENMORE_DB_MAX_LIFETIME")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
			l.maxLifetime = d
		} else {
			log.Printf("db: ignoring BENMORE_DB_MAX_LIFETIME=%q (want a Go duration such as 30m)", raw)
		}
	}
	if l.maxIdle > l.maxOpen {
		l.maxIdle = l.maxOpen
	}
	return l
}

func currentAppDBPoolLimits() appDBPoolLimits {
	return resolveAppDBPoolLimits(hostedTenantProcess(), os.Getenv)
}

func applyAppDBPoolLimits(db *sql.DB, l appDBPoolLimits) {
	db.SetMaxOpenConns(l.maxOpen)
	db.SetMaxIdleConns(l.maxIdle)
	db.SetConnMaxIdleTime(l.idleTimeout)
	db.SetConnMaxLifetime(l.maxLifetime)
}

// sqliteAppCacheSizeParam is the DSN _cache_size value (negative = KiB).
func sqliteAppCacheSizeParam() string {
	return "-" + strconv.Itoa(currentAppDBPoolLimits().cacheKiB)
}
