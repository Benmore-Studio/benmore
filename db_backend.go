//go:build !cli

package main

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type DatabaseBackend string

const (
	DatabaseBackendSQLite   DatabaseBackend = "sqlite"
	DatabaseBackendPostgres DatabaseBackend = "postgres"
)

type DBOpenConfig struct {
	Backend     DatabaseBackend
	DriverName  string
	DSN         string
	LocalSQLite bool
}

func resolveDatabaseURLWithEnv(dir string, appEnv map[string]string) string {
	if dbURL := os.Getenv("DATABASE_URL"); dbURL != "" {
		return dbURL
	}
	if appEnv != nil {
		return appEnv["DATABASE_URL"]
	}
	return GetEnv(dir, "DATABASE_URL")
}

func buildDBOpenConfigWithEnv(dir, dbURL string, appEnv map[string]string) DBOpenConfig {
	if dbURL == "" {
		dbPath := filepath.Join(dir, "data.db")
		return DBOpenConfig{
			Backend:     DatabaseBackendSQLite,
			DriverName:  "sqlite3_benmore",
			DSN:         sqliteAppDSNWithEnv(dbPath, dir, appEnv),
			LocalSQLite: true,
		}
	}
	if isPostgresDatabaseURL(dbURL) {
		// DriverName is intentionally left empty: there is no pgx driver
		// registered in this tree yet, so advertising "pgx" here would be a
		// trap - any caller that honored it would hit a "sql: unknown driver"
		// panic/error. OpenDB fails closed on the Postgres backend before any
		// sql.Open(cfg.DriverName, ...) is reached. The next pgx slice should
		// set DriverName once the driver is actually registered.
		return DBOpenConfig{
			Backend: DatabaseBackendPostgres,
			DSN:     dbURL,
		}
	}
	return DBOpenConfig{
		Backend:    DatabaseBackendSQLite,
		DriverName: "sqlite3_benmore",
		DSN:        dbURL,
	}
}

func sqliteAppDSN(dbPath, dir string) string {
	return sqliteAppDSNWithEnv(dbPath, dir, nil)
}

func sqliteAppDSNWithEnv(dbPath, dir string, appEnv map[string]string) string {
	synchronous := sqliteSynchronousModeWithEnv(dir, appEnv)
	return dbPath + "?_journal_mode=WAL" +
		"&_foreign_keys=on" +
		// 10s (was 5s): under _txlock=immediate writers QUEUE on the write lock
		// instead of failing fast, so a txn that legitimately runs a few seconds
		// (goja compute in recompute-forecast/forecast-command, seed-default-template's
		// ~150 writes, a streaming ingest) must not make queued writers give up
		// prematurely. 10s stays well under the 100s Cloudflare cutoff / 300s
		// WriteTimeout; platform_db.go and embed_dashboard.go already use 10000.
		"&_busy_timeout=10000" +
		// _txlock=immediate: begin every transaction with BEGIN IMMEDIATE so the
		// write lock is acquired up front. WITHOUT this, database/sql opens txns
		// DEFERRED: a txn takes a read lock, then tries to upgrade to write on its
		// first write. If any other connection holds a read lock at that moment the
		// upgrade returns SQLITE_BUSY *immediately* — and _busy_timeout CANNOT retry
		// it, because the retry can never succeed while the other read lock is held.
		// That is the classic mattn/go-sqlite3 "database is locked" deadlock, and
		// with SetMaxOpenConns(25) contending for SQLite's single writer it turns
		// into a storm that blocks every HTTP goroutine (the [locks] cleanup worker
		// in locks.go is a visible victim). IMMEDIATE makes writers queue cleanly on
		// _busy_timeout instead of deadlocking. A BeginTx with ReadOnly set is the
		// exception: the framework driver runs it as a deferred snapshot with
		// query_only on (db_write_lock.go), which also names write-lock holders and
		// limits how long a write transaction may hold the lock. Read-only opens
		// (mode=ro) must NOT set this.
		"&_txlock=immediate" +
		"&_synchronous=" + synchronous +
		// Per-connection page cache; 16 MB in hosted tenants, 64 MB
		// self-hosted, BENMORE_DB_CACHE_KIB to override (db_pool.go).
		"&_cache_size=" + sqliteAppCacheSizeParam() +
		"&_mmap_size=268435456" +
		"&_temp_store=MEMORY"
}

func sqliteSynchronousModeWithEnv(dir string, appEnv map[string]string) string {
	raw := os.Getenv("DB_SYNCHRONOUS")
	if raw == "" {
		if appEnv != nil {
			raw = appEnv["DB_SYNCHRONOUS"]
		} else {
			raw = GetEnv(dir, "DB_SYNCHRONOUS")
		}
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "NORMAL":
		return "NORMAL"
	case "FULL":
		return "FULL"
	case "EXTRA":
		return "EXTRA"
	default:
		// A non-empty value we don't recognize (typo like "FUL" or a numeric
		// "2") would otherwise silently fall through to NORMAL - a durability
		// downgrade with no signal. Warn so an operator who intended FULL/EXTRA
		// isn't left at NORMAL unknowingly.
		log.Printf("db: DB_SYNCHRONOUS=%q is not one of NORMAL|FULL|EXTRA; defaulting to NORMAL", raw)
		return "NORMAL"
	}
}

// isPostgresDatabaseURL reports whether raw names a Postgres database. It
// recognizes both the URL form (postgres:// / postgresql://) and the libpq
// keyword/value form (e.g. "host=localhost dbname=app user=x"). The keyword
// form has no URL scheme, so url.Parse would silently classify it as SQLite
// and hand it to the SQLite driver - exactly the misconfiguration this layer
// exists to fail closed on.
func isPostgresDatabaseURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if u, err := url.Parse(trimmed); err == nil {
		switch strings.ToLower(u.Scheme) {
		case "postgres", "postgresql":
			return true
		}
	} else {
		// A parse failure is treated as SQLite below, but surface a hint so a
		// fat-fingered Postgres URL doesn't only show up as an opaque SQLite
		// error deep in Ping().
		log.Printf("db backend: DATABASE_URL did not parse as a URL (%v); treating as a non-URL DSN", err)
	}
	if looksLikeLibpqKeywordDSN(trimmed) {
		return true
	}
	return false
}

// looksLikeLibpqKeywordDSN detects the libpq keyword/value connection-string
// form, which carries no URL scheme. We only treat a string as keyword-form
// Postgres when it contains no scheme separator ("://") and includes at least
// one of the canonical libpq connection keywords as a "key=" token. This is
// deliberately conservative: a SQLite "file:..." DSN or a bare path won't match.
func looksLikeLibpqKeywordDSN(raw string) bool {
	if strings.Contains(raw, "://") {
		return false
	}
	lower := strings.ToLower(raw)
	for _, key := range []string{"host=", "hostaddr=", "dbname=", "user=", "port=", "sslmode="} {
		if strings.Contains(lower, key) {
			return true
		}
	}
	return false
}

func unsupportedPostgresRuntimeError(scheme string) error {
	prefix := "postgres DATABASE_URL detected"
	if scheme != "" {
		prefix = fmt.Sprintf("postgres DATABASE_URL detected (scheme %q)", scheme)
	}
	return fmt.Errorf("%s, but app-runtime pgx support is not enabled yet; SQLite remains the production backend while the dialect, migration, encryption, FTS, backup, and insert-returning layers are ported", prefix)
}

// detectedPostgresScheme returns the URL scheme of a Postgres DATABASE_URL for
// diagnostics, or "keyword" for the libpq keyword/value form. It is only called
// once the URL has already been classified as Postgres.
func detectedPostgresScheme(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Scheme != "" {
		return strings.ToLower(u.Scheme)
	}
	return "keyword"
}
