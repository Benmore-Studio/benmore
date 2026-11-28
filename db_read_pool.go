//go:build !cli

package main

// A served app's reads that must not queue behind writers get a pool of
// their own.
//
// App pools open with _txlock=immediate, so a request that writes takes a
// pool connection and then waits for the database's one write lock while it
// holds it (up to the 10 s busy timeout). With the hosted pool's 10
// connections, ten waiting writers left nothing for reads. Issue #1192: with
// a writer holding the lock 3 s out of every 5 s, plain reads (a record, a
// page) went from 3 ms to a p95 of 2.3 s, and a goroutine dump showed 64 of
// 100 requests waiting for a connection in the session lookup that every
// request makes first.
//
// The read pool opens the same database file with the same framework driver
// (so the same connection hook: encryption functions, storage ceiling,
// authorizers) and three differences:
//
//   - _query_only=1: a statement that would write fails instead of writing.
//     Code routed here that writes is a bug, and it fails loudly.
//   - _txlock=deferred: a transaction here takes no write lock at BEGIN.
//   - its own limits (BENMORE_DB_READ_MAX_OPEN, BENMORE_DB_READ_CACHE_KIB):
//     hosted 6 connections with an 8 MB page cache each, so at most ~48 MB on
//     top of the main pool's ~160 MB; self-hosted 10 with the main pool's
//     cache.
//
// Safety: a read here never sees an uncommitted write. Each connection reads
// the last committed state of the WAL when its statement starts, as any
// connection other than the writer's does today. Code that must read its own
// uncommitted writes reads through its transaction, which is never on this
// pool.
//
// Liveness: a write waiting for the write lock holds a main-pool connection,
// never one of these, and SQLite in WAL mode never makes a reader wait for a
// writer. So a write waiting for the lock cannot block a read routed here.
//
// The pool is opened on first use (a database that serves no request, such
// as a check-only load, never opens one) and closed with the main pool:
// closeReadPool at shutdown, and a cleanup if the main pool is dropped
// without one. Only a local SQLite database on the served driver has one;
// readPoolFor answers the main pool for any other, so callers need no
// fallback of their own.

import (
	"database/sql"
	"log"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"weak"
)

type readPoolSlot struct {
	driver, dsn string
	once        sync.Once
	mu          sync.Mutex
	db          *sql.DB
	closed      bool
}

var readPools sync.Map // weak.Pointer[sql.DB] -> *readPoolSlot

type readPoolLimits struct {
	maxOpen  int
	cacheKiB int
}

func defaultReadPoolLimits(hosted bool, main appDBPoolLimits) readPoolLimits {
	if hosted {
		return readPoolLimits{maxOpen: 6, cacheKiB: 8000}
	}
	return readPoolLimits{maxOpen: 10, cacheKiB: main.cacheKiB}
}

func resolveReadPoolLimits(hosted bool, main appDBPoolLimits, getenv func(string) string) readPoolLimits {
	l := defaultReadPoolLimits(hosted, main)
	for key, dst := range map[string]*int{"BENMORE_DB_READ_MAX_OPEN": &l.maxOpen, "BENMORE_DB_READ_CACHE_KIB": &l.cacheKiB} {
		raw := strings.TrimSpace(getenv(key))
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000000 {
			log.Printf("db: ignoring %s=%q (want a positive integer)", key, raw)
			continue
		}
		*dst = n
	}
	return l
}

// readPoolDSN turns the main pool's DSN into the read pool's.
func readPoolDSN(mainDSN string, cacheKiB int) (string, bool) {
	path, rawQuery, ok := strings.Cut(mainDSN, "?")
	if !ok {
		return "", false
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", false
	}
	q.Set("_query_only", "1")
	q.Set("_txlock", "deferred")
	q.Set("_cache_size", "-"+strconv.Itoa(cacheKiB))
	return path + "?" + q.Encode(), true
}

// registerReadPool records how to open db's read pool. Called once for each
// served app pool, after it opened.
func registerReadPool(db *sql.DB, driver, mainDSN string) {
	if db == nil || driver != "sqlite3_benmore" {
		return
	}
	limits := resolveReadPoolLimits(hostedTenantProcess(), currentAppDBPoolLimits(), os.Getenv)
	dsn, ok := readPoolDSN(mainDSN, limits.cacheKiB)
	if !ok {
		return
	}
	slot := &readPoolSlot{driver: driver, dsn: dsn}
	key := weak.Make(db)
	readPools.Store(key, slot)
	runtime.AddCleanup(db, func(k weak.Pointer[sql.DB]) {
		if v, ok := readPools.LoadAndDelete(k); ok {
			v.(*readPoolSlot).close()
		}
	}, key)
}

// readPoolFor is the pool for db's reads that must not wait behind writers:
// its read pool when it has one, db itself otherwise.
func readPoolFor(db *sql.DB) *sql.DB {
	if db == nil {
		return nil
	}
	v, ok := readPools.Load(weak.Make(db))
	if !ok {
		return db
	}
	slot := v.(*readPoolSlot)
	slot.once.Do(func() {
		read, err := sql.Open(slot.driver, slot.dsn)
		if err != nil {
			log.Printf("db: read pool unavailable, reads share the main pool: %v", err)
			return
		}
		limits := resolveReadPoolLimits(hostedTenantProcess(), currentAppDBPoolLimits(), os.Getenv)
		main := currentAppDBPoolLimits()
		read.SetMaxOpenConns(limits.maxOpen)
		read.SetMaxIdleConns(limits.maxOpen)
		read.SetConnMaxIdleTime(main.idleTimeout)
		read.SetConnMaxLifetime(main.maxLifetime)
		slot.mu.Lock()
		if slot.closed {
			slot.mu.Unlock()
			read.Close()
			return
		}
		slot.db = read
		slot.mu.Unlock()
	})
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.db == nil || slot.closed {
		return db
	}
	return slot.db
}

// closeReadPool closes db's read pool, if one was opened. The main pool is
// closed after it, so the clean-shutdown marker still describes a database
// with no open connection.
func closeReadPool(db *sql.DB) error {
	if db == nil {
		return nil
	}
	v, ok := readPools.LoadAndDelete(weak.Make(db))
	if !ok {
		return nil
	}
	return v.(*readPoolSlot).close()
}

func (s *readPoolSlot) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}
