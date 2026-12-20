//go:build !cli

package main

// SQLite's memory statistics are turned off.
//
// With them on (the bundled build's default, SQLITE_DEFAULT_MEMSTATUS=1) every
// sqlite3_malloc and sqlite3_free takes one process-wide mutex to keep the
// counters, so connections running at once queue on it for every allocation:
// parsing a large schema when a pooled connection opens, and every statement's
// working memory. With a large schema (hundreds of models and triggers) under
// the load harness (perf_large_app_test.go), turning them off raises what 20
// concurrent clients are served per second. Nothing here reads the counters
// (sqlite3_memory_used, sqlite3_status) or sets a heap limit, which are the
// only things that need them.
//
// The setting is accepted only before SQLite initializes, which happens at the
// first open; package initialization runs before any.

/*
int sqlite3_config(int, ...);

#define BENMORE_SQLITE_CONFIG_MEMSTATUS 9

static int benmore_sqlite_memstatus_off(void) {
	return sqlite3_config(BENMORE_SQLITE_CONFIG_MEMSTATUS, 0);
}
*/
import "C"

import "log"

func init() {
	if rc := C.benmore_sqlite_memstatus_off(); rc != 0 {
		log.Printf("database: SQLite memory statistics stay on (sqlite3_config returned %d); concurrent queries share one allocator lock", int(rc))
	}
}
