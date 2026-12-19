//go:build !cli

package main

import "time"

// Tenant-authored SQL run on an operator's behalf (sql write:true, the
// reset_and_seed seeds.sql) runs under a deadline, because a statement can
// be written that never returns (an unbounded recursive CTE feeding a write)
// and would hold a core and a pooled connection until the process restarts.
// At the deadline SQLite is interrupted and the statement (or reset
// transaction) rolls back. The write runs in the app's own process; the bound
// protects that process and the caller waiting on it.
const (
	tenantWriteTimeout = 60 * time.Second
	appResetTimeout    = 2 * time.Minute
)

// tenantWriteDeadline and appResetDeadline are variables so tests can shrink them.
var (
	tenantWriteDeadline = tenantWriteTimeout
	appResetDeadline    = appResetTimeout
)
