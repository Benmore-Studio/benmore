//go:build !cli

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Realtime change fan-out runs off the request path.
//
// Delivering a CRUD mutation's {table, action} event to every SSE and
// WebSocket client inline, under the hub lock, revalidating each client's
// session against the database first, would cost two or more queries per
// connected client per write, paid by the writer's request. Instead:
//
//   - the writer enqueues the event on its app's dispatcher (one goroutine per
//     app, a bounded FIFO queue) and returns; query-cache invalidation stays
//     synchronous so read-your-writes holds;
//   - the dispatcher snapshots the hub under its read lock and releases it
//     before any authorization, so no I/O or DB work happens under the lock;
//   - cheap filters run first (app, tenant, owner, subscription) and only the
//     clients that survive them consult their principal, whose credential
//     check is cached for realtimePrincipalTTL;
//   - one goroutine per app delivers events in enqueue order, so every
//     connection sees that app's events in order.
//
// The dispatcher stops with app.Stop (a hot reload or shutdown), first
// delivering what was already queued. An app with no Stop channel (synthetic
// in-process apps) or one already stopped is delivered inline.
const realtimeDispatchQueueSize = 4096

// realtimeChange is one {table, action} event and the scope it was raised in.
type realtimeChange struct {
	table, action, groupID string
	userID                 int64
	at                     time.Time // when it was raised, after the write's COMMIT
}

type realtimeDispatchItem struct {
	change realtimeChange
	run    func() // non-nil: called in the change's place, in queue order
}

type realtimeDispatcher struct {
	app    *App
	stop   <-chan struct{}
	queue  chan realtimeDispatchItem
	closed bool // guarded by realtimeDispatchers.mu
}

var realtimeDispatchers = struct {
	mu sync.Mutex
	m  map[*App]*realtimeDispatcher
}{m: map[*App]*realtimeDispatcher{}}

var (
	realtimeDispatchDropped atomic.Int64
	realtimeDropLogMu       sync.Mutex
	realtimeDropLogAt       time.Time
)

// realtimeEnqueueResult is what became of an item handed to a dispatcher.
type realtimeEnqueueResult int

const (
	realtimeEnqueued     realtimeEnqueueResult = iota
	realtimeNoDispatcher                       // the app has none: the caller delivers inline
	realtimeQueueFull
)

// enqueueRealtime hands an item to the app's dispatcher without blocking.
func enqueueRealtime(app *App, item realtimeDispatchItem) realtimeEnqueueResult {
	realtimeDispatchers.mu.Lock()
	defer realtimeDispatchers.mu.Unlock()
	d := realtimeDispatchers.m[app]
	if d == nil || d.closed {
		if d = startRealtimeDispatcher(app); d == nil {
			return realtimeNoDispatcher
		}
		realtimeDispatchers.m[app] = d
	}
	select {
	case d.queue <- item:
		return realtimeEnqueued
	default:
		return realtimeQueueFull
	}
}

// dispatchRealtimeChange queues a change for delivery to the app's SSE and
// WebSocket clients without blocking the caller.
func dispatchRealtimeChange(app *App, change realtimeChange) {
	if app == nil {
		return
	}
	change.at = time.Now()
	switch enqueueRealtime(app, realtimeDispatchItem{change: change}) {
	case realtimeEnqueued:
	case realtimeNoDispatcher:
		deliverRealtimeChange(app, change)
	case realtimeQueueFull:
		realtimeDispatchDrop(app, change)
	}
}

// afterRealtimeChanges runs fn once every change queued so far for the app
// was delivered, or at once when the app has no dispatcher or a full queue:
// fn is a message somebody asked for, so it is never dropped.
func afterRealtimeChanges(app *App, fn func()) {
	if enqueueRealtime(app, realtimeDispatchItem{run: fn}) != realtimeEnqueued {
		fn()
	}
}

// startRealtimeDispatcher starts a dispatcher bound to the app's current Stop
// generation, or returns nil when there is none to bind to. Called with
// realtimeDispatchers.mu held.
func startRealtimeDispatcher(app *App) *realtimeDispatcher {
	// TryRLock: a caller that already holds app.mu (or a reload waiting for
	// it) must never deadlock a broadcast; it is delivered inline instead.
	if !app.mu.TryRLock() {
		return nil
	}
	stop := app.Stop
	app.mu.RUnlock()
	if stop == nil {
		return nil
	}
	select {
	case <-stop:
		return nil
	default:
	}
	d := &realtimeDispatcher{app: app, stop: stop, queue: make(chan realtimeDispatchItem, realtimeDispatchQueueSize)}
	safeLoop("realtime.dispatch", stop, d.run)
	return d
}

func (d *realtimeDispatcher) run() {
	for {
		select {
		case item := <-d.queue:
			d.handle(item)
		case <-d.stop:
			// No enqueue can reach this queue once closed is set under the
			// registry lock, so the drain below sees every queued item.
			realtimeDispatchers.mu.Lock()
			d.closed = true
			if realtimeDispatchers.m[d.app] == d {
				delete(realtimeDispatchers.m, d.app)
			}
			realtimeDispatchers.mu.Unlock()
			for {
				select {
				case item := <-d.queue:
					d.handle(item)
				default:
					return
				}
			}
		}
	}
}

func (d *realtimeDispatcher) handle(item realtimeDispatchItem) {
	if item.run != nil {
		item.run()
		return
	}
	deliverRealtimeChange(d.app, item.change)
}

// realtimeFlush waits until every event queued so far has been delivered.
// Tests use it; production code never needs to.
func realtimeFlush() {
	realtimeDispatchers.mu.Lock()
	var waits []chan struct{}
	for _, d := range realtimeDispatchers.m {
		if d.closed {
			continue
		}
		b := make(chan struct{})
		// A blocking send would hold the registry lock while the queue is
		// full; skip such a dispatcher's barrier only if it cannot be queued.
		select {
		case d.queue <- realtimeDispatchItem{run: func() { close(b) }}:
			waits = append(waits, b)
		default:
		}
	}
	realtimeDispatchers.mu.Unlock()
	for _, b := range waits {
		<-b
	}
}

func realtimeDispatchDrop(app *App, change realtimeChange) {
	n := realtimeDispatchDropped.Add(1)
	realtimeDropLogMu.Lock()
	defer realtimeDropLogMu.Unlock()
	if time.Since(realtimeDropLogAt) < 10*time.Second {
		return
	}
	realtimeDropLogAt = time.Now()
	name := ""
	if app != nil {
		name = filepath.Base(app.Dir)
	}
	log.Printf("  realtime: dispatch queue full for app %q; dropped %s/%s (%d dropped since start)", name, change.table, change.action, n)
}

// realtimeAudience is who may receive one change event in full.
type realtimeAudience struct {
	// tenant, when set, limits the event to that tenant's clients (and
	// admins); other clients receive nothing.
	tenant string
	// ownerOnly sends the full event only to owner (and admins); every other
	// reader of the table receives the generic refresh, which names no table.
	ownerOnly bool
	owner     int64
}

// realtimeAudienceFor derives an event's audience from the scope it was raised
// in and the table's read access mode, so every entry point - a session's
// Broadcast, BroadcastScopedDirect, BroadcastUnscoped and cluster events -
// applies the same row policy rowScopeClause applies to reads:
//
//   - anon/everyone tables: the scope as given (Broadcast already unscopes them);
//   - member-of, owner_or_role and explicitly declared self: the actor sees the
//     event, other readers get the generic refresh, even inside one tenant,
//     since membership, role tiers and ownership can't be resolved per client
//     without the row;
//   - group-keyed tables: the raising tenant; with no tenant, admins and the
//     actor only (others get the generic refresh);
//   - owner (user_id) tables: the owner; with no owner, admins only.
//
// Only a table that carries the tenant key is confined to a tenant. A schema
// table without it (any table in an app without groups:, a groups.shared
// catalog, a table the app simply keeps outside the tenant) has rows that
// carry no tenant, and rowScopeClause lets readers in every tenant reach them
// (a global role, a record share, a membership row), so its event is never
// confined to the raising tenant. Such a table with no row-level scope at all
// (no user_id, not member-of/owner_or_role) is readable row-for-row by every
// reader of the table, so every reader gets the full event. The tenant root
// (groups.bootstrap org_table, whose row ids are the tenants) and framework
// pseudo-tables (presence, notifications) keep the scope as given.
func realtimeAudienceFor(policyView *App, table, groupID string, userID int64) realtimeAudience {
	a := realtimeAudience{tenant: groupID, owner: userID}
	if groupID == "0" {
		a.tenant = ""
	}
	a.ownerOnly = a.tenant == "" && userID > 0
	if policyView == nil || table == "" {
		return a
	}
	hasUID := hasColumn(policyView, table, "user_id")
	grouped := policyView.Group != nil && policyView.Group.Key != "" && hasColumn(policyView, table, policyView.Group.Key)
	untenanted := !grouped && realtimeSchemaTable(policyView, table) && !tenantRootTable(policyView, table)
	if untenanted {
		a.tenant = ""
	}
	mode := policyView.Access.ModeFor(table, OpRead, hasUID, grouped)
	if mode == "anon" || mode == "everyone" {
		if untenanted {
			a.ownerOnly = false
		}
		return a
	}
	rowScoped := false
	switch {
	case strings.HasPrefix(mode, "member-of:"), strings.HasPrefix(mode, "owner_or_role:"), explicitSelfFor(policyView, table, OpRead):
		rowScoped = true
	case grouped:
		rowScoped = a.tenant == ""
	case hasUID:
		rowScoped = true
	case untenanted:
		// Every reader of the table reads every row.
		a.ownerOnly = false
	}
	if rowScoped {
		a.ownerOnly = true
		if a.owner <= 0 {
			a.owner = realtimeNoOwner
		}
	}
	return a
}

// realtimeSchemaTable reports an app schema table, as opposed to a framework
// table or a realtime pseudo-table (presence, notifications) whose events are
// scoped by their own rules.
func realtimeSchemaTable(app *App, table string) bool {
	folded := sqliteIdentifierFold(table)
	if strings.HasPrefix(folded, "_benmore_") || strings.HasPrefix(folded, "sqlite_") {
		return false
	}
	for _, t := range app.Tables {
		if sqliteIdentifierFold(t.Name) == folded {
			return true
		}
	}
	return false
}

// classify reports whether a client receives nothing (skip) or the full event
// (full; otherwise the generic refresh).
func (a realtimeAudience) classify(isAdmin bool, groupID string, userID int64) (skip, full bool) {
	if a.tenant != "" && !isAdmin && groupID != a.tenant {
		return true, false
	}
	return false, !a.ownerOnly || isAdmin || userID == a.owner
}

const realtimeSSEGenericRefresh = `{"table":"","action":"refresh"}`

var realtimeWSGenericRefresh, _ = json.Marshal(wsServerMsg{Type: "change", Action: "refresh"})

// deliverRealtimeChange fans one change out to this process's SSE and
// WebSocket clients of app. It never holds a hub lock while authorizing.
func deliverRealtimeChange(app *App, change realtimeChange) {
	if change.table == "" {
		deliverRealtimeRefresh(app)
		return
	}
	if change.table == sessionStateTable {
		deliverSessionChanged(app, change.userID, change.at)
		return
	}
	policyView := realtimePolicySnapshot(app)
	if sessionStateWrite(policyView, change.table) {
		defer deliverSessionChanged(app, 0, change.at)
	}
	audience := realtimeAudienceFor(policyView, change.table, change.groupID, change.userID)

	sseMsg := fmt.Sprintf(`{"table":"%s","action":"%s"}`, change.table, change.action)
	sseHub.mu.RLock()
	sseTargets := make([]*sseClient, 0, len(sseHub.clients))
	for c := range sseHub.clients {
		if realtimeSameApp(app, c.principal.app) {
			sseTargets = append(sseTargets, c)
		}
	}
	sseHub.mu.RUnlock()
	for _, c := range sseTargets {
		skip, full := audience.classify(c.isAdmin, c.groupID, c.userID)
		if skip || !c.principal.canReadWithPolicy(policyView, change.table, change.userID) {
			continue
		}
		msg := realtimeSSEGenericRefresh
		if full {
			msg = sseMsg
		}
		select {
		case c.ch <- msg:
		default: // drop if the client is slow
		}
	}

	wsMsg, _ := json.Marshal(wsServerMsg{Type: "change", Table: change.table, Action: change.action})
	wsHub.mu.RLock()
	wsTargets := make([]*wsClient, 0, len(wsHub.clients))
	for c := range wsHub.clients {
		if realtimeSameApp(app, c.principal.app) {
			wsTargets = append(wsTargets, c)
		}
	}
	wsHub.mu.RUnlock()
	for _, c := range wsTargets {
		skip, full := audience.classify(c.isAdmin, c.groupID, c.userID)
		if skip || (full && !wsClientSubscribed(c, change.table)) ||
			!c.principal.canReadWithPolicy(policyView, change.table, change.userID) {
			continue
		}
		msg := realtimeWSGenericRefresh
		if full {
			msg = wsMsg
		}
		select {
		case c.send <- msg:
		default:
		}
	}
}

// deliverRealtimeRefresh sends the generic refresh to every live stream of
// app. A table-less change (an opaque SQL write, an import, a reset) names no
// table or row, so it is the generic refresh itself: no table read gate
// applies (canRead("") matches no table and would reach no one), only a
// current credential.
func deliverRealtimeRefresh(app *App) {
	sseHub.mu.RLock()
	sseTargets := make([]*sseClient, 0, len(sseHub.clients))
	for c := range sseHub.clients {
		if realtimeSameApp(app, c.principal.app) {
			sseTargets = append(sseTargets, c)
		}
	}
	sseHub.mu.RUnlock()
	for _, c := range sseTargets {
		if _, valid := c.principal.current(); !valid {
			continue
		}
		select {
		case c.ch <- realtimeSSEGenericRefresh:
		default:
		}
	}
	wsHub.mu.RLock()
	wsTargets := make([]*wsClient, 0, len(wsHub.clients))
	for c := range wsHub.clients {
		if realtimeSameApp(app, c.principal.app) {
			wsTargets = append(wsTargets, c)
		}
	}
	wsHub.mu.RUnlock()
	for _, c := range wsTargets {
		if _, valid := c.principal.current(); !valid {
			continue
		}
		select {
		case c.send <- realtimeWSGenericRefresh:
		default:
		}
	}
}
