//go:build !cli

package main

import (
	"context"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// App directories, rather than basenames, distinguish deployed environments.
func realtimeAppID(dir string) string {
	if dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	return filepath.Clean(abs)
}

func realtimeSameApp(a, b *App) bool {
	if a == nil || b == nil {
		return false
	}
	if a == b || (a.DB != nil && a.DB == b.DB) {
		return true
	}
	return a.Dir != "" && b.Dir != "" && realtimeAppID(a.Dir) == realtimeAppID(b.Dir)
}

// realtimeAnonClientKey is the address an anonymous stream counts against for
// the per-address connection caps: the resolved client address, with an IPv6
// client keyed by its /64 (clientRateBucket) as the rate limits are. One
// subscriber is routinely handed a whole /64, and keying on the full address
// would give it a fresh allowance from every address in it, up to the hub's
// global cap, which every user's realtime shares.
func realtimeAnonClientKey(r *http.Request) string {
	return clientRateBucket(rateLimitClientHost(r))
}

// realtimePrincipalTTL bounds how long a connected stream trusts its last
// credential check. Fan-out reads the cached result, so one event costs no
// session lookups however many clients are connected. A revoked, expired,
// re-roled or tenant-switched session stops receiving events at most this long
// after the change; the connection itself is closed at the next heartbeat
// (25s SSE, 30s WebSocket), which always re-checks.
const realtimePrincipalTTL = 5 * time.Second

// realtimeRevalidations counts credential checks against the database; the
// fan-out benchmark reports it per broadcast.
var realtimeRevalidations atomic.Int64

// Keep the request credential, not just a connect-time admin flag. Revocation,
// expiry, role changes and tenant switches apply to established streams too.
type realtimePrincipal struct {
	app     *App
	request *http.Request
	session *Session
	// anonAdmitted reports whether the app still admits anonymous streams on
	// this transport. An anonymous principal stays valid only while it does:
	// a reload can turn features.ws_anonymous off, or add auth, under an
	// open stream. nil never re-checks (in-process callers).
	anonAdmitted func(*App) bool
	// resolvedAt is when admit began reading session.
	resolvedAt time.Time
	// cache holds the last revalidation. nil re-checks on every call (the
	// shape tests and in-process callers construct directly).
	cache *realtimePrincipalCache
}

type realtimePrincipalCache struct {
	mu      sync.Mutex
	checked time.Time // when the last check began: a later write is not in it
	session *Session
	valid   bool
	// reported is the session standing this stream was last told of
	// (sessionMoved, session_changed_event.go).
	reported string
}

// admit checks the credential and anonymous gate against one publication.
// Keep the owner on the principal so a later refresh sees the next publication.
// Only the handshake uses the returned view. A nil result has answered w.
func (p *realtimePrincipal) admit(w http.ResponseWriter) *App {
	view := realtimePolicySnapshot(p.app)
	if view == nil {
		http.Error(w, "realtime unavailable", http.StatusServiceUnavailable)
		return nil
	}
	// An SSE client can omit Accept. Even then, never let a request cache
	// retain one policy view per reload or answer a heartbeat from a hit.
	if requestSessionHolderFor(p.request) != nil {
		ctx := context.WithValue(p.request.Context(), requestSessionCacheKey{}, (*requestSessionHolder)(nil))
		p.request = p.request.WithContext(ctx)
	}
	p.resolvedAt = time.Now()
	if view.DB != nil {
		p.session = getSession(view, p.request)
	}
	if p.session == nil && (p.anonAdmitted == nil || !p.anonAdmitted(view)) {
		if view.DB == nil || !accountHoldRefusal(w, p.request, view) {
			http.Error(w, "authentication required", http.StatusUnauthorized)
		}
		return nil
	}
	return view
}

// withCache returns p with a revalidation cache seeded from the session the
// handler just resolved, so a fresh connection costs no extra lookup.
func (p realtimePrincipal) withCache() realtimePrincipal {
	checked := p.resolvedAt
	if checked.IsZero() {
		checked = time.Now()
	}
	p.cache = &realtimePrincipalCache{checked: checked, session: p.session, valid: true, reported: sessionStanding(p.session)}
	return p
}

// recheck reads the credential again. The caller holds c.mu.
func (c *realtimePrincipalCache) recheck(p realtimePrincipal) {
	c.checked = time.Now()
	c.session, c.valid = p.revalidate()
}

// current returns the principal's live session, re-checking the credential at
// most once per realtimePrincipalTTL.
func (p realtimePrincipal) current() (*Session, bool) {
	c := p.cache
	if c == nil {
		return p.revalidate()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.checked) < realtimePrincipalTTL {
		return c.session, c.valid
	}
	c.recheck(p)
	return c.session, c.valid
}

// refresh re-checks the credential now, regardless of the cache. Heartbeats
// use it so a revoked connection is closed on schedule.
func (p realtimePrincipal) refresh() (*Session, bool) {
	c := p.cache
	if c == nil {
		return p.revalidate()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recheck(p)
	return c.session, c.valid
}

func (p realtimePrincipal) revalidate() (*Session, bool) {
	if p.request == nil {
		return p.session, true
	} // in-process synthetic clients
	realtimeRevalidations.Add(1)
	// Reload replaces Design and Group under app.mu. Resolve the live
	// database credential against one complete published generation.
	view := realtimePolicySnapshot(p.app)
	if view == nil {
		return nil, false
	}
	var current *Session
	if view.DB != nil {
		current = getSession(view, p.request)
	}
	if p.session == nil {
		return nil, current == nil && (p.anonAdmitted == nil || p.anonAdmitted(view))
	}
	if current == nil || current.UserID != p.session.UserID ||
		current.EffectiveGroupID() != p.session.EffectiveGroupID() ||
		current.IsAdminBypass() != p.session.IsAdminBypass() {
		return nil, false
	}
	return current, true
}

func (p realtimePrincipal) canRead(table string, userID int64) bool {
	return p.canReadWithPolicy(realtimePolicySnapshot(p.app), table, userID)
}

// canReadWithPolicy authorizes against the immutable policy generation captured
// for one fan-out. Credential refresh reads the latest published policy and
// checks revocation, expiry, role and tenant against the live database.
func (p realtimePrincipal) canReadWithPolicy(policyView *App, table string, userID int64) bool {
	session, valid := p.current()
	if !valid || p.app == nil || policyView == nil {
		return false
	}
	if table == notificationsTable {
		return session != nil && session.UserID == userID && notificationScopeError(session, "read") == nil
	}
	// Presence events name no slug or user; any signed-in stream may hear
	// them (presence itself requires sign-in).
	if table == presenceTable {
		return session != nil
	}
	return SessionCanAccessTable(policyView, table, OpRead, session) &&
		(session == nil || checkScope(session, table, "read") == nil)
}
