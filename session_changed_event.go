//go:build !cli

package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// The session_changed event tells an open page that what its session may do is
// no longer what it was when the page asked: a role granted or taken away, a
// membership added, switched off or removed, another current tenant, an
// account deactivated.
//
// Who is told is decided from the streams, not from the write. Any write to
// the tables a session is made of (the groups: membership table, the accounts,
// the role grants), whatever made it, has each open stream resolve its own
// credential again and compare the answer with the one it last had
// (realtimePrincipal.sessionMoved); a stream whose answer differs gets the
// event. So the event reaches the account's own streams only, a write that
// changes nobody's session announces nothing, and no writer has to say whose
// session it changed. The event carries no data: the page reads its profile.

const sessionChangedEvent = "session_changed"

// sessionStateTable is the realtime pseudo-table of a change to the accounts,
// their role grants or a session's tenant. It is a routing name only: no
// client ever sees it.
const sessionStateTable = "_benmore_session_state"

// announceSessionState has the open streams of userID (0: of every account)
// check whether their session changed. Call it after COMMIT.
func announceSessionState(app *App, userID int64) {
	BroadcastScopedDirect(app, sessionStateTable, "refresh", "", userID)
}

// sessionStateWrite reports whether a committed write to table can change what
// some session may do.
func sessionStateWrite(policyView *App, table string) bool {
	folded := sqliteIdentifierFold(table)
	return folded == "_benmore_users" || folded == "_benmore_user_roles" ||
		(policyView != nil && policyView.Group != nil && policyView.Group.Table != "" && folded == sqliteIdentifierFold(policyView.Group.Table))
}

// sessionStanding is what a session may do, as one comparable value; "" is a
// credential that authenticates nobody.
func sessionStanding(s *Session) string {
	if s == nil {
		return ""
	}
	roles, permissions := slices.Clone(s.Roles), slices.Clone(s.Permissions)
	slices.Sort(roles)
	slices.Sort(permissions)
	return fmt.Sprintf("%d\x00%q\x00%q\x00%q\x00%q\x00%t", s.UserID, s.EffectiveGroupID(), s.Role, roles, permissions, s.IsAdminBypass())
}

// sessionMoved re-checks the credential, unless it was checked after since,
// and reports whether the session's standing differs from the one last
// reported to this stream.
func (p realtimePrincipal) sessionMoved(since time.Time) bool {
	c := p.cache
	if c == nil || p.session == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.checked.After(since) {
		c.recheck(p)
	}
	now := sessionStanding(c.session)
	if !c.valid {
		// Also a session that moved to another tenant or lost admin: this
		// stream ends at its next heartbeat and the client opens a new one.
		now = ""
	}
	moved := now != c.reported
	c.reported = now
	return moved
}

// deliverSessionChanged sends the event to the streams whose session changed
// since the write at since.
func deliverSessionChanged(app *App, userID int64, since time.Time) {
	sseHub.mu.RLock()
	sseTargets := make([]*sseClient, 0, len(sseHub.clients))
	for c := range sseHub.clients {
		if c.userID != 0 && (userID == 0 || c.userID == userID) && realtimeSameApp(app, c.principal.app) {
			sseTargets = append(sseTargets, c)
		}
	}
	sseHub.mu.RUnlock()
	for _, c := range sseTargets {
		if c.principal.sessionMoved(since) {
			select {
			case c.ch <- sessionChangedEvent + "|{}":
			default:
			}
		}
	}
	frame, _ := json.Marshal(wsServerMsg{Type: sessionChangedEvent})
	wsHub.mu.RLock()
	wsTargets := make([]*wsClient, 0, len(wsHub.clients))
	for c := range wsHub.clients {
		if c.userID != 0 && (userID == 0 || c.userID == userID) && realtimeSameApp(app, c.principal.app) {
			wsTargets = append(wsTargets, c)
		}
	}
	wsHub.mu.RUnlock()
	for _, c := range wsTargets {
		if c.principal.sessionMoved(since) {
			select {
			case c.send <- frame:
			default:
			}
		}
	}
}
