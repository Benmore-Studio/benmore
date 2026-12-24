//go:build !cli

package main

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// openStreams opens an event stream and a socket for the browser holding sid
// and returns a function that lists the frames they got since the last call.
func (f *servedTenants) openStreams(sid string) func() []string {
	f.t.Helper()
	r := httptest.NewRequest("GET", "https://"+testRP+"/sse/events", nil)
	r.Header.Set("Authorization", "Bearer "+sid)
	p := realtimePrincipal{app: f.app, request: r}
	if p.admit(httptest.NewRecorder()) == nil {
		f.t.Fatal("the stream was refused")
	}
	s := p.session
	sse := &sseClient{principal: p.withCache(), ch: make(chan string, 20), userID: s.UserID, groupID: s.EffectiveGroupID(), isAdmin: s.IsAdminBypass()}
	ws := &wsClient{principal: p.withCache(), send: make(chan []byte, 20), done: make(chan struct{}), userID: s.UserID, groupID: s.EffectiveGroupID(), isAdmin: s.IsAdminBypass()}
	sseHub.mu.Lock()
	sseHub.clients[sse] = true
	sseHub.mu.Unlock()
	wsHub.mu.Lock()
	wsHub.clients[ws] = true
	wsHub.mu.Unlock()
	f.t.Cleanup(func() {
		sseHub.mu.Lock()
		delete(sseHub.clients, sse)
		sseHub.mu.Unlock()
		wsHub.mu.Lock()
		delete(wsHub.clients, ws)
		wsHub.mu.Unlock()
	})
	return func() []string {
		realtimeFlush()
		var got []string
		for {
			select {
			case m := <-sse.ch:
				got = append(got, m)
			case m := <-ws.send:
				got = append(got, string(m))
			default:
				return got
			}
		}
	}
}

func sessionChangedFrames(frames []string) int {
	n := 0
	for _, m := range frames {
		if m == "session_changed|{}" || m == `{"type":"session_changed"}` {
			n++
		} else if strings.Contains(m, "session") || strings.Contains(m, "_benmore_") {
			return -1 // a frame that says more than it may
		}
	}
	return n
}

// Every way an account's standing changes tells the open pages of that
// account, once, and nobody else's.
func TestSessionChangedReachesTheAccountsOwnStreamsOnly(t *testing.T) {
	const flowSQL = `
on:
  request: { method: POST, path: /api/run-%NAME%, auth: required, role: admin, transaction: true }
jobs:
  run:
    steps:
      - run: sql
        with: { query: "%SQL%" }
      - run: respond
        with: { status: 200, json: { ok: true } }
`
	flow := func(name, sql string) string {
		return strings.NewReplacer("%NAME%", name, "%SQL%", sql).Replace(flowSQL)
	}
	f := newServedTenants(t, "", map[string]string{
		"join":       flow("join", "UPDATE org_members SET member_role = 'lead' WHERE org_id = 'acme' AND user_id = (SELECT id FROM _benmore_users WHERE username = 'member')"),
		"promote":    flow("promote", "UPDATE _benmore_users SET role = 'support' WHERE username = 'member'"),
		"rename":     flow("rename", "UPDATE _benmore_users SET first_name = 'M' WHERE username = 'member'"),
		"deactivate": flow("deactivate", "UPDATE _benmore_users SET deactivated_at = datetime('now') WHERE username = 'member'"),
	})
	root := f.session("root", "", 0)
	memberID := strconv.FormatInt(f.users["member"], 10)
	membership := f.text("SELECT id FROM org_members WHERE org_id = 'acme' AND user_id = ?", f.users["member"])
	for _, tc := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"a flow changes the membership role", "POST", "/api/run-join", `{}`, 2},
		{"a role grant", "POST", "/api/_auth/users/" + memberID + "/roles", `{"role":"reviewer"}`, 2},
		{"the grant is taken back", "DELETE", "/api/_auth/users/" + memberID + "/roles/reviewer", ``, 2},
		{"a flow changes the account's role", "POST", "/api/run-promote", `{}`, 2},
		{"a write that changes nothing the session may do", "POST", "/api/run-rename", `{}`, 0},
		{"the membership is switched off", "PATCH", "/api/org_members/" + membership, `{"active":false}`, 2},
		{"the account is deactivated", "POST", "/api/run-deactivate", `{}`, 2},
	} {
		if tc.name == "the account is deactivated" {
			f.exec("UPDATE org_members SET active = 1")
		}
		own, other := f.openStreams(f.session("member", "acme", 0)), f.openStreams(f.session("lead", "acme", 0))
		if w := f.send(root, tc.method, tc.path, tc.body); w.Code/100 != 2 {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
		if got := own(); sessionChangedFrames(got) != tc.want {
			t.Errorf("%s: the account's streams got %q, want %d session_changed", tc.name, got, tc.want)
		}
		if got := other(); sessionChangedFrames(got) != 0 {
			t.Errorf("%s: another account's streams got %q", tc.name, got)
		}
		// The same write again is news to nobody.
		announceSessionState(f.app, 0)
		if got := own(); sessionChangedFrames(got) != 0 {
			t.Errorf("%s: told twice: %q", tc.name, got)
		}
	}
}

// The switch of one tab tells the streams of the others.
func TestSessionChangedAfterATenantSwitch(t *testing.T) {
	f := newServedTenants(t, "", nil)
	sid := f.session("member", "acme", 0)
	tab, elsewhere := f.openStreams(sid), f.openStreams(f.session("member", "acme", time.Hour))
	f.want(f.send(sid, "POST", "/api/_switch_group", `{"group_id":"bolt"}`), 200, "switch")
	if got := tab(); sessionChangedFrames(got) != 2 {
		t.Errorf("the session's own streams got %q", got)
	}
	if got := elsewhere(); sessionChangedFrames(got) != 0 {
		t.Errorf("the account's session in another browser did not change, yet got %q", got)
	}
}
