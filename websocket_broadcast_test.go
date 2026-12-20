package main

import (
	"encoding/json"
	"testing"
)

// TestBroadcastToRoom_CrossUserSoloAuth pins that two solo-authenticated
// users (no `groups:` config) who join the same room reach each other:
// scopedRoomID() gives every solo-auth user of an app the same key for a
// room, so the key of Alice's broadcast is one Bob's rooms map holds. A
// key that carried the user id would never match, and the message would
// be dropped without an error.
func TestBroadcastToRoom_CrossUserSoloAuth(t *testing.T) {
	resetWSHub(t)

	// Two solo-auth users, no group scoping.
	alice := newWSTestClient("chatapp", 1, "")
	bob := newWSTestClient("chatapp", 2, "")
	registerWSClient(alice)
	registerWSClient(bob)
	defer unregisterWSClient(alice)
	defer unregisterWSClient(bob)

	// Both join the same logical room, each stored under the key
	// scopedRoomID gives that client.
	wsJoinAs(alice, "huddle")
	wsJoinAs(bob, "huddle")

	// Alice broadcasts - pass the RAW room name, same as the WS
	// read loop does.
	broadcastToRoom(alice, "huddle", "message", json.RawMessage(`{"hello":"world"}`))

	// Bob must receive.
	if !wsReceivedAny(bob) {
		t.Fatal("Bob never received Alice's broadcast")
	}
	// Alice must NOT receive her own echo.
	if wsReceivedAny(alice) {
		t.Fatal("Alice received her own broadcast - echo-skip logic broken")
	}
}

// TestBroadcastToRoom_CrossTenantStillIsolated pins the security
// invariant the scoping is there to protect: two clients in DIFFERENT
// groups must NOT see each other's broadcasts, even if they pick the
// same room name. Sender Alice's (group A) scope makes her broadcast
// look for matches against "gA:secrets" in everyone - Bob (in group B)
// has "gB:secrets" in his rooms map, not "gA:secrets", so it naturally
// mismatches.
func TestBroadcastToRoom_CrossTenantStillIsolated(t *testing.T) {
	resetWSHub(t)

	alice := newWSTestClient("multitenant", 1, "groupA")
	bob := newWSTestClient("multitenant", 2, "groupB")
	registerWSClient(alice)
	registerWSClient(bob)
	defer unregisterWSClient(alice)
	defer unregisterWSClient(bob)

	wsJoinAs(alice, "secrets")
	wsJoinAs(bob, "secrets")

	broadcastToRoom(alice, "secrets", "message", json.RawMessage(`{"tenant":"leak"}`))

	if wsReceivedAny(bob) {
		t.Fatal("cross-tenant leak: groupB client received groupA client's broadcast")
	}
}

// TestBroadcastToRoom_CrossAppIsolated pins the OTHER load-bearing
// security invariant of the scoping. In `benmore host` mode the wsHub
// is process-global - every connected client from every hosted app
// lands in the same map. Without an app-ID prefix in scopedRoomID,
// "lobby" in app A would deliver to clients of app B who also joined
// "lobby". Every scope key is prefixed with the connecting client's
// app name, so app A's "appA|app:lobby" and app B's "appB|app:lobby"
// use different namespaces and never match.
func TestBroadcastToRoom_CrossAppIsolated(t *testing.T) {
	resetWSHub(t)

	// Two solo-auth users with the same userID, in DIFFERENT apps.
	// With no app prefix in the scope they would share the room key
	// and leak.
	appAUser := newWSTestClient("appA", 1, "")
	appBUser := newWSTestClient("appB", 1, "")
	registerWSClient(appAUser)
	registerWSClient(appBUser)
	defer unregisterWSClient(appAUser)
	defer unregisterWSClient(appBUser)

	wsJoinAs(appAUser, "lobby")
	wsJoinAs(appBUser, "lobby")

	broadcastToRoom(appAUser, "lobby", "message", json.RawMessage(`{"app":"A"}`))

	if wsReceivedAny(appBUser) {
		t.Fatal("cross-app leak: appB client received appA broadcast (host-mode isolation broken)")
	}
}

// ===== helpers =====

func resetWSHub(t *testing.T) {
	t.Helper()
	wsHub.mu.Lock()
	wsHub.clients = make(map[*wsClient]bool)
	wsHub.mu.Unlock()
}

func newWSTestClient(appID string, userID int64, groupID string) *wsClient {
	return &wsClient{
		send:          make(chan []byte, 8),
		appID:         appID,
		userID:        userID,
		groupID:       groupID,
		isAdmin:       false,
		subscriptions: make(map[string]bool),
		rooms:         make(map[string]bool),
	}
}

func registerWSClient(c *wsClient) {
	wsHub.mu.Lock()
	wsHub.clients[c] = true
	wsHub.mu.Unlock()
}

func unregisterWSClient(c *wsClient) {
	wsHub.mu.Lock()
	delete(wsHub.clients, c)
	wsHub.mu.Unlock()
}

func wsJoinAs(c *wsClient, rawRoom string) {
	scoped := scopedRoomID(c, rawRoom)
	c.subMu.Lock()
	c.rooms[scoped] = true
	c.subMu.Unlock()
}

func wsReceivedAny(c *wsClient) bool {
	realtimeFlush() // table events are delivered by the per-app dispatcher
	select {
	case <-c.send:
		return true
	default:
		return false
	}
}
