//go:build !cli

package main

import (
	"net/http"
	"testing"
)

// An inbox belongs to one account. Each write changes the caller's rows only,
// a stranger's row answers like a missing one, and nobody's stream hears it.
func checkInboxWrite(t *testing.T, method, path, unread, stored string) {
	t.Helper()
	f := newNoteMutationFixture(t)
	EnsureNotificationsTable(f.app.DB)
	RegisterNotificationRoutes(f.mux, f.app)
	for id, uid := range map[int]int64{1: f.uid, 2: f.uid, 3: f.peerID} {
		mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_notifications (id,user_id,title) VALUES (?,?,'fixture')", id, uid)
	}
	check := func(why, wantUnread, wantStored string) {
		t.Helper()
		if u, n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE user_id=? AND read=0", f.uid),
			gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE user_id=?", f.uid); u != wantUnread || n != wantStored {
			t.Fatalf("%s: %s unread of %s, want %s of %s", why, u, n, wantUnread, wantStored)
		}
		if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE id=3 AND user_id=? AND read=0", f.peerID) != "1" {
			t.Fatalf("%s changed another account's inbox", why)
		}
		f.silent(t, why)
	}
	operation := "UPDATE"
	if method == "DELETE" {
		operation = "DELETE"
	}
	f.exercise(t, method, path, "", `CREATE TRIGGER fail_write BEFORE `+operation+` ON _benmore_notifications
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, func(why string) { t.Helper(); check(why, "2", "2") })
	check("authorized write", unread, stored)
}

func TestNotificationReadContract(t *testing.T) {
	checkInboxWrite(t, "PATCH", "/api/_notifications/1/read", "1", "2")
}

func TestNotificationDeleteContract(t *testing.T) {
	checkInboxWrite(t, "DELETE", "/api/_notifications/1", "1", "1")
}

func TestNotificationReadAllContract(t *testing.T) {
	checkInboxWrite(t, "POST", "/api/_notifications/read-all", "0", "2")
}

func TestNotificationWritesHideOtherInboxes(t *testing.T) {
	f := newNoteMutationFixture(t)
	EnsureNotificationsTable(f.app.DB)
	RegisterNotificationRoutes(f.mux, f.app)
	mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_notifications (id,user_id,title) VALUES (3,?,'fixture')", f.peerID)
	for _, id := range []string{"3", "99"} {
		assertStatus(t, f.mux, "PATCH", "/api/_notifications/"+id+"/read", f.sid, nil, http.StatusNotFound)
		assertStatus(t, f.mux, "DELETE", "/api/_notifications/"+id, f.sid, nil, http.StatusNotFound)
	}
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_notifications WHERE read=0") != "1" {
		t.Fatal("another account's notification changed")
	}
	// An admin may clear anyone's notification, but not mark it read for them.
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='admin' WHERE id=?", f.uid)
	assertStatus(t, f.mux, "PATCH", "/api/_notifications/3/read", f.sid, nil, http.StatusNotFound)
	assertStatus(t, f.mux, "DELETE", "/api/_notifications/3", f.sid, nil, http.StatusOK)
}
