//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A sign-in opens the organization the person last switched into while their
// membership there is live, and the oldest one otherwise. Nothing else moves
// with the switch: a token keeps the oldest.
func TestSignInOpensTheLastSwitchedTenantWhileItsMembershipIsLive(t *testing.T) {
	f := newServedTenants(t, "", nil)
	signIn := func() (sid, tenant string) {
		t.Helper()
		w := f.send("", "POST", "/login", `{"email":"member@example.com","password":"`+fixturePassword+`"}`)
		f.want(w, 200, "sign-in")
		for _, c := range w.Result().Cookies() {
			if c.Name == sessionCookieNameFor(!f.app.DevMode) {
				sid = c.Value
			}
		}
		return sid, f.text("SELECT COALESCE(group_id, '') FROM _benmore_sessions WHERE id = ?", sessionStorageKey(sid))
	}
	expect := func(want, when string) string {
		t.Helper()
		sid, got := signIn()
		if got != want {
			t.Errorf("%s: signed in to %q, want %q", when, got, want)
		}
		return sid
	}
	sid := expect("acme", "before any switch")
	f.want(f.send(sid, "POST", "/api/_switch_group", `{"group_id":"bolt"}`), 200, "switch")
	expect("bolt", "after a switch")

	token := "bmr_" + generateToken(32)
	f.exec("INSERT INTO _benmore_api_tokens (user_id, name, token_hash, scopes) VALUES (?, 'script', ?, '*')", f.users["member"], hashToken(token))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if s := getSession(f.app, r); s == nil || s.GroupID != "acme" {
		t.Errorf("the switch moved an API token: %+v", s)
	}

	bolt := "org_id = 'bolt' AND user_id = ?"
	f.exec("UPDATE org_members SET active = 0 WHERE "+bolt, f.users["member"])
	expect("acme", "with the membership switched off")
	f.exec("UPDATE org_members SET active = 1 WHERE "+bolt, f.users["member"])
	expect("bolt", "with the membership on again")
	f.exec("DELETE FROM org_members WHERE "+bolt, f.users["member"])
	expect("acme", "removed")

	// Where a support session goes is the admin's doing, not the account's.
	f.exec("INSERT INTO org_members (org_id, user_id) VALUES ('cube', ?)", f.users["member"])
	support := createDelegatedSession(f.app.DB, f.users["member"], "member@example.com", "acme", time.Hour)
	f.want(f.send(support, "POST", "/api/_switch_group", `{"group_id":"cube"}`), 200, "the support session switches")
	expect("acme", "after somebody else's switch")

	// The preference is nobody else's to read, and not the panel's to write.
	if out := f.want(f.send(sid, "GET", "/api/_auth/profile", ""), 200, "profile"); out[lastSwitchedGroupColumn] != nil {
		t.Errorf("the profile answers %v", out[lastSwitchedGroupColumn])
	}
}

// A database from before the column signs in and switches as before.
func TestLastSwitchedTenantOnAnExistingDatabase(t *testing.T) {
	f := newServedTenants(t, "", nil)
	f.exec("ALTER TABLE _benmore_users DROP COLUMN " + lastSwitchedGroupColumn)
	if got := ResolveGroupID(f.app.DB, f.app.Group, "member@example.com"); got != "acme" {
		t.Errorf("without the column: %q", got)
	}
	if err := EnsureUsersTable(f.app.DB); err != nil {
		t.Fatal(err)
	}
	f.want(f.send(f.session("member", "acme", 0), "POST", "/api/_switch_group", `{"group_id":"bolt"}`), 200, "switch")
	if got := ResolveGroupID(f.app.DB, f.app.Group, "member@example.com"); got != "bolt" {
		t.Errorf("with the column: %q", got)
	}
}
