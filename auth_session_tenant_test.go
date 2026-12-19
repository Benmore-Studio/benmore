//go:build !cli

package main

import (
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A session's tenant changes only on the strength of reads that completed.
//
// resolveRequestSession re-validates the tenant stored on the session row and,
// for a session without one, resolves the account's oldest live membership.
// Safety: a read that failed (the request ended, the database was busy, any
// error) decides nothing - the request gets no session and the row is not
// written. Liveness: a member really removed from a tenant still loses it on
// their next request.

func sessionTenantRow(t *testing.T, app *App, token string) (group string) {
	t.Helper()
	key, ok := presentedSessionKey(token)
	if !ok {
		t.Fatal("no stored key")
	}
	if err := app.DB.QueryRow("SELECT COALESCE(group_id, '') FROM _benmore_sessions WHERE id = ?", key).Scan(&group); err != nil {
		t.Fatalf("session row: %v", err)
	}
	return group
}

func setSessionTenantRow(t *testing.T, app *App, token, group string) {
	t.Helper()
	key, _ := presentedSessionKey(token)
	mustExecArgs(t, app.DB, "UPDATE _benmore_sessions SET group_id = ? WHERE id = ?", group, key)
}

// sessionTenantApp is an app whose one user holds two live memberships and
// has switched into the newer one. tenant-old is the older row, the one lazy
// resolution picks.
func sessionTenantApp(t *testing.T) (*App, string, int64) {
	t.Helper()
	app, sid := readPoolTestApp(t)
	app.Design = &DesignConfig{Auth: map[string]string{}, SEO: map[string]string{}}
	app.Group = &GroupConfig{Table: "members", Key: "org_id", UserField: "user_id"}
	mustExec(t, app.DB, "CREATE TABLE members (id INTEGER PRIMARY KEY, org_id TEXT, user_id INTEGER)")
	var uid int64
	if err := app.DB.QueryRow("SELECT id FROM _benmore_users WHERE email = 'r@example.com'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	mustExecArgs(t, app.DB, "INSERT INTO members (org_id, user_id) VALUES ('tenant-old', ?), ('tenant-new', ?)", uid, uid)
	setSessionTenantRow(t, app, sid, "tenant-new")
	return app, sid, uid
}

// sessionTenantFaultApp is sessionTenantApp with a membership table whose
// reads can be made to fail at run time (not a cancellation, not a missing
// table): members is a view that raises "integer overflow" while
// members_fault.broken is 1. Nothing else in the app is affected, so the
// session row itself still reads.
func sessionTenantFaultApp(t *testing.T) (app *App, sid string, uid int64, fault func(on bool)) {
	t.Helper()
	app, sid = readPoolTestApp(t)
	app.Design = &DesignConfig{Auth: map[string]string{}, SEO: map[string]string{}}
	app.Group = &GroupConfig{Table: "members", Key: "org_id", UserField: "user_id"}
	mustExec(t, app.DB, "CREATE TABLE members_rows (id INTEGER PRIMARY KEY, org_id TEXT, user_id INTEGER)")
	mustExec(t, app.DB, "CREATE TABLE members_fault (broken INTEGER NOT NULL)")
	mustExec(t, app.DB, "INSERT INTO members_fault (broken) VALUES (0)")
	mustExec(t, app.DB, `CREATE VIEW members AS SELECT m.id, m.org_id, m.user_id FROM members_rows m
		WHERE (SELECT CASE WHEN broken = 1 THEN abs(-9223372036854775808) ELSE 0 END FROM members_fault) = 0`)
	if err := app.DB.QueryRow("SELECT id FROM _benmore_users WHERE email = 'r@example.com'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	mustExecArgs(t, app.DB, "INSERT INTO members_rows (org_id, user_id) VALUES ('tenant-old', ?), ('tenant-new', ?)", uid, uid)
	setSessionTenantRow(t, app, sid, "tenant-new")
	fault = func(on bool) {
		t.Helper()
		v := 0
		if on {
			v = 1
		}
		mustExecArgs(t, app.DB, "UPDATE members_fault SET broken = ?", v)
	}
	return app, sid, uid, fault
}

func sessionTenantRequest(sid string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	return r
}

// A request that ends during its session lookup leaves the session in the
// tenant it was in. The membership re-validation read runs under the
// request's context; a read the context cut short must not be taken as "not
// a member". That would clear the tenant and let the lazy resolution write
// the account's oldest membership to the row: a member of two tenants who
// had switched into the newer one would be moved back to the older one.
func TestSessionTenantSurvivesALookupCancelledMidway(t *testing.T) {
	app, sid, _ := sessionTenantApp(t)
	// auth.api_tokens: false makes the lookup read the session's login_at on
	// the MAIN pool before the tenant reads, which lets the test hold the
	// lookup exactly there and end the request while it waits.
	app.Design.Auth["api_tokens"] = "false"

	if s := resolveRequestSession(app, sessionTenantRequest(sid)); s == nil || s.GroupID != "tenant-new" {
		t.Fatalf("fixture: live request resolves %+v, want tenant-new", s)
	}
	if g := sessionTenantRow(t, app, sid); g != "tenant-new" {
		t.Fatalf("fixture: row tenant %q", g)
	}

	app.DB.SetMaxOpenConns(1)
	conn, err := app.DB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	waitedBefore := app.DB.Stats().WaitCount
	done := make(chan *Session, 1)
	go func() { done <- resolveRequestSession(app, sessionTenantRequest(sid).WithContext(ctx)) }()
	deadline := time.Now().Add(5 * time.Second)
	for app.DB.Stats().WaitCount == waitedBefore && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if app.DB.Stats().WaitCount == waitedBefore {
		t.Fatal("the lookup never reached the main-pool read")
	}
	cancel()     // the client goes away mid-lookup
	conn.Close() // and the main pool frees up
	select {
	case s := <-done:
		if s != nil {
			t.Fatalf("a lookup whose request ended resolved %+v", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lookup did not return")
	}
	app.DB.SetMaxOpenConns(10)

	got := sessionTenantRow(t, app, sid)
	next := resolveRequestSession(app, sessionTenantRequest(sid))
	if next == nil {
		t.Fatal("next request has no session")
	}
	if got != "tenant-new" || next.GroupID != "tenant-new" {
		t.Errorf("a request cancelled during its session lookup moved the session from tenant-new to %q (next request resolves %q); the membership in tenant-new is still live", got, next.GroupID)
	}
}

// The same property with no configuration and no fixed timing: 4000 requests
// that each end at a random moment in their first few hundred microseconds.
// None may change the row.
func TestSessionTenantSurvivesRequestsCancelledAtRandom(t *testing.T) {
	app, sid, _ := sessionTenantApp(t)
	const attempts = 4000
	moved, resolved := 0, 0
	for i := 0; i < attempts; i++ {
		// The client goes away (a cancellation, as net/http reports it).
		ctx, cancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(time.Duration(20+rand.IntN(400))*time.Microsecond, cancel)
		s := resolveRequestSession(app, sessionTenantRequest(sid).WithContext(ctx))
		timer.Stop()
		cancel()
		if s != nil {
			resolved++
			if s.GroupID != "tenant-new" {
				t.Fatalf("request %d resolved tenant %q", i, s.GroupID)
			}
		}
		if g := sessionTenantRow(t, app, sid); g != "tenant-new" {
			moved++
			setSessionTenantRow(t, app, sid, "tenant-new")
		}
	}
	t.Logf("%d of %d requests cancelled 20-420 microseconds in changed the session's tenant (%d resolved a session)", moved, attempts, resolved)
	if moved > 0 {
		t.Errorf("cancellation alone changed the session's tenant %d times in %d requests", moved, attempts)
	}
}

// A membership read that fails for any other reason decides nothing either:
// no session for that request, no write, and the tenant is intact once the
// database reads again.
func TestSessionTenantReadErrorDecidesNothing(t *testing.T) {
	app, sid, _, fault := sessionTenantFaultApp(t)
	if s := resolveRequestSession(app, sessionTenantRequest(sid)); s == nil || s.GroupID != "tenant-new" {
		t.Fatalf("fixture: %+v, want tenant-new", s)
	}

	t.Run("re-validation of a stored tenant", func(t *testing.T) {
		fault(true)
		if live, err := groupMembershipLive(app.DB, app.Group, &Session{UserID: 1}, "tenant-new"); err == nil || live {
			t.Fatalf("fixture: the membership read answered live=%v err=%v, want an error", live, err)
		}
		if s := resolveRequestSession(app, sessionTenantRequest(sid)); s != nil {
			t.Errorf("a request whose membership read failed got a session (tenant %q)", s.GroupID)
		}
		if g := sessionTenantRow(t, app, sid); g != "tenant-new" {
			t.Errorf("a failed membership read changed the session row's tenant to %q", g)
		}
		fault(false)
		s := resolveRequestSession(app, sessionTenantRequest(sid))
		if s == nil || s.GroupID != "tenant-new" || sessionTenantRow(t, app, sid) != "tenant-new" {
			t.Errorf("after the database reads again the session resolves %+v (row %q), want tenant-new", s, sessionTenantRow(t, app, sid))
		}
	})

	t.Run("lazy resolution of a session without a tenant", func(t *testing.T) {
		setSessionTenantRow(t, app, sid, "")
		fault(true)
		if s := resolveRequestSession(app, sessionTenantRequest(sid)); s != nil {
			t.Errorf("a request whose tenant could not be resolved got a session without one: %+v", s)
		}
		if g := sessionTenantRow(t, app, sid); g != "" {
			t.Errorf("a failed resolution wrote tenant %q", g)
		}
		fault(false)
		// A view has no rowid, so its memberships are ordered by tenant key.
		s := resolveRequestSession(app, sessionTenantRequest(sid))
		if s == nil || s.GroupID != "tenant-new" || sessionTenantRow(t, app, sid) != "tenant-new" {
			t.Errorf("lazy resolution after the fault: %+v (row %q), want tenant-new", s, sessionTenantRow(t, app, sid))
		}
	})
}

// "The database is locked" is an error from the membership reads, never
// "not a member" or "in no tenant".
func TestMembershipReadsReportALockedDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.db")
	open := func() *sql.DB {
		db, err := sql.Open("sqlite3", path+"?_busy_timeout=0&_journal_mode=DELETE")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { db.Close() })
		return db
	}
	writer, reader := open(), open()
	mustExec(t, writer, "CREATE TABLE members (id INTEGER PRIMARY KEY, org_id TEXT, user_id INTEGER)")
	mustExec(t, writer, "INSERT INTO members (org_id, user_id) VALUES ('tenant-a', 7)")
	group := &GroupConfig{Table: "members", Key: "org_id", UserField: "user_id"}
	member := &Session{UserID: 7}
	if live, err := groupMembershipLive(reader, group, member, "tenant-a"); err != nil || !live {
		t.Fatalf("fixture: live=%v err=%v", live, err)
	}
	if live, err := groupMembershipLive(reader, group, member, "tenant-b"); err != nil || live {
		t.Fatalf("a completed read that finds no row must answer (false, nil): live=%v err=%v", live, err)
	}

	conn, err := writer.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")

	live, err := groupMembershipLive(reader, group, member, "tenant-a")
	if err == nil || live {
		t.Errorf("membership check on a locked database: live=%v err=%v, want an error", live, err)
	}
	if err != nil && membershipSchemaAbsent(err) {
		t.Errorf("a locked database read as a missing table: %v", err)
	}
	if gid, err := resolveGroupIDChecked(reader, group, int64(7), ""); err == nil || gid != "" {
		t.Errorf("tenant resolution on a locked database: %q err=%v, want an error", gid, err)
	}
	// The sign-in form keeps answering "" (not resolved yet).
	if gid := resolveGroupIDFor(reader, group, int64(7), ""); gid != "" {
		t.Errorf("resolveGroupIDFor on a locked database = %q", gid)
	}
}

// A member really removed from the tenant they are in loses it on their next
// request: the session moves to their oldest remaining membership, or to no
// tenant, and the row says so.
func TestSessionTenantFollowsARealRemoval(t *testing.T) {
	app, sid, uid := sessionTenantApp(t)
	mustExecArgs(t, app.DB, "DELETE FROM members WHERE org_id = 'tenant-new' AND user_id = ?", uid)
	s := resolveRequestSession(app, sessionTenantRequest(sid))
	if s == nil || s.GroupID != "tenant-old" {
		t.Fatalf("after removal from tenant-new: %+v, want tenant-old", s)
	}
	if g := sessionTenantRow(t, app, sid); g != "tenant-old" {
		t.Errorf("row tenant after removal = %q, want tenant-old", g)
	}
	mustExecArgs(t, app.DB, "DELETE FROM members WHERE user_id = ?", uid)
	s = resolveRequestSession(app, sessionTenantRequest(sid))
	if s == nil || s.HasGroup() {
		t.Fatalf("after removal from every tenant: %+v, want a session without a tenant", s)
	}
	if g := sessionTenantRow(t, app, sid); g != "" {
		t.Errorf("row tenant after the last removal = %q, want none", g)
	}

	// A numeric tenant is stored as an integer (the column's affinity): the
	// write still finds the row it read.
	mustExecArgs(t, app.DB, "INSERT INTO members (org_id, user_id) VALUES ('7', ?)", uid)
	setSessionTenantRow(t, app, sid, "5")
	s = resolveRequestSession(app, sessionTenantRequest(sid))
	if s == nil || s.GroupID != "7" || sessionTenantRow(t, app, sid) != "7" {
		t.Errorf("numeric tenant: session %+v, row %q, want 7", s, sessionTenantRow(t, app, sid))
	}
}

// The resolution writes only over the value it read. A session without a
// tenant whose lazy resolution is under way when the user switches into
// another tenant keeps the switch: the write that predates it does not land.
func TestSessionTenantResolutionDoesNotOverwriteASwitch(t *testing.T) {
	app, sid, _ := sessionTenantApp(t)
	setSessionTenantRow(t, app, sid, "")

	// The lookup reads on the read pool and writes on the main pool: with the
	// main pool's only connection taken, it stops at its write.
	app.DB.SetMaxOpenConns(1)
	conn, err := app.DB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	waitedBefore := app.DB.Stats().WaitCount
	done := make(chan *Session, 1)
	go func() { done <- resolveRequestSession(app, sessionTenantRequest(sid)) }()
	deadline := time.Now().Add(5 * time.Second)
	for app.DB.Stats().WaitCount == waitedBefore && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if app.DB.Stats().WaitCount == waitedBefore {
		conn.Close()
		t.Fatal("the lookup never reached its write")
	}
	// The switch commits while the resolution's write waits.
	key, _ := presentedSessionKey(sid)
	if _, err := conn.ExecContext(context.Background(), "UPDATE _benmore_sessions SET group_id = 'tenant-new' WHERE id = ?", key); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("lookup did not return")
	}
	app.DB.SetMaxOpenConns(10)
	if g := sessionTenantRow(t, app, sid); g != "tenant-new" {
		t.Errorf("a resolution that began before the switch overwrote it: row tenant %q, want tenant-new", g)
	}
	if s := resolveRequestSession(app, sessionTenantRequest(sid)); s == nil || s.GroupID != "tenant-new" {
		t.Errorf("next request resolves %+v, want tenant-new", s)
	}
}

// A groups: block that names a table the schema does not have is a
// configuration answer for a session without a tenant (it keeps working, in
// no tenant), and no answer at all for a session that holds one:
// its tenant is neither confirmed nor cleared.
func TestSessionTenantWithAMissingMembershipTable(t *testing.T) {
	app, sid := readPoolTestApp(t)
	app.Design = &DesignConfig{Auth: map[string]string{}, SEO: map[string]string{}}
	app.Group = &GroupConfig{Table: "members", Key: "org_id", UserField: "user_id"}

	s := resolveRequestSession(app, sessionTenantRequest(sid))
	if s == nil || s.HasGroup() {
		t.Fatalf("a session without a tenant in an app whose membership table is missing: %+v, want a session in no tenant", s)
	}
	setSessionTenantRow(t, app, sid, "tenant-new")
	if s := resolveRequestSession(app, sessionTenantRequest(sid)); s != nil {
		t.Errorf("a stored tenant that cannot be checked was answered with a session: %+v", s)
	}
	if g := sessionTenantRow(t, app, sid); g != "tenant-new" {
		t.Errorf("a membership table that is missing cleared the stored tenant (row %q)", g)
	}
}

// POST /api/_switch_group with a membership read that failed is a server
// error, not "Not a member", and switches nothing. (The read fails here
// because the membership table is gone: the session itself, which holds no
// tenant, still resolves.)
func TestSwitchGroupReadErrorSwitchesNothing(t *testing.T) {
	app, sid, _ := sessionTenantApp(t)
	setSessionTenantRow(t, app, sid, "")
	switchTo := func(group string) int {
		form := url.Values{"group_id": {group}}
		r := httptest.NewRequest(http.MethodPost, "/api/_switch_group", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Authorization", "Bearer "+sid)
		w := httptest.NewRecorder()
		handleSwitchGroup(w, r, app)
		return w.Code
	}
	if code := switchTo("tenant-none"); code != http.StatusForbidden {
		t.Fatalf("fixture: a tenant the user is not in answers %d, want 403", code)
	}
	setSessionTenantRow(t, app, sid, "")
	mustExec(t, app.DB, "DROP TABLE members")
	if code := switchTo("tenant-new"); code < 500 {
		t.Errorf("switch whose membership read failed: %d, want a server error", code)
	}
	if g := sessionTenantRow(t, app, sid); g != "" {
		t.Errorf("a switch whose membership read failed wrote tenant %q", g)
	}
}

// A queued flow whose actor's membership cannot be read is retried, not
// failed for good as if the account had left the tenant.
func TestQueuedFlowActorMembershipReadErrorIsRetried(t *testing.T) {
	app, sid, _, fault := sessionTenantFaultApp(t)
	if err := EnsureUserRolesTable(app.DB); err != nil {
		t.Fatal(err)
	}
	session := resolveRequestSession(app, sessionTenantRequest(sid))
	if session == nil {
		t.Fatal("fixture: no session")
	}
	saved := roundTripFlowJobActor(t, session)
	data := func() map[string]any { return map[string]any{"user_group_id": "tenant-new"} }
	if _, err := flowJobActorLive(app, &Flow{}, saved, data()); err != nil {
		t.Fatalf("fixture: a live member's job is refused: %v", err)
	}

	fault(true)
	_, err := flowJobActorLive(app, &Flow{}, saved, data())
	var final jobNotRetryable
	var undecided jobActorUndecided
	if err == nil || errors.As(err, &final) || !errors.As(err, &undecided) {
		t.Errorf("a failed membership read: %v (not retryable: %v), want a retryable error", err, errors.As(err, &final))
	}

	// A real removal still ends the job at once.
	fault(false)
	mustExec(t, app.DB, "DELETE FROM members_rows")
	if _, err := flowJobActorLive(app, &Flow{}, saved, data()); err == nil || !errors.As(err, &final) {
		t.Errorf("a removed member's job: %v, want a not-retryable refusal", err)
	}
}
