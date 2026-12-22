//go:build !cli

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// newAuthorityFixture is the console fixture with the routes that change who
// may act as whom. The writer is an admin who knows their password, and a
// second admin keeps the last-admin guard out of the way.
func newAuthorityFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	f := newConsoleFixture(t)
	hash, err := bcrypt.GenerateFromPassword([]byte(fixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET password_hash=?", string(hash))
	mustExec(t, f.app.DB, "INSERT INTO _benmore_users (username,email,role,verified) VALUES ('second','second@example.com','admin',1)")
	if err := EnsureUserRolesTable(f.app.DB); err != nil {
		t.Fatal(err)
	}
	f.app.Paths = DiscoverAuthPaths(nil)
	RegisterRoleRoutes(f.mux, f.app)
	RegisterAuthRoutes(f.mux, f.app)
	RegisterAdminRoutes(f.mux, f.app)
	return f
}

const supportSessions = "SELECT count(*) FROM _benmore_sessions WHERE is_impersonation=1"

func (f *noteMutationFixture) peerRole(t *testing.T) string {
	t.Helper()
	return gateScalar(t, f.app, "SELECT role FROM _benmore_users WHERE id=?", f.peerID)
}

func TestRoleGrantContract(t *testing.T) {
	f := newAuthorityFixture(t)
	path := fmt.Sprintf("/api/_auth/users/%d/roles", f.peerID)
	none := func(why string) {
		t.Helper()
		if countRows(t, f.app, "_benmore_user_roles") != 0 || len(bulkAuditRows(t, f.app, "_benmore_user_roles")) != 0 {
			t.Fatalf("%s stored a grant or an audit row", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "POST", path, f.peerSID, map[string]any{"role": "admin"}, http.StatusForbidden)
	none("ordinary user")
	f.exerciseRefusing(t, "full-access session", "POST", path, `{"role":"editor","group_id":""}`, failNoteAudit, none)
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_user_roles WHERE user_id=? AND role='editor' AND group_id IS NULL AND granted_by=?", f.peerID, f.uid) != "1" {
		t.Fatal("expected one grant made by the admin")
	}
	f.recorded(t, "role_granted", "_benmore_user_roles", fmt.Sprint(f.peerID))
	f.silent(t, "granted")
}

// The global grant and a tenant's grant of the same role are different rows,
// and the audit row says which one changed.
func TestRoleExpiryContract(t *testing.T) { checkGrantChange(t, "PATCH", "role_expiry_updated") }

func TestRoleRevokeContract(t *testing.T) { checkGrantChange(t, "DELETE", "role_revoked") }

func checkGrantChange(t *testing.T, method, action string) {
	t.Helper()
	f := newAuthorityFixture(t)
	mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_user_roles (user_id,role,group_id) VALUES (?,'editor',NULL),(?,'editor','7')", f.peerID, f.peerID)
	path := fmt.Sprintf("/api/_auth/users/%d/roles/editor?group_id=7", f.peerID)
	const body = `{"expires_at":"2999-01-01T00:00:00Z"}`
	const untouched = "SELECT count(*) FROM _benmore_user_roles WHERE expires_at IS NULL AND IFNULL(group_id,'')=?"
	kept := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, untouched, "7") != "1" || gateScalar(t, f.app, untouched, "") != "1" || len(bulkAuditRows(t, f.app, "_benmore_user_roles")) != 0 {
			t.Fatalf("%s changed a grant or wrote an audit row", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, method, path, f.peerSID, map[string]any{}, http.StatusForbidden)
	kept("ordinary user")
	f.exerciseRefusing(t, "full-access session", method, path, body, failNoteAudit, kept)
	if gateScalar(t, f.app, untouched, "7") != "0" || gateScalar(t, f.app, untouched, "") != "1" {
		t.Fatal("expected only the tenant's grant to change")
	}
	f.recorded(t, action, "_benmore_user_roles", fmt.Sprint(f.peerID))
	if got := gateScalar(t, f.app, "SELECT json_extract(new_values,'$.group_id') FROM _benmore_audit_log WHERE action=?", action); got != "7" {
		t.Fatalf("the audit row names tenant %q, want 7", got)
	}
	f.silent(t, action)
}

func (f *noteMutationFixture) setRole(sid, bearer, csrf, role string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/_admin/set-role", strings.NewReader(url.Values{"user_id": {fmt.Sprint(f.peerID)}, "role": {role}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-CSRF-Token", csrf)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	} else {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// The panel answers in HTML, so its refusals are checked here by status.
func TestAdminSetRoleContract(t *testing.T) {
	f := newAuthorityFixture(t)
	csrf := authMintCSRFToken(f.sid)
	refused := func(why string, w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want || strings.Contains(w.Body.String(), "fixture storage detail") {
			t.Fatalf("%s: want %d without internal detail, got %d %s", why, want, w.Code, w.Body.String())
		}
		if f.peerRole(t) != "user" || gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='role_changed'") != "0" {
			t.Fatalf("%s changed the role or wrote an audit row", why)
		}
		f.silent(t, why)
	}
	refused("ordinary user", f.setRole(f.peerSID, "", authMintCSRFToken(f.peerSID), "admin"), http.StatusForbidden)
	refused("missing CSRF token", f.setRole(f.sid, "", "", "admin"), http.StatusForbidden)
	refused("scoped token", f.setRole("", f.readOnly, "", "admin"), http.StatusForbidden)
	refused("empty role", f.setRole(f.sid, "", csrf, " "), http.StatusBadRequest)
	for _, trigger := range []string{failNoteAudit, `CREATE TRIGGER fail_write BEFORE UPDATE OF role ON _benmore_users
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`} {
		mustExec(t, f.app.DB, trigger)
		refused("storage failure", f.setRole(f.sid, "", csrf, "editor"), http.StatusInternalServerError)
		mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	}
	if w := f.setRole(f.sid, "", csrf, "Editor"); w.Code != http.StatusSeeOther || f.peerRole(t) != "editor" {
		t.Fatalf("authorized change: %d, role %s", w.Code, f.peerRole(t))
	}
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='role_changed' AND user_id=? AND row_id=?", f.uid, f.peerID) != "1" {
		t.Fatal("expected one audit row by the admin")
	}
	f.silent(t, "role changed")
}

func TestImpersonateContract(t *testing.T) {
	f := newAuthorityFixture(t)
	body := fmt.Sprintf(`{"user_id":%d,"password":%q}`, f.peerID, fixturePassword)
	none := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, supportSessions) != "0" || gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='impersonate'") != "0" {
			t.Fatalf("%s started a support session or wrote an audit row", why)
		}
		f.silent(t, why)
	}
	assertStatus(t, f.mux, "POST", "/api/_auth/impersonate", f.peerSID, map[string]any{"user_id": f.uid, "password": fixturePassword}, http.StatusForbidden)
	none("ordinary user")
	f.exerciseRefusing(t, "full-access session", "POST", "/api/_auth/impersonate", body, failNoteAudit, none)
	if gateScalar(t, f.app, supportSessions+" AND user_id=? AND impersonator_user_id=?", f.peerID, f.uid) != "1" ||
		gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='impersonate' AND user_id=? AND row_id=?", f.uid, f.peerID) != "1" {
		t.Fatal("expected one support session and one audit row, both naming the admin")
	}
	f.silent(t, "impersonated")
}

// endingBody ends the caller's authority while the server is still waiting
// for the request body, which a client may take seconds to send.
type endingBody struct {
	*strings.Reader
	end func()
}

func (b *endingBody) Read(p []byte) (int, error) {
	if b.end != nil {
		b.end()
		b.end = nil
	}
	return b.Reader.Read(p)
}

// Authority over other accounts counts when the change is stored. An admin
// demoted, or a stolen session ended, while its request is in flight must not
// leave a new admin or a support session behind.
func TestAuthorityChangesNeedALiveAdmin(t *testing.T) {
	endings := map[string]struct {
		sql  string
		want int
	}{
		"demoted":     {"UPDATE _benmore_users SET role='user' WHERE id=?", http.StatusForbidden},
		"deactivated": {"UPDATE _benmore_users SET deactivated_at='2026-01-01' WHERE id=?", http.StatusForbidden},
		"signed out":  {"DELETE FROM _benmore_sessions WHERE user_id=?", http.StatusUnauthorized},
	}
	for name, ending := range endings {
		for _, route := range []struct{ method, path, body, contentType string }{
			{"POST", "/api/_auth/users/%d/roles", `{"role":"admin"}`, "application/json"},
			{"PATCH", "/api/_auth/users/%d/roles/editor", `{"expires_at":""}`, "application/json"},
			{"POST", "/_admin/set-role", "user_id=%d&role=admin", "application/x-www-form-urlencoded"},
			{"POST", "/api/_auth/impersonate", `{"user_id":%d,"password":"` + fixturePassword + `"}`, "application/json"},
		} {
			t.Run(name+" "+route.method+" "+route.path, func(t *testing.T) {
				f := newAuthorityFixture(t)
				mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_user_roles (user_id,role,expires_at) VALUES (?,'editor','2999-01-01 00:00:00')", f.peerID)
				fill := func(s string) string {
					if strings.Contains(s, "%d") {
						return fmt.Sprintf(s, f.peerID)
					}
					return s
				}
				r := httptest.NewRequest(route.method, fill(route.path), &endingBody{strings.NewReader(fill(route.body)), func() {
					mustExecArgs(t, f.app.DB, ending.sql, f.uid)
				}})
				r.Header.Set("Content-Type", route.contentType)
				r.Header.Set("X-CSRF-Token", authMintCSRFToken(f.sid))
				r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: f.sid})
				w := httptest.NewRecorder()
				requestSessionCacheMiddleware(f.mux).ServeHTTP(w, r)
				if w.Code != ending.want {
					t.Errorf("answered %d %s, want %d", w.Code, w.Body.String(), ending.want)
				}
				if f.peerRole(t) != "user" || gateScalar(t, f.app, supportSessions) != "0" ||
					gateScalar(t, f.app, "SELECT count(*) FROM _benmore_user_roles WHERE role='editor' AND expires_at IS NOT NULL") != "1" ||
					countRows(t, f.app, "_benmore_user_roles") != 1 {
					t.Error("the change was stored")
				}
			})
		}
	}
}

// checkSessionWrite sends one request that changes only the caller's session:
// without a CSRF token, with storage failing, and then normally.
func (f *noteMutationFixture) checkSessionWrite(t *testing.T, method, path, body, trigger string, unchanged func(string)) {
	t.Helper()
	if w := f.sendMutation(method, path, body, "", ""); w.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(w.Body.String()), "csrf") {
		t.Fatalf("%s %s without a CSRF token: %d %s", method, path, w.Code, w.Body.String())
	}
	unchanged("missing CSRF token")
	csrf := authMintCSRFToken(f.sid)
	mustExec(t, f.app.DB, trigger)
	if w := f.sendMutation(method, path, body, "", csrf); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "fixture storage detail") ||
		!strings.Contains(w.Body.String(), `"request_id"`) {
		t.Fatalf("%s %s with storage failing: %d %s", method, path, w.Code, w.Body.String())
	}
	unchanged("storage failure")
	mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
	if w := f.sendMutation(method, path, body, "", csrf); w.Code != http.StatusOK {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
	}
	f.silent(t, method+" "+path)
}

func newTenantAuthorityFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	f := newConsoleFixture(t)
	mustExec(t, f.app.DB, "CREATE TABLE members (id INTEGER PRIMARY KEY, org_id TEXT, user_id INTEGER)")
	mustExecArgs(t, f.app.DB, "INSERT INTO members (org_id,user_id) VALUES ('7',?),('8',?),('9',?)", f.peerID, f.peerID, f.uid)
	hash, err := bcrypt.GenerateFromPassword([]byte(fixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET password_hash=?", string(hash))
	if err := EnsureUserRolesTable(f.app.DB); err != nil {
		t.Fatal(err)
	}
	f.app.Group = &GroupConfig{Table: "members", Key: "org_id", UserField: "user_id"}
	f.app.Paths = DiscoverAuthPaths(nil)
	RegisterAuthRoutes(f.mux, f.app)
	return f
}

func (f *noteMutationFixture) sessionValue(t *testing.T, column string) string {
	t.Helper()
	return gateScalar(t, f.app, "SELECT COALESCE("+column+",'') FROM _benmore_sessions WHERE id=?", sessionStorageKey(f.sid))
}

func TestActAsContract(t *testing.T) {
	f := newTenantAuthorityFixture(t)
	acting := func(tenant string, audits string) func(string) {
		return func(why string) {
			t.Helper()
			if got := f.sessionValue(t, "acting_as_group"); got != tenant || gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action LIKE 'act_as%'") != audits {
				t.Fatalf("%s: acting as %q, want %q with %s audit rows", why, got, tenant, audits)
			}
		}
	}
	body := `{"group_id":"7","password":"` + fixturePassword + `"}`
	assertStatus(t, f.mux, "POST", "/api/_auth/act_as", f.peerSID, map[string]any{"group_id": "8", "password": fixturePassword}, http.StatusForbidden)
	assertStatus(t, f.mux, "POST", "/api/_auth/act_as", f.sid, map[string]any{"group_id": "7", "password": "wrong"}, http.StatusForbidden)
	acting("", "0")("refused")
	f.checkSessionWrite(t, "POST", "/api/_auth/act_as", body, failNoteAudit, acting("", "0"))
	acting("7", "1")("stepped in")
	f.checkSessionWrite(t, "DELETE", "/api/_auth/act_as", "", failNoteAudit, acting("7", "1"))
	acting("", "2")("stepped out")
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action LIKE 'act_as%' AND user_id=?", f.uid) != "2" {
		t.Fatal("both audit rows should name the admin")
	}
}

// A member moves between their own tenants and no further.
func TestSwitchGroupContract(t *testing.T) {
	f := newTenantAuthorityFixture(t)
	f.sid = f.peerSID
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_sessions SET group_id='7' WHERE id=?", sessionStorageKey(f.sid))
	in7 := func(why string) {
		t.Helper()
		if got := f.sessionValue(t, "group_id"); got != "7" {
			t.Fatalf("%s moved the session to tenant %q", why, got)
		}
	}
	assertStatus(t, f.mux, "POST", "/api/_switch_group", f.sid, map[string]any{"group_id": "9"}, http.StatusForbidden)
	in7("another tenant")
	f.checkSessionWrite(t, "POST", "/api/_switch_group", `{"group_id":"8"}`, `CREATE TRIGGER fail_write BEFORE UPDATE OF group_id ON _benmore_sessions
		BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END`, in7)
	if got := f.sessionValue(t, "group_id"); got != "8" {
		t.Fatalf("session is in tenant %q, want 8", got)
	}
}

// Ending a support session gives the admin back their own session, and only
// from the support session itself.
func TestEndImpersonationContract(t *testing.T) {
	f := newAuthorityFixture(t)
	f.app.SessionDuration = time.Hour
	w := f.sendMutation("POST", "/api/_auth/impersonate", fmt.Sprintf(`{"user_id":%d,"password":%q}`, f.peerID, fixturePassword), "", authMintCSRFToken(f.sid))
	if w.Code != http.StatusOK || len(w.Result().Cookies()) == 0 {
		t.Fatalf("fixture: %d %s", w.Code, w.Body.String())
	}
	assertStatus(t, f.mux, "POST", "/api/_auth/end-impersonation", f.peerSID, nil, http.StatusBadRequest)
	open := func(why string) {
		t.Helper()
		if gateScalar(t, f.app, supportSessions) != "1" || f.adminSessions(t) != "1" {
			t.Fatalf("%s ended the support session or lost the admin's", why)
		}
	}
	open("another session")
	support := *f
	for _, c := range w.Result().Cookies() {
		if c.Value != "" {
			support.sid = c.Value
		}
	}
	support.checkSessionWrite(t, "POST", "/api/_auth/end-impersonation", "", failNoteAudit, open)
	if gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='impersonate_end' AND user_id=? AND row_id=?", f.uid, f.peerID) != "1" {
		t.Fatal("the end of the support session is not recorded once, by the admin")
	}
	if gateScalar(t, f.app, supportSessions) != "0" || f.adminSessions(t) != "1" {
		t.Fatal("expected the support session gone and the admin's own restored")
	}
}

func (f *noteMutationFixture) adminSessions(t *testing.T) string {
	t.Helper()
	return gateScalar(t, f.app, "SELECT count(*) FROM _benmore_sessions WHERE user_id=? AND is_impersonation=0", f.uid)
}

func TestGroupBootstrapNeedsCSRFFromACookie(t *testing.T) {
	app, uid, cleanup := newBootstrapTestApp(t, "user_id")
	defer cleanup()
	sid := CreateSession(app.DB, uid, "founder@example.com", "", time.Hour)
	for _, tc := range []struct {
		csrf       string
		want, orgs int
	}{{"", http.StatusForbidden, 0}, {authMintCSRFToken(sid), http.StatusOK, 1}} {
		r := httptest.NewRequest("POST", "/api/_groups/create", strings.NewReader(`{"name":"Acme"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", tc.csrf)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		w := httptest.NewRecorder()
		handleGroupBootstrap(w, r, app)
		if w.Code != tc.want || countRows(t, app, "companies") != tc.orgs {
			t.Fatalf("token %q: %d %s with %d organizations", tc.csrf, w.Code, w.Body.String(), countRows(t, app, "companies"))
		}
	}
}
