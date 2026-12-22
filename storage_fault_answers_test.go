//go:build !cli

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Whether an account must enroll a second factor is read before a session is
// made. When it cannot be read, nobody is signed in.
func TestSignInStopsWhenTheEnrollmentRuleCannotBeRead(t *testing.T) {
	app, _ := auditApp(t)
	app.Paths = DiscoverAuthPaths(nil)
	EnsureLoginAttemptsTable(app.DB)
	EnsureMFAColumns(app.DB)
	EnsureUserRolesTable(app.DB)
	hash, _ := bcrypt.GenerateFromPassword([]byte(fixturePassword), bcrypt.MinCost)
	passwordChangeExec(t, app.DB, "INSERT INTO _benmore_users (username, email, password_hash, role, verified) VALUES ('ops', 'ops@example.com', ?, 'user', 1)", string(hash))
	passwordChangeExec(t, app.DB, "INSERT INTO _benmore_user_roles (user_id, role) SELECT id, 'manager' FROM _benmore_users WHERE username = 'ops'")
	app.Design = &DesignConfig{Auth: map[string]string{"require_mfa_for_roles": "manager"}}
	mustExec(t, app.DB, "ALTER TABLE _benmore_user_roles RENAME COLUMN role TO gone")

	form := url.Values{"email": {"ops@example.com"}, "password": {fixturePassword}, "_csrf": {authMintCSRFToken("")}}
	r := httptest.NewRequest(http.MethodPost, app.Paths.Login, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleLogin(w, r, app)
	r = httptest.NewRequest(http.MethodPost, "/api/_auth/token", strings.NewReader(`{"email":"ops@example.com","password":"`+fixturePassword+`"}`))
	r.Header.Set("Content-Type", "application/json")
	tw := httptest.NewRecorder()
	handleTokenAuth(tw, r, app)
	if tw.Code != http.StatusInternalServerError || strings.Contains(tw.Body.String(), "no such column") {
		t.Errorf("the token exchange answered %d %s", tw.Code, tw.Body.String())
	}
	if !strings.Contains(w.Header().Get("Location"), "Server+error") {
		t.Errorf("the sign-in form answered %d %q", w.Code, w.Header().Get("Location"))
	}
	var sessions int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_sessions s JOIN _benmore_users u ON u.id = s.user_id WHERE u.username = 'ops'").Scan(&sessions); err != nil || sessions != 0 {
		t.Errorf("%d sessions were made (%v)", sessions, err)
	}
}

// A password that could not be checked is not a wrong guess: five faults must
// not lock the person out.
func TestUncheckedPasswordDoesNotCountTowardTheLockout(t *testing.T) {
	app := recoveryHardeningApp(t)
	uid := recoveryUser(t, app, "audit@example.com", "Before!Password123", 1)
	mustExec(t, app.DB, "ALTER TABLE _benmore_users RENAME COLUMN password_hash TO gone")
	for range accountLockoutFailures {
		if proof, locked := currentPasswordProof(app, uid, "Before!Password123"); proof != "" || locked {
			t.Fatalf("proven=%v locked=%v", proof != "", locked)
		}
	}
	mustExec(t, app.DB, "ALTER TABLE _benmore_users RENAME COLUMN gone TO password_hash")
	if proof, locked := currentPasswordProof(app, uid, "Before!Password123"); proof == "" || locked {
		t.Fatalf("the right password after the faults: proven=%v locked=%v", proof != "", locked)
	}
}

// The role list of an account says so when it cannot be read, and is not
// invented for an account that does not exist.
func TestRoleAssignmentsAreReadOrRefused(t *testing.T) {
	app := authzApp(t)
	mux := http.NewServeMux()
	RegisterRoleRoutes(mux, app)
	admin := authzUser(t, app, "admin@example.com", "admin")
	target := authzUser(t, app, "target@example.com", "user")
	token := authzSession(t, app, admin, "admin@example.com")
	mustExecArgs(t, app.DB, "INSERT INTO _benmore_user_roles (user_id, role, granted_at) VALUES (?, 'editor', NULL)", target)
	get := func(id int64) (int, string) {
		r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("https://app.example.com/api/_auth/users/%d/roles", id), nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := get(target); code != http.StatusOK || !strings.Contains(body, `"editor"`) {
		t.Errorf("a grant without a date: %d %s", code, body)
	}
	if code, body := get(target + 100); code != http.StatusNotFound {
		t.Errorf("an account that does not exist: %d %s", code, body)
	}
	mustExec(t, app.DB, "ALTER TABLE _benmore_user_roles RENAME COLUMN granted_at TO gone")
	if code, body := get(target); code != http.StatusInternalServerError || strings.Contains(body, "no such column") {
		t.Errorf("unreadable grants: %d %s", code, body)
	}
}

// Connecting an assistant during a database fault: the person is asked to try
// again, not told that they belong to no workspace or that the link is bad.
func TestConnectorConsentReportsAStorageFault(t *testing.T) {
	const clients = "_benmore_oauth_clients"
	for name, fault := range map[string][2]string{
		"client":        {"ALTER TABLE " + clients + " RENAME TO gone", "ALTER TABLE gone RENAME TO " + clients},
		"account":       {"ALTER TABLE _benmore_users RENAME COLUMN created_at TO gone", "ALTER TABLE _benmore_users RENAME COLUMN gone TO created_at"},
		"saved consent": {"ALTER TABLE _benmore_mcp_authorizations RENAME TO gone", "ALTER TABLE gone RENAME TO _benmore_mcp_authorizations"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAppMCPOAuthHTTPFixture(t)
			auditExec(t, f.app.DB, "DELETE FROM members WHERE org_id='29'")
			open := func() *httptest.ResponseRecorder {
				return f.request(t, http.MethodGet, "/oauth/authorize?"+f.values.Encode(), nil, "", "")
			}
			auditExec(t, f.app.DB, fault[0])
			w := open()
			auditExec(t, f.app.DB, fault[1])
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Try again in a moment") || strings.Contains(w.Body.String(), "no such") {
				t.Errorf("the page answered %d %.300s", w.Code, w.Body.String())
			}
			page := open()
			if page.Code != http.StatusOK {
				t.Fatalf("after the fault: %d", page.Code)
			}
			form := appMCPOAuthHTTPHidden(t, page.Body.String())
			form.Set("decision", "approve")
			auditExec(t, f.app.DB, fault[0])
			w = f.request(t, http.MethodPost, "/oauth/authorize", form, appMCPOAuthHTTPOrigin, "")
			auditExec(t, f.app.DB, fault[1])
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("the decision answered %d %.300s", w.Code, w.Body.String())
			}
			// The consent was not spent: the same form works.
			if w := f.request(t, http.MethodPost, "/oauth/authorize", form, appMCPOAuthHTTPOrigin, ""); w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "code=") {
				t.Errorf("the decision after the fault: %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
}

// An account whose workspaces cannot be read is not an account without one.
func TestConnectorWorkspacesReportAStorageFault(t *testing.T) {
	f := newAppMCPOAuthHTTPFixture(t)
	if ids, err := appMCPOAuthWorkspacesFor(context.Background(), f.app, f.session); err != nil || len(ids) != 2 {
		t.Fatalf("fixture: %v %v", ids, err)
	}
	auditExec(t, f.app.DB, "ALTER TABLE members RENAME COLUMN org_id TO gone")
	if ids, err := appMCPOAuthWorkspacesFor(context.Background(), f.app, f.session); !databaseFault(err) {
		t.Errorf("unreadable workspaces: %v %v", ids, err)
	}
}

// invalid_grant makes a tool drop its connection: a code that could not be
// looked up is not answered with it.
func TestConnectorCodeExchangeReportsAStorageFault(t *testing.T) {
	f := newAppMCPOAuthHTTPFixture(t)
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {f.values.Get("client_id")}, "resource": {f.values.Get("resource")},
		"code": {"bmcc_" + strings.Repeat("a", 64)}, "redirect_uri": {f.values.Get("redirect_uri")}, "code_verifier": {strings.Repeat("v", 43)}}
	exchange := func() (int, string) {
		w := f.request(t, http.MethodPost, "/oauth/token", form, "", "")
		var body struct{ Error string }
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body.Error
	}
	if code, e := exchange(); code != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("an unknown code: %d %s", code, e)
	}
	auditExec(t, f.app.DB, "ALTER TABLE _benmore_mcp_authorizations RENAME TO gone")
	if code, e := exchange(); code != http.StatusInternalServerError || e != "server_error" {
		t.Errorf("a code that could not be read: %d %s", code, e)
	}
}

// A queued flow whose actor's roles cannot be read is retried. Run with the
// roles missing, it would be refused for good, or do less than was asked.
func TestQueuedFlowActorRoleReadErrorIsRetried(t *testing.T) {
	app, sid, _, _ := sessionTenantFaultApp(t)
	if err := EnsureUserRolesTable(app.DB); err != nil {
		t.Fatal(err)
	}
	session := resolveRequestSession(app, sessionTenantRequest(sid))
	if session == nil {
		t.Fatal("fixture: no session")
	}
	saved := roundTripFlowJobActor(t, session)
	mustExec(t, app.DB, "ALTER TABLE _benmore_user_roles RENAME COLUMN role TO gone")
	_, err := flowJobActorLive(app, &Flow{}, saved, map[string]any{"user_group_id": "tenant-new"})
	var final jobNotRetryable
	var undecided jobActorUndecided
	if err == nil || errors.As(err, &final) || !errors.As(err, &undecided) {
		t.Errorf("a failed role read: %v, want a retryable error", err)
	}
}
