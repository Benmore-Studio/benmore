//go:build !cli

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// servedTenants is an app from its files behind the handler chain a served
// process uses, with two organizations. member is active in both (acme is the
// older membership), lead is acme's lead and root is the global admin.
type servedTenants struct {
	t       *testing.T
	app     *App
	handler http.Handler
	users   map[string]int64
}

const servedTenantsSchema = `
model Org {
  id   Int    @id @default(autoincrement())
  name String
  @@map("orgs")
}
model OrgMember {
  id         Int     @id @default(autoincrement())
  orgId      String  @map("org_id")
  userId     Int     @map("user_id")
  memberRole String  @default("staff") @map("member_role")
  active     Boolean @default(true)
  @@map("org_members")
}
model Note {
  id    Int    @id @default(autoincrement())
  orgId String @map("org_id")
  title String
  @@map("notes")
}
`

const servedTenantsYAML = `site_name: Tenants
auth:
  signup: false
%s
groups:
  table: org_members
  key: org_id
  user_field: user_id
  role_field: member_role
  active_field: active
access:
  notes: { read: group, write: group, update: group, delete: group }
  org_members: { read: group, write: off, update: "role:lead", delete: "role:lead" }
`

// newServedTenants serves the app with flows (file name to YAML) and extra
// auth: lines.
func newServedTenants(t *testing.T, authYAML string, flows map[string]string) *servedTenants {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", servedTenantsSchema)
	writeTestFile(t, dir, "app.yaml", strings.Replace(servedTenantsYAML, "%s\n", authYAML, 1))
	for name, content := range flows {
		writeTestFile(t, dir, filepath.Join("flows", name+".yaml"), content)
	}
	app, err := loadApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Shutdown)
	mux, err := buildAppMuxChecked(app, false, "https://"+testRP)
	if err != nil {
		t.Fatal(err)
	}
	f := &servedTenants{t: t, app: app, handler: wrapMiddleware(mux, app, false), users: map[string]int64{}}
	hash, err := bcrypt.GenerateFromPassword([]byte(fixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ name, role string }{{"root", "admin"}, {"member", "user"}, {"lead", "user"}} {
		res, err := app.DB.Exec(`INSERT INTO _benmore_users (username, email, password_hash, role, verified) VALUES (?, ?, ?, ?, 1)`,
			u.name, u.name+"@example.com", string(hash), u.role)
		if err != nil {
			t.Fatal(err)
		}
		f.users[u.name], _ = res.LastInsertId()
	}
	for _, m := range []struct{ org, name, role string }{{"acme", "member", "staff"}, {"acme", "lead", "lead"}, {"bolt", "member", "staff"}} {
		f.exec("INSERT INTO org_members (org_id, user_id, member_role) VALUES (?, ?, ?)", m.org, f.users[m.name], m.role)
	}
	return f
}

func (f *servedTenants) exec(query string, args ...any) {
	f.t.Helper()
	mustExecArgs(f.t, f.app.DB, query, args...)
}

func (f *servedTenants) text(query string, args ...any) string {
	f.t.Helper()
	var s string
	if err := f.app.DB.QueryRow(query, args...).Scan(&s); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
	return s
}

// session is a browser session of the named account in org, from a direct
// sign-in made age ago.
func (f *servedTenants) session(name, org string, age time.Duration) string {
	f.t.Helper()
	sid := createSignInSession(f.app.DB, f.users[name], name+"@example.com", org, time.Hour)
	f.exec("UPDATE _benmore_sessions SET login_at = ? WHERE id = ?", time.Now().Add(-age).Unix(), sessionStorageKey(sid))
	return sid
}

// send is a request of the browser holding sid (""=signed out), with a valid
// CSRF token. headers are name, value pairs.
func (f *servedTenants) send(sid, method, path, body string, headers ...string) *httptest.ResponseRecorder {
	return f.sendReader(sid, method, path, strings.NewReader(body), headers...)
}

func (f *servedTenants) sendReader(sid, method, path string, body io.Reader, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+testRP+path, body)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("X-CSRF-Token", authMintCSRFToken(sid))
	if sid != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: sid})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *servedTenants) want(w *httptest.ResponseRecorder, status int, what string) map[string]any {
	f.t.Helper()
	if w.Code != status {
		f.t.Fatalf("%s: got %d %s, want %d", what, w.Code, w.Body.String(), status)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}
