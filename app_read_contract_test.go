//go:build !cli

package main

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// appReadFiles is an app with a private table, a tenant table and every
// feature that adds read routes and needs no connector.
var appReadFiles = map[string]string{
	"schema.prisma": `model Organization {
  id   Int    @id @default(autoincrement())
  name String
  @@map("organizations")
}
model OrgMember {
  id          Int    @id @default(autoincrement())
  org_id      Int
  user_id     Int
  member_role String
  @@map("org_members")
}
model Project {
  id      Int    @id @default(autoincrement())
  org_id  Int
  user_id Int
  title   String
  @@map("projects")
}
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  status  String @default("draft")
  @@map("notes")
}
`,
	"app.yaml": `site_name: Reads
auth:
  identifier: email
groups:
  table: org_members
  key: org_id
  user_field: user_id
  role_field: member_role
versioned: [notes, projects]
recording: { enabled: true, production: true }
features:
  admin: true
  docs: true
  feedback: true
access:
  organizations: { read: "member-of:org_members(org_id=id, user_id)", write: off, update: off, delete: off }
  org_members: { read: group, write: off, update: off, delete: off }
  projects: { read: group, write: group, update: group, delete: group }
  notes: self
`,
	"workflows.yaml": `notes:
  table: notes
  field: status
  initial: draft
  transitions:
    draft:
      sent: {}
`,
}

// appReadCallers: owner holds every planted row and shares organisation 1
// with teammate. outsider and lead (that organisation's admin) are in
// organisation 2. The two tokens may read notes and nothing else.
var appReadCallers = []string{"nobody", "owner", "teammate", "outsider", "lead", "admin", "ownerToken", "adminToken"}

// appReadAudience says who sees the owner's planted data on each read. A
// read that is not here shows it to nobody.
var appReadAudience = map[string]string{
	"GET /_admin":                            "admin",
	"GET /_admin/":                           "admin",
	"GET /_admin/tools":                      "admin",
	"GET /_internal/latest-snapshot":         "admin",
	"GET /_internal/recording/":              "admin",
	"GET /_internal/recordings":              "admin",
	"GET /api/_admin/export":                 "admin",
	"GET /api/_analytics/summary":            "admin",
	"GET /api/_approvals":                    "owner admin ownerToken adminToken",
	"GET /api/_audit":                        "admin",
	"GET /api/_audit/reads":                  "owner admin",
	"GET /api/_auth/api-tokens":              "owner",
	"GET /api/_auth/oauth-tokens":            "owner",
	"GET /api/_auth/passkeys":                "owner",
	"GET /api/_auth/profile":                 "owner ownerToken",
	"GET /api/_auth/users":                   "owner admin",
	"GET /api/_auth/users/{id}":              "owner admin",
	"GET /api/_feedback":                     "admin",
	"GET /api/_feedback/{id}":                "admin",
	"GET /api/_jobs":                         "admin",
	"GET /api/_jobs/{id}":                    "admin",
	"GET /api/_jobs/{id}/status":             "admin",
	"GET /api/_my-data":                      "owner",
	"GET /api/_notifications":                "owner",
	"GET /api/_query/views":                  "owner",
	"GET /api/_scheduled":                    "owner ownerToken",
	"GET /api/_webhooks":                     "owner admin",
	"GET /api/notes":                         "owner admin ownerToken adminToken",
	"GET /api/notes/":                        "owner admin ownerToken adminToken",
	"GET /api/notes/{id}/lock":               "owner admin",
	"GET /api/notes/{id}/permissions":        "owner admin",
	"GET /api/notes/{id}/versions/{version}": "owner admin ownerToken adminToken",
	"GET /api/organizations":                 "owner teammate admin",
	"GET /api/organizations/":                "owner teammate admin",
	"GET /api/projects":                      "owner teammate admin",
	"GET /api/projects/":                     "owner teammate admin",
}

type appReadFixture struct {
	app      *App
	raw      *sql.DB
	mux      *appRouteMux
	sessions map[string]string
	tokens   map[string]string
}

func newAppReadFixture(t *testing.T) *appReadFixture {
	t.Helper()
	dir := t.TempDir()
	for name, text := range appReadFiles {
		writeTestFile(t, dir, name, text)
	}
	app, err := loadAppForServerTests(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Ends the workers the routes start, which would otherwise go on logging
	// into the tests after this one.
	t.Cleanup(app.Shutdown)
	f := &appReadFixture{app: app, mux: buildAppRouteMux(app, false, "http://localhost", true, nil), sessions: map[string]string{}, tokens: map[string]string{}}
	// Rows are planted without the checks a request goes through.
	if f.raw, err = sql.Open("sqlite3", filepath.Join(dir, "data.db")+"?_foreign_keys=0&_busy_timeout=5000"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.raw.Close() })
	f.raw.SetMaxOpenConns(1)
	mustExec(t, f.raw, `PRAGMA ignore_check_constraints = ON`)
	for id, who := range map[int]string{7: "owner", 2: "teammate", 3: "outsider", 4: "lead", 5: "admin"} {
		role, email, group := "user", who+"@example.com", "2"
		switch who {
		case "owner":
			email, group = "marked-owner@example.com", "1"
		case "teammate":
			group = "1"
		case "admin":
			role, group = "admin", ""
		}
		mustExecArgs(t, f.raw, `INSERT INTO _benmore_users (id, username, email, role, verified) VALUES (?,?,?,?,1)`, id, who, email, role)
		f.sessions[who] = CreateSession(app.DB, int64(id), email, group, time.Hour)
	}
	mustExec(t, f.raw, `INSERT INTO organizations (id, name) VALUES (1, 'marked-organization'), (2, 'other')`)
	mustExec(t, f.raw, `INSERT INTO org_members (org_id, user_id, member_role) VALUES (1,7,'member'), (1,2,'member'), (2,3,'member'), (2,4,'admin')`)
	mustExec(t, app.DB, `INSERT INTO projects (id, org_id, user_id, title) VALUES (7, 1, 7, 'marked-project')`)
	mustExec(t, app.DB, `INSERT INTO notes (id, user_id, title) VALUES (7, 7, 'marked-note')`)
	mustExec(t, app.DB, `UPDATE notes SET title = 'marked-note-2' WHERE id = 7`)
	fillTables(t, f.raw, 7, func(table string) bool {
		return !strings.HasPrefix(table, "_benmore_") || table == "_benmore_users" || table == "_benmore_sessions" || strings.Contains(table, "_fts")
	}, func(table, column string) string {
		switch column {
		case "table_name", "resource_type":
			return "notes"
		case "id", "row_id", "record_id", "resource_id":
			return "7"
		case "group_id", "tenant_id":
			return "1"
		case "email", "user_email":
			return "marked-owner@example.com"
		}
		return "marked-" + table + "-" + column
	})
	mustExec(t, f.raw, `UPDATE _benmore_locks SET expires_at = datetime('now', '+1 hour')`)
	app.recordingStore().sessions["7"] = &RecordingSession{ID: "7", URL: "marked-address", Events: []RecordingEvent{{Type: "snapshot", Data: "marked-page"}}}
	f.tokens["ownerToken"] = auditToken(t, app, f.sessions["owner"], "notes:read")
	f.tokens["adminToken"] = auditToken(t, app, f.sessions["admin"], "notes:read")
	return f
}

func (f *appReadFixture) reads() []string {
	var out []string
	for _, pattern := range f.mux.patterns {
		// The two streams stay open. Their audience has its own tests.
		if strings.HasPrefix(pattern, "GET ") && pattern != "GET /sse/events" && pattern != "GET /ws" {
			out = append(out, pattern)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var appReadParameter = regexp.MustCompile(`\{[^}]+\}`)

func (f *appReadFixture) get(pattern, caller string) (int, string) {
	path := strings.NewReplacer("{table}", "notes", "{version}", "1").Replace(strings.TrimPrefix(pattern, "GET "))
	path = appReadParameter.ReplaceAllString(path, "7")
	if path == "/api/organizations/" {
		path += "1"
	} else if strings.HasSuffix(path, "/") && path != "/" {
		path += "7"
	}
	if !strings.Contains(path, "?") {
		path += "?slug=room"
	}
	r := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
	r.Header.Set("Accept", "application/json")
	if sid := f.sessions[caller]; sid != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: sid})
	} else if token := f.tokens[caller]; token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	requestSessionCacheMiddleware(f.mux.ServeMux).ServeHTTP(w, r)
	return w.Code, readableAnswer(w.Body.Bytes())
}

// readableAnswer is an answer's text; a zip's is the text of its files.
func readableAnswer(body []byte) string {
	archive, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return string(body)
	}
	var text strings.Builder
	for _, file := range archive.File {
		if r, err := file.Open(); err == nil {
			_, _ = io.Copy(&text, r)
			r.Close()
		}
	}
	return text.String()
}

// Each read shows an account's data to its audience and to nobody else.
func TestAppReadsStayWithTheirAudience(t *testing.T) {
	f := newAppReadFixture(t)
	reads := f.reads()
	if len(reads) < 100 {
		t.Fatalf("only %d reads registered", len(reads))
	}
	for _, pattern := range reads {
		var saw []string
		for _, caller := range appReadCallers {
			if _, body := f.get(pattern, caller); strings.Contains(body, "marked-") {
				saw = append(saw, caller)
			}
		}
		if got := strings.Join(saw, " "); got != appReadAudience[pattern] {
			t.Errorf("%s shows the owner's data to [%s], want [%s]", pattern, got, appReadAudience[pattern])
		}
	}
	for pattern := range appReadAudience {
		if !slices.Contains(reads, pattern) {
			t.Errorf("%s is not registered", pattern)
		}
	}
}

// A read whose table cannot be read says so. "Not found" or an empty list
// would tell a client that keeps a copy that the record was deleted.
func TestAppReadsReportAStorageFault(t *testing.T) {
	f := newAppReadFixture(t)
	tables, err := QueryRows(f.raw, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts%'
		AND name NOT IN ('_benmore_users', '_benmore_sessions', '_benmore_api_tokens', '_benmore_user_roles', 'org_members')`)
	if err != nil || len(tables) < 20 {
		t.Fatalf("%d tables: %v", len(tables), err)
	}
	mustExec(t, f.raw, `PRAGMA legacy_alter_table = ON`)
	for _, row := range tables {
		name := fmt.Sprint(row["name"])
		mustExec(t, f.raw, `ALTER TABLE "`+name+`" RENAME TO "moved_`+name+`"`)
	}
	// They show no planted text, and still answer about a record.
	counts := []string{"GET /api/_notifications/count", "GET /api/notes/{id}/versions", "GET /api/notes/{id}/transitions"}
	if _, body := f.get("GET /_status", "nobody"); strings.Contains(body, `class="dot ok"`) {
		t.Errorf("the status page is green without its request log: %.300s", body)
	}
	const consent = "GET /oauth/authorize?response_type=code&client_id=c&code_challenge=x&code_challenge_method=S256&redirect_uri=x&"
	if code, body := f.get(consent, "owner"); code != http.StatusServiceUnavailable || strings.Contains(body, "unknown client_id") {
		t.Errorf("the consent page answered a fault with %d %.200s", code, body)
	}
	// Answered from memory or the account tables, which are still there.
	kept := []string{"GET /_internal/latest-snapshot", "GET /_internal/recording/", "GET /_internal/recordings", "GET /api/_auth/api-tokens", "GET /api/_auth/profile", "GET /api/_auth/users", "GET /api/_auth/users/{id}"}
	for _, pattern := range f.reads() {
		for _, caller := range []string{"owner", "admin"} {
			code, body := f.get(pattern, caller)
			for _, text := range []string{"no such table", "no such column", "SQL logic", "sql:", "SQLITE"} {
				if strings.Contains(body, text) {
					t.Errorf("%s as %s carries the database's own error: %d %.300s", pattern, caller, code, body)
				}
			}
			sees := slices.Contains(strings.Fields(appReadAudience[pattern]), caller) || slices.Contains(counts, pattern)
			if sees && !strings.HasPrefix(pattern, "GET /_admin") && !slices.Contains(kept, pattern) && code < 500 {
				t.Errorf("%s as %s answered a fault with %d %.200s", pattern, caller, code, body)
			}
		}
	}
}

// A live stream names only the tables its credential may read.
func TestScopedCredentialStreamsOnlyItsTables(t *testing.T) {
	f := newAppReadFixture(t)
	for token, tables := range map[string]map[string]bool{
		"ownerToken": {"notes": true, "projects": false, "organizations": false, notificationsTable: false},
		"adminToken": {"notes": true, "projects": false, "organizations": false, notificationsTable: false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/sse/events", nil)
		r.Header.Set("Authorization", "Bearer "+f.tokens[token])
		stream := realtimePrincipal{app: f.app, request: r}
		if stream.admit(httptest.NewRecorder()) == nil {
			t.Fatalf("%s was refused a stream", token)
		}
		for table, want := range tables {
			if got := stream.canRead(table, stream.session.UserID); got != want {
				t.Errorf("%s hears of %s: %v, want %v", token, table, got, want)
			}
		}
	}
}

// The icon is served from inside the app's directory only, like the rest of
// static/.
func TestFaviconStaysInsideTheApp(t *testing.T) {
	f := newAppReadFixture(t)
	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("marked-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.app.Dir, "favicon.png")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if code, body := f.get("GET /favicon.ico", "nobody"); code != http.StatusNotFound || strings.Contains(body, "marked-") {
		t.Errorf("a link out of the app answered %d %q", code, body)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, f.app.Dir, "favicon.png", "icon")
	if code, body := f.get("GET /favicon.ico", "nobody"); code != http.StatusOK || body != "icon" {
		t.Errorf("the app's own icon answered %d %q", code, body)
	}
}

// fillTables writes one row of owner's into every table of db. text gives a
// text column's value.
func fillTables(t *testing.T, db *sql.DB, owner int, skip func(table string) bool, text func(table, column string) string) {
	t.Helper()
	tables, err := QueryRows(db, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil || len(tables) < 5 {
		t.Fatalf("%d tables: %v", len(tables), err)
	}
	for _, row := range tables {
		table := fmt.Sprint(row["name"])
		if skip(table) {
			continue
		}
		columns, err := QueryRows(db, `SELECT name, type FROM pragma_table_info('`+table+`')`)
		if err != nil {
			t.Fatal(err)
		}
		var names, marks []string
		var args []any
		for _, c := range columns {
			name, kind := fmt.Sprint(c["name"]), strings.ToUpper(fmt.Sprint(c["type"]))
			var value any = text(table, name)
			switch {
			case name == "user_id" || name == "app_id" || name == "owner_user_id":
				value = owner
			case strings.HasSuffix(name, "_at") && strings.Contains(kind, "INT"):
				value = time.Now().Add(-time.Minute).Unix()
			case strings.HasSuffix(name, "_at") || strings.Contains(kind, "DATE"):
				value = time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05")
			case strings.HasPrefix(name, "unproven_"):
				value = 0 // a part of another column's 7, or a second pause
			case strings.Contains(kind, "INT") || strings.Contains(kind, "REAL") || strings.Contains(kind, "BOOL") || strings.Contains(kind, "NUM"):
				value = 7
			}
			names, marks, args = append(names, `"`+name+`"`), append(marks, "?"), append(args, value)
		}
		mustExecArgs(t, db, `INSERT OR REPLACE INTO "`+table+`" (`+strings.Join(names, ",")+`) VALUES (`+strings.Join(marks, ",")+`)`, args...)
	}
}
