//go:build !cli && !windows

package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The panel shows and writes every row of the app, so who may use it counts
// when the write is stored: an admin demoted or signed out while the request
// is still arriving writes nothing and runs no flow.
func TestAdminPanelWritesNeedALiveAdmin(t *testing.T) {
	events := map[string]string{
		"":           "",
		"demoted":    "UPDATE _benmore_users SET role = 'user' WHERE username = 'boss'",
		"signed out": "DELETE FROM _benmore_sessions",
	}
	for _, write := range []struct {
		name, path string
		form       url.Values
		after      string
	}{
		{"create", "/_admin/api/notes/create", url.Values{"title": {"new"}}, "keep,new"},
		{"update", "/_admin/api/notes/update/1", url.Values{"title": {"changed"}}, "changed"},
		{"delete", "/_admin/api/notes/delete/1", url.Values{}, ""},
		{"tools", "/_admin/tools/run", url.Values{"_flow_path": {"/api/admin/stamp"}}, "keep,stamped"},
	} {
		for event, statement := range events {
			t.Run(strings.TrimSpace(write.name+" "+event), func(t *testing.T) {
				dir := t.TempDir()
				db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				mustExec(t, db, "CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT)")
				mustExec(t, db, "INSERT INTO notes (title) VALUES ('keep')")
				if err := EnsureUsersTable(db); err != nil {
					t.Fatal(err)
				}
				EnsureSessionsTable(db)
				if err := EnsureUserRolesTable(db); err != nil {
					t.Fatal(err)
				}
				mustExec(t, db, "INSERT INTO _benmore_users (id, username, email, role, verified) VALUES (1, 'boss', 'boss@example.com', 'admin', 1), (2, 'other', 'other@example.com', 'admin', 1)")
				app := &App{Dir: dir, DB: db, SessionDuration: time.Hour, Stop: make(chan struct{}),
					Tables: []Table{{Name: "notes", Columns: []Column{{Name: "id"}, {Name: "title"}}}},
					Flows: []Flow{{Name: "stamp", Role: "admin", Trigger: FlowTrigger{Type: "http", Method: "POST", Path: "/api/admin/stamp"},
						Steps: []FlowStep{{Name: "s", Type: "sql", SQL: "INSERT INTO notes (title) VALUES ('stamped')"}}}}}
				t.Cleanup(app.Shutdown)
				mux := buildAppMux(app, true, "http://localhost")

				sid := CreateSession(db, 1, "boss@example.com", "", time.Hour)
				write.form.Set("_csrf", authMintCSRFToken(sid))
				r := httptest.NewRequest(http.MethodPost, write.path, &endingBody{strings.NewReader(write.form.Encode()), func() {
					if statement != "" {
						mustExec(t, db, statement)
					}
				}})
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
				w := httptest.NewRecorder()
				requestSessionCacheMiddleware(mux).ServeHTTP(w, r)

				got := gateScalar(t, app, "SELECT COALESCE(group_concat(title), '') FROM (SELECT title FROM notes ORDER BY id)")
				if statement == "" {
					if w.Code >= 400 || got != write.after {
						t.Fatalf("a live admin: %d %s, notes %q", w.Code, w.Body.String(), got)
					}
					return
				}
				if (w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized) || got != "keep" {
					t.Errorf("answered %d, notes %q", w.Code, got)
				}
			})
		}
	}
}
