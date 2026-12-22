//go:build !cli

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const customFieldState = `SELECT (SELECT group_concat(name) FROM pragma_table_info('notes'))||' tracked:'||(SELECT count(*) FROM _benmore_custom_fields)||
	' recorded:'||(SELECT count(*) FROM _benmore_audit_log WHERE action IN ('add_field','remove_field'))`

func newCustomFieldFixture(t *testing.T) *noteMutationFixture {
	t.Helper()
	f := newConsoleFixture(t)
	mustExec(t, f.app.DB, "INSERT INTO _benmore_users (username,email,role,verified) VALUES ('second','second@example.com','admin',1)")
	if err := EnsureUserRolesTable(f.app.DB); err != nil {
		t.Fatal(err)
	}
	RegisterCustomFieldRoutes(f.mux, f.app)
	return f
}

// Removing a field drops the column with every value in it, so neither
// change happens without its record.
func TestCustomFieldContracts(t *testing.T) {
	for _, tc := range []struct{ method, path, action string }{
		{"POST", "/api/_schema/notes/fields", "add_field"},
		{"DELETE", "/api/_schema/notes/fields/priority", "remove_field"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			f := newCustomFieldFixture(t)
			if tc.method == "DELETE" {
				mustExec(t, f.app.DB, "ALTER TABLE notes ADD COLUMN priority INTEGER")
				mustExec(t, f.app.DB, "INSERT INTO _benmore_custom_fields (table_name,column_name,column_type) VALUES ('notes','priority','INTEGER')")
			}
			before := gateScalar(t, f.app, customFieldState)
			kept := func(why string) {
				t.Helper()
				if got := gateScalar(t, f.app, customFieldState); got != before {
					t.Fatalf("%s: from %s to %s", why, before, got)
				}
				f.silent(t, why)
			}
			const body = `{"name":"priority","type":"INTEGER","description":"Urgency"}`
			assertStatus(t, f.mux, tc.method, tc.path, f.peerSID, map[string]any{"name": "priority", "type": "INTEGER"}, http.StatusForbidden)
			kept("ordinary user")
			f.exerciseRefusing(t, "admin", tc.method, tc.path, body, failNoteAudit, kept)
			if strings.Contains(gateScalar(t, f.app, customFieldState), "priority") != (tc.method == "POST") {
				t.Fatal("the column was not changed")
			}
			if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action=? AND table_name='notes' AND row_id='priority' AND user_id=?", tc.action, f.uid); n != "1" {
				t.Fatalf("recorded %s times", n)
			}
			f.silent(t, tc.action)
		})
	}
}

func TestCustomFieldChangesNeedALiveAdmin(t *testing.T) {
	f := newCustomFieldFixture(t)
	before := gateScalar(t, f.app, customFieldState)
	r := httptest.NewRequest("POST", "/api/_schema/notes/fields", &endingBody{strings.NewReader(`{"name":"priority","type":"INTEGER"}`), func() {
		mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='user' WHERE id=?", f.uid)
	}})
	r.Header.Set("X-CSRF-Token", authMintCSRFToken(f.sid))
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: f.sid})
	w := httptest.NewRecorder()
	requestSessionCacheMiddleware(f.mux).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || gateScalar(t, f.app, customFieldState) != before {
		t.Fatalf("a demoted admin changed the table: %d %s", w.Code, w.Body.String())
	}
}

// The limit holds for requests that arrive together. Each is held at its body
// until all have passed the checks made before it.
func TestCustomFieldLimitHoldsForRequestsTogether(t *testing.T) {
	f := newCustomFieldFixture(t)
	for i := range maxCustomFieldsPerTable - 1 {
		mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_custom_fields (table_name,column_name,column_type) VALUES ('notes',?,'TEXT')", "f"+itoa(i))
	}
	tx, err := f.app.DB.Begin() // holds the write lock, so all six pass their reads
	if err != nil {
		t.Fatal(err)
	}
	codes := make(chan int, 6)
	for i := range 6 {
		go func() {
			codes <- f.sendMutation("POST", "/api/_schema/notes/fields", `{"name":"extra`+itoa(i)+`","type":"TEXT"}`, "", authMintCSRFToken(f.sid)).Code
		}()
	}
	time.Sleep(400 * time.Millisecond)
	tx.Rollback()
	added := 0
	for range 6 {
		if <-codes == http.StatusCreated {
			added++
		}
	}
	if n := countRows(t, f.app, "_benmore_custom_fields"); added != 1 || n != maxCustomFieldsPerTable {
		t.Fatalf("%d fields were added past the last free place, %d tracked", added, n)
	}
}

// A bulk load is one entry in the audit log for every row it wrote, so it
// must not commit without it.
func TestImportsNeedTheirAuditRow(t *testing.T) {
	for _, tc := range []struct {
		format, content string
		run             func(*App, *importSession) error
	}{
		{"csv", "sku,qty\nA,1\n", runImport},
		{"sql", "INSERT INTO products (sku, qty) VALUES ('A', 1);\n", runSQLRestore},
	} {
		t.Run(tc.format, func(t *testing.T) {
			app, cleanup := newImportTestApp(t)
			defer cleanup()
			EnsureAuditLogTable(app.DB)
			load := func(id string) error {
				sess := &importSession{ID: id, Format: tc.format, BytesTotal: int64(len(tc.content)), SHA256: stageString(t, app, id, tc.content), CreatedBySubject: "owner@example.com"}
				if tc.format == "csv" {
					sess.TableName = "products"
				}
				insertSession(t, app, sess)
				return tc.run(app, sess)
			}
			mustExec(t, app.DB, failNoteAudit)
			if err := load("audit001"); err == nil || countRows(t, app, "products") != 0 {
				t.Fatalf("%d rows were loaded with no audit row (%v)", countRows(t, app, "products"), err)
			}
			if got := gateScalar(t, app, "SELECT state FROM _benmore_imports WHERE id='audit001'"); got != importStateFailed {
				t.Fatalf("the import is %s", got)
			}
			mustExec(t, app.DB, "DROP TRIGGER fail_write")
			if err := load("audit002"); err != nil || countRows(t, app, "products") != 1 || countRows(t, app, "_benmore_audit_log") != 1 {
				t.Fatalf("the next import: %v, %d rows, %d recorded", err, countRows(t, app, "products"), countRows(t, app, "_benmore_audit_log"))
			}
		})
	}
}

const importState = `SELECT IFNULL(group_concat(state||':'||error),'none')||' rows:'||(SELECT count(*) FROM notes) FROM %s`

// importUpload is one CSV holding a note and the calls that load it.
type importUpload struct {
	f       *noteMutationFixture
	content string
}

func newImportUpload(t *testing.T) *importUpload {
	t.Helper()
	f := newConsoleFixture(t)
	RegisterImportRoutes(f.mux, f.app)
	return &importUpload{f, "title\nfirst\n"}
}

func (u *importUpload) createBody() string {
	sum := sha256.Sum256([]byte(u.content))
	return `{"table":"notes","format":"csv","bytes":` + itoa(len(u.content)) + `,"sha256":"` + hex.EncodeToString(sum[:]) + `"}`
}

func (u *importUpload) create(t *testing.T) string {
	t.Helper()
	w := u.f.sendMutation("POST", "/api/_import", u.createBody(), "", authMintCSRFToken(u.f.sid))
	var made struct {
		ID string `json:"import_id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &made) != nil || made.ID == "" {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	return "/api/_import/" + made.ID
}

func (u *importUpload) stage(t *testing.T, path string) {
	t.Helper()
	if w := u.f.sendMutation("PUT", path+"/chunk/0", u.content, "", authMintCSRFToken(u.f.sid)); w.Code != http.StatusOK {
		t.Fatalf("chunk: %d %s", w.Code, w.Body.String())
	}
}

// Each step of an import refuses everyone but a full admin with a CSRF token,
// and answers a storage failure as the server's: a client told "unknown
// import" would drop an upload that is still there.
func TestImportRouteContracts(t *testing.T) {
	steps := []struct {
		name, method, suffix string
		want                 int
		before               func(*importUpload, *testing.T) string
	}{
		{"create", "POST", "", http.StatusOK, func(*importUpload, *testing.T) string { return "/api/_import" }},
		{"chunk", "PUT", "/chunk/0", http.StatusOK, (*importUpload).create},
		{"commit", "POST", "/commit", http.StatusAccepted, func(u *importUpload, t *testing.T) string {
			path := u.create(t)
			u.stage(t, path)
			return path
		}},
		{"cancel", "DELETE", "", http.StatusOK, (*importUpload).create},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			u := newImportUpload(t)
			f := u.f
			path, body := step.before(u, t)+step.suffix, u.content
			if step.name == "create" {
				body = u.createBody()
			}
			state := func(table string) string { return gateScalar(t, f.app, fmt.Sprintf(importState, table)) }
			before, csrf := state("_benmore_imports"), authMintCSRFToken(f.sid)
			refuse := func(why string, w *httptest.ResponseRecorder) {
				t.Helper()
				if w.Code != http.StatusForbidden || state("_benmore_imports") != before {
					t.Fatalf("%s: %d %s, now %s", why, w.Code, w.Body.String(), state("_benmore_imports"))
				}
				f.silent(t, why)
			}
			refuse("no CSRF token", f.sendMutation(step.method, path, body, "", ""))
			refuse("scoped token", f.sendMutation(step.method, path, body, f.readOnly, ""))
			sid := f.sid
			f.sid = f.peerSID
			refuse("ordinary user", f.sendMutation(step.method, path, body, "", authMintCSRFToken(f.sid)))
			f.sid = sid

			mustExec(t, f.app.DB, "ALTER TABLE _benmore_imports RENAME TO away")
			w := f.sendMutation(step.method, path, body, "", csrf)
			if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "no such table") || !strings.Contains(w.Body.String(), `"request_id"`) || state("away") != before {
				t.Fatalf("storage failure: %d %s", w.Code, w.Body.String())
			}
			mustExec(t, f.app.DB, "ALTER TABLE away RENAME TO _benmore_imports")

			if w := f.sendMutation(step.method, path, body, "", csrf); w.Code != step.want {
				t.Fatalf("authorized: %d %s", w.Code, w.Body.String())
			}
			if step.name != "commit" {
				return
			}
			for range 200 {
				if strings.HasPrefix(state("_benmore_imports"), "completed: rows:1") {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := gateScalar(t, f.app, "SELECT count(*)||' '||(SELECT count(*) FROM notes WHERE user_id=?) FROM _benmore_audit_log WHERE action='import' AND table_name='notes' AND user_id=?", f.uid, f.uid); got != "1 1" {
				t.Fatalf("recorded and owned by the importer: %s, state %s", got, state("_benmore_imports"))
			}
			for range 200 { // the event follows the commit
				if !importRunning(f.app) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			// One event for the whole file: admins learn which table changed.
			realtimeExpect(t, "importer", f.writer, []string{`{"table":"notes","action":"insert"}`}, []string{`{"type":"change","table":"notes","action":"insert"}`})
			realtimeExpect(t, "peer", f.peer, []string{`{"table":"","action":"refresh"}`}, []string{`{"type":"change","action":"refresh"}`})
			realtimeExpect(t, "unrelated", f.unrelated, nil, nil)

		})
	}
}

// Staged files that cannot be read are the server's fault, and the answer
// does not say where they are kept.
func TestImportCommitHidesWhereItsFilesAre(t *testing.T) {
	u := newImportUpload(t)
	path := u.create(t)
	dir := importStagingDir(u.f.app, strings.TrimPrefix(path, "/api/_import/"))
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := u.f.sendMutation("POST", path+"/commit", "", "", authMintCSRFToken(u.f.sid))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), u.f.app.Dir) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if got := gateScalar(t, u.f.app, "SELECT state FROM _benmore_imports"); got != importStateStaging {
		t.Fatalf("the import is %s, so it cannot be committed again", got)
	}
}
