//go:build !cli

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildAppFromSources(t *testing.T, schema, appYAML, envYAML string) (*App, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("schema.prisma", schema)
	mustWrite("app.yaml", appYAML)
	if envYAML != "" {
		mustWrite("env.yaml", envYAML)
	}
	mustWrite("pages/index.html", `<page title="Home"><h1>Home</h1></page>`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(func() {
		if app.Stop != nil {
			close(app.Stop)
		}
		if app.DB != nil {
			app.DB.Close()
		}
	})
	return app, buildAppMux(app, false, "http://app.example")
}

func insertUserWithSession(t *testing.T, app *App, email, role string) (int64, string) {
	t.Helper()
	res, err := app.DB.Exec(`INSERT INTO _benmore_users (username, email, password_hash, role, verified) VALUES (?, ?, 'x', ?, 1)`, email, email, role)
	if err != nil {
		t.Fatalf("insert user %s: %v", email, err)
	}
	id, _ := res.LastInsertId()
	return id, CreateSession(app.DB, id, email, "", time.Hour)
}

func TestRetentionAndTokenDurationOverflow(t *testing.T) {
	// A value past int64 time.Duration nanoseconds (~292.47y / 106751d) must
	// not wrap around 2^64 to a tiny positive duration (585y -> ~21 days),
	// and trailing garbage must not be accepted.
	for _, bad := range []string{"", "0d", "-5d", "300y", "585y", "600y", "110000d", "213600d", "90d_junk", "30days", "1y2m"} {
		if d := parseTTLDuration(bad); d != 0 {
			t.Fatalf("parseTTLDuration(%q) = %v, want 0", bad, d)
		}
	}
	if d := parseTTLDuration("90d"); d != 90*24*time.Hour {
		t.Fatalf("parseTTLDuration(90d) = %v", d)
	}
	if d := parseTTLDuration("1y"); d != 365*24*time.Hour {
		t.Fatalf("parseTTLDuration(1y) = %v", d)
	}
	if d := parseTTLDuration("24h"); d != 24*time.Hour {
		t.Fatalf("parseTTLDuration(24h) = %v", d)
	}

	for _, bad := range []string{"", "0d", "366d", "6y", "30d_junk", "30d foo d", "1y_extra_y"} {
		if d := parseTokenExpiry(bad); d != 0 {
			t.Fatalf("parseTokenExpiry(%q) = %v, want 0", bad, d)
		}
	}
	if d := parseTokenExpiry("30d"); d != 30*24*time.Hour {
		t.Fatalf("parseTokenExpiry(30d) = %v", d)
	}
	if d := parseTokenExpiry("1y"); d != 365*24*time.Hour {
		t.Fatalf("parseTokenExpiry(1y) = %v", d)
	}
}

func TestCustomFieldsCanonicalCasingAndDBErrors(t *testing.T) {
	app, mux := buildAppFromSources(t, `
model Note {
  id    Int    @id @default(autoincrement())
  title String
}
`, "name: custom-fields-app\nauth:\n  enabled: true\n", "")
	_, adminSess := insertUserWithSession(t, app, "admin@test.com", "admin")

	// Adding a custom field on canonical table succeeds, and a legacy mixed-case
	// tracking row ("Notes") must still show custom=true on GET, count toward
	// maxCustomFieldsPerTable, and be removable via DELETE.
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_schema/notes/fields", adminSess, map[string]any{"name": "region", "type": "TEXT"}); w.Code != http.StatusCreated {
		t.Fatalf("POST /api/_schema/notes/fields: got %d %s", w.Code, w.Body.String())
	}
	if _, err := app.DB.Exec(`ALTER TABLE notes ADD COLUMN legacy_cf TEXT`); err != nil {
		t.Fatalf("add legacy_cf column: %v", err)
	}
	if _, err := app.DB.Exec(`INSERT INTO _benmore_custom_fields (table_name, column_name, column_type) VALUES ('Notes', 'legacy_cf', 'TEXT')`); err != nil {
		t.Fatalf("seed legacy mixed-case row: %v", err)
	}

	w := bearerJSONRequest(mux, http.MethodGet, "/api/_schema/notes/fields", adminSess, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/_schema/notes/fields: %d %s", w.Code, w.Body.String())
	}
	var fields []struct {
		Name   string `json:"name"`
		Custom bool   `json:"custom"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode fields: %v", err)
	}
	customSet := map[string]bool{}
	for _, f := range fields {
		if f.Custom {
			customSet[f.Name] = true
		}
	}
	if !customSet["region"] || !customSet["legacy_cf"] {
		t.Fatalf("expected region and legacy_cf to be marked custom=true, got %+v", fields)
	}

	// Fill remaining slots up to maxCustomFieldsPerTable (including the mixed-case
	// "Notes" row) and verify the cap is enforced case-insensitively.
	for i := 2; i < maxCustomFieldsPerTable; i++ {
		if _, err := app.DB.Exec(`INSERT INTO _benmore_custom_fields (table_name, column_name, column_type) VALUES ('notes', ?, 'TEXT')`, fmt.Sprintf("cf_%d", i)); err != nil {
			t.Fatalf("seed custom field %d: %v", i, err)
		}
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_schema/notes/fields", adminSess, map[string]any{"name": "overflow_col", "type": "TEXT"}); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 cap refusal including legacy mixed-case row, got %d %s", w.Code, w.Body.String())
	}

	// DELETE using canonical lowercase name must remove both region and legacy_cf.
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_schema/notes/fields/legacy_cf", adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("DELETE /api/_schema/notes/fields/legacy_cf: got %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_schema/notes/fields/region", adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("DELETE /api/_schema/notes/fields/region: got %d %s", w.Code, w.Body.String())
	}

	// Dropping _benmore_custom_fields must surface 500 instead of silent custom=false or 404.
	if _, err := app.DB.Exec(`DROP TABLE _benmore_custom_fields`); err != nil {
		t.Fatalf("drop tracking table: %v", err)
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_schema/notes/fields", adminSess, nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("GET with broken tracking table: got %d %s, want 500", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_schema/notes/fields", adminSess, map[string]any{"name": "after_drop", "type": "TEXT"}); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST with broken tracking table: got %d %s, want 500", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_schema/notes/fields/title", adminSess, nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE with broken tracking table: got %d %s, want 500", w.Code, w.Body.String())
	}
}

func TestQueryNonScalarAndInCap(t *testing.T) {
	_, mux := buildAppFromSources(t, `
model Note {
  id    Int    @id @default(autoincrement())
  title String
}
`, "name: query-app\naccess:\n  notes:\n    read: anon\n", "")

	oversizedIn := make([]int, queryMaxInItems+1)
	for i := range oversizedIn {
		oversizedIn[i] = i
	}
	cases := []struct {
		name string
		body map[string]any
	}{
		{"array scalar", map[string]any{"table": "notes", "where": map[string]any{"title": []any{"a", "b"}}}},
		{"object eq", map[string]any{"table": "notes", "where": map[string]any{"title": map[string]any{"eq": map[string]any{"nested": 1}}}}},
		{"object in element", map[string]any{"table": "notes", "where": map[string]any{"title": map[string]any{"in": []any{map[string]any{"bad": 1}}}}}},
		{"null like", map[string]any{"table": "notes", "where": map[string]any{"title": map[string]any{"like": nil}}}},
		{"oversized in", map[string]any{"table": "notes", "where": map[string]any{"id": map[string]any{"in": oversizedIn}}}},
	}
	for _, tc := range cases {
		w := bearerJSONRequest(mux, http.MethodPost, "/api/_query", "", tc.body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d %s, want 400", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestSettingsDirectoryOffAndProfileHardening(t *testing.T) {
	app, mux := buildAppFromSources(t, `
model Note {
  id    Int    @id @default(autoincrement())
  title String
}
`, `name: settings-app
auth:
  enabled: true
  profile_fields: bio,order
access:
  _benmore_users:
    read: off
`, "")
	if _, err := app.DB.Exec(`ALTER TABLE _benmore_users ADD COLUMN "order" TEXT DEFAULT ''`); err != nil {
		t.Fatalf("add keyword column: %v", err)
	}
	if _, err := app.DB.Exec(`ALTER TABLE _benmore_users ADD COLUMN bio TEXT DEFAULT ''`); err != nil {
		t.Fatalf("add bio column: %v", err)
	}

	// User directory is off: unauthenticated requests must get 404, not 401.
	for _, p := range []string{"/api/_auth/users", "/api/_auth/users/1"} {
		w := bearerJSONRequest(mux, http.MethodGet, p, "", nil)
		if w.Code != http.StatusNotFound {
			t.Fatalf("anon GET %s when directory=off: got %d %s, want 404", p, w.Code, w.Body.String())
		}
	}

	uid, sess := insertUserWithSession(t, app, "alice@test.com", "user")

	// Non-scalar profile field values must return 400, not 500.
	for _, body := range []map[string]any{
		{"bio": map[string]any{"nested": true}},
		{"bio": []any{"a", "b"}},
	} {
		w := bearerJSONRequest(mux, http.MethodPatch, "/api/_auth/profile", sess, body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("PATCH profile non-scalar %v: got %d %s, want 400", body, w.Code, w.Body.String())
		}
	}

	// SQL-keyword editable column ("order") must be quoted properly and succeed.
	w := bearerJSONRequest(mux, http.MethodPatch, "/api/_auth/profile", sess, map[string]any{"order": "priority-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH profile keyword column: got %d %s, want 200", w.Code, w.Body.String())
	}
	var gotOrder string
	if err := app.DB.QueryRow(`SELECT "order" FROM _benmore_users WHERE id = ?`, uid).Scan(&gotOrder); err != nil || gotOrder != "priority-1" {
		t.Fatalf("stored order = %q (err=%v), want priority-1", gotOrder, err)
	}
}

func TestJobsPresenceXLSXAndWebhooks(t *testing.T) {
	app, mux := buildAppFromSources(t, `
model Note {
  id    Int    @id @default(autoincrement())
  title String
}
`, "name: misc-app\nauth:\n  enabled: true\n",
		"ENCRYPTION_KEY: \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n")
	_, adminSess := insertUserWithSession(t, app, "admin@test.com", "admin")

	// 1. Presence: slug length bound on GET and consistent EffectiveHasGroup("0").
	longSlug := strings.Repeat("a", 201)
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_presence?slug="+longSlug, adminSess, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/_presence with 201-char slug: got %d %s, want 400", w.Code, w.Body.String())
	}
	groupedApp := &App{Group: &GroupConfig{Key: "org_id"}}
	if got := presenceKey(groupedApp, &Session{GroupID: "0"}, "room:1"); got != "room:1" {
		t.Fatalf("presenceKey(group=0) = %q, want bare room:1", got)
	}

	// Presence DB error must return 500, not 200 with members: null.
	if _, err := app.DB.Exec(`DROP TABLE _benmore_presence`); err != nil {
		t.Fatalf("drop presence: %v", err)
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_presence?slug=room:1", adminSess, nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/_presence with missing table: got %d %s, want 500", w.Code, w.Body.String())
	}

	// 2. Jobs DB error must return 500, not 404.
	if _, err := app.DB.Exec(`DROP TABLE _benmore_jobs`); err != nil {
		t.Fatalf("drop jobs: %v", err)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/_jobs/1/status"},
		{http.MethodGet, "/api/_jobs/1"},
		{http.MethodPost, "/api/_jobs/1/retry"},
	} {
		if w := bearerJSONRequest(mux, tc.method, tc.path, adminSess, nil); w.Code != http.StatusInternalServerError {
			t.Fatalf("%s %s with missing table: got %d %s, want 500", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// 3. XLSX: "-", ".", "-." must not be written as corrupt numeric <v> cells.
	rawXLSX, err := WriteXLSXSheets([]XLSXSheet{{
		Name:    "Sheet1",
		Headers: []string{"val"},
		Rows:    [][]string{{"-"}, {"."}, {"-."}, {"42.5"}},
	}})
	if err != nil {
		t.Fatalf("WriteXLSXSheets: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(rawXLSX), int64(len(rawXLSX)))
	if err != nil {
		t.Fatalf("open xlsx zip: %v", err)
	}
	var sheetXML string
	for _, f := range zr.File {
		if f.Name == "xl/worksheets/sheet1.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open sheet1.xml: %v", err)
			}
			b, _ := io.ReadAll(rc)
			rc.Close()
			sheetXML = string(b)
		}
	}
	for _, bad := range []string{"<v>-</v>", "<v>.</v>", "<v>-.</v>"} {
		if strings.Contains(sheetXML, bad) {
			t.Fatalf("sheet1.xml emitted corrupt numeric cell %s:\n%s", bad, sheetXML)
		}
	}
	if !strings.Contains(sheetXML, "<v>42.5</v>") {
		t.Fatalf("sheet1.xml missing valid numeric cell 42.5:\n%s", sheetXML)
	}

	// 4. Webhooks: empty host URL rejected with 400, and form-encoded POST works.
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_webhooks", adminSess, map[string]any{"url": "https://", "secret": "my-secret-value-1234"}); w.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/_webhooks with empty host: got %d %s, want 400", w.Code, w.Body.String())
	}
	form := url.Values{"url": {"https://93.184.216.34/form"}, "secret": {"form-secret-value-1234"}}
	req := httptest.NewRequest(http.MethodPost, "/api/_webhooks", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+adminSess)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("form POST /api/_webhooks: got %d %s, want 201", rec.Code, rec.Body.String())
	}
}
