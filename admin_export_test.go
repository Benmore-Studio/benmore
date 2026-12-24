//go:build !cli

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

// GET /api/_admin/export hands an admin console the app's own tables as CSV:
// encrypted columns masked, hidden columns and soft-deleted rows left out,
// the export in the audit log and in the read audit.
func TestAdminExportZipsTheAppsTables(t *testing.T) {
	app := newCrudScopeApp(t)
	EnsureAuditLogTable(app.DB)
	mustExec(t, app.DB, `CREATE TABLE patients (id INTEGER PRIMARY KEY, name TEXT, diagnosis TEXT, portal_token TEXT, balance INTEGER, deleted_at DATETIME)`)
	mustExec(t, app.DB, `INSERT INTO patients VALUES (1, '=cmd()', 'sealed-text', 'tok-1', -5, NULL), (2, 'Binned', NULL, 'tok-2', 1, '2026-01-01 00:00:00')`)
	app.Tables = append(app.Tables, Table{Name: "patients", Columns: []Column{{Name: "id"}, {Name: "name", Type: "TEXT"}, {Name: "diagnosis", Type: "TEXT"},
		{Name: "portal_token", Type: "TEXT"}, {Name: "balance", Type: "INTEGER"}, {Name: "deleted_at", Type: "DATETIME"}}})
	app.Encrypted = &EncryptedFieldConfig{Fields: map[string][]EncryptedFieldDef{"patients": {{Column: "diagnosis", Roles: []string{"admin"}}}}}
	app.Design = &DesignConfig{Auth: map[string]string{"read_audit": "patients"}, Features: parseFeaturesConfig(map[string]any{})}
	app.Paths = DiscoverAuthPaths(nil)
	mux := buildAppMux(app, true, "http://localhost")
	InitReadAudit(app, false)
	admin := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")
	const path = "/api/_admin/export"

	w := crudScopeRequest(t, mux, http.MethodGet, path, admin, nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("export = %d %s %s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range archive.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(r)
		files[f.Name] = string(body)
	}
	if want := "id,name,diagnosis,balance,deleted_at\n1,'=cmd(),****,-5,\n"; files["patients.csv"] != want {
		t.Errorf("patients.csv = %q, want %q", files["patients.csv"], want)
	}
	if !strings.Contains(files["records.csv"], "org-a") || !strings.Contains(files["records.csv"], "org-b") {
		t.Errorf("records.csv = %q, want every tenant's rows", files["records.csv"])
	}
	for name := range files {
		if strings.HasPrefix(name, "_benmore_") {
			t.Errorf("the export holds the framework table %s", name)
		}
	}
	var logged string
	if err := app.DB.QueryRow(`SELECT user_email || ' ' || new_values FROM _benmore_audit_log WHERE action = 'data_export'`).Scan(&logged); err != nil ||
		!strings.Contains(logged, "admin@example.com") || !strings.Contains(logged, `"patients":1`) || strings.Contains(logged, "cmd") {
		t.Errorf("audit row = %q, %v", logged, err)
	}
	FlushReadAudit(app)
	var reads int
	if err := app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_read_audit WHERE table_name = 'patients' AND query_type = 'admin_export'`).Scan(&reads); err != nil || reads != 1 {
		t.Errorf("%d read events: %v", reads, err)
	}

	refused := func(name, session string, want int) {
		t.Helper()
		if w := crudScopeRequest(t, mux, http.MethodGet, path, session, nil); w.Code != want {
			t.Errorf("%s: %d %.200s, want %d", name, w.Code, w.Body.String(), want)
		}
	}
	refused("signed out", "", http.StatusUnauthorized)
	refused("not an admin", createCrudScopeSession(t, app, "user@example.com", "user", "org-a", ""), http.StatusForbidden)
	refused("an admin acting as a tenant", createCrudScopeSession(t, app, "acting@example.com", "admin", "", "org-a"), http.StatusForbidden)
	adminExports.Store(app, struct{}{})
	refused("a second export", admin, http.StatusTooManyRequests)
	adminExports.Delete(app)
	app.Design.Auth["require_mfa_for_roles"] = "nobody"
	app.Design.Compliance = complianceHIPAA
	refused("a hipaa app", admin, http.StatusForbidden)
	app.Design.Compliance = ""
	app.Design.Features = parseFeaturesConfig(map[string]any{"exports": false})
	refused("exports switched off", admin, http.StatusNotFound)
}

// The export stops at its size instead of filling the disk.
func TestAdminExportIsBounded(t *testing.T) {
	app := newCrudScopeApp(t)
	var out bytes.Buffer
	_, err := writeAdminExport(t.Context(), &cappedWriter{w: &out, left: 40}, app, &Session{UserID: 1, Role: "admin"})
	if err == nil || !strings.Contains(err.Error(), errAdminExportTooLarge.Error()) || out.Len() > 40 {
		t.Fatalf("wrote %d bytes: %v", out.Len(), err)
	}
}
