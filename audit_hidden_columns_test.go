//go:build !cli

package main

import (
	"net/http"
	"strings"
	"testing"
)

// /api/_audit, get_audit_log and the audit shipper hand out audit old/new
// values, so hidden columns (`*_secret`, `*_token`, their `old_*` change
// deltas) are recorded as changed, never by value.
func TestAuditLogRedactsHiddenColumns(t *testing.T) {
	app, mux, admin, cleanup := adminPanelApp(t)
	defer cleanup()
	EnsureAuditLogTable(app.DB)
	app.Tables = append(app.Tables, Table{Name: "integrations", Columns: []Column{
		{Name: "id"}, {Name: "user_id"}, {Name: "name", Type: "TEXT"}, {Name: "api_secret", Type: "TEXT"}, {Name: "refresh_token", Type: "TEXT"},
	}})
	oldRow := map[string]any{"id": 1, "name": "stripe", "api_secret": "sk-old-secret", "refresh_token": "rt-old"}
	newRow := map[string]any{"id": 1, "name": "stripe2", "api_secret": "sk-new-secret", "refresh_token": "rt-new",
		"old_api_secret": "sk-old-secret", "old_name": "stripe"}
	LogAudit(app, "update", "integrations", "1", &Session{UserID: 1, Email: "boss@example.com"}, oldRow, newRow)
	LogAudit(app, "update", "_benmore_users", "2", &Session{UserID: 1, Email: "boss@example.com"},
		map[string]any{"password_hash": "$2a$12$hashvalue", "email": "victim@example.com"}, nil)

	if newRow["api_secret"] != "sk-new-secret" || oldRow["refresh_token"] != "rt-old" {
		t.Fatalf("LogAudit modified the caller's rows: %v %v", oldRow, newRow)
	}
	rec := crudScopeRequest(t, mux, http.MethodGet, "/api/_audit", admin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/_audit: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"sk-old-secret", "sk-new-secret", "rt-old", "rt-new", "hashvalue"} {
		if strings.Contains(body, secret) {
			t.Errorf("audit log serves hidden value %q: %s", secret, body)
		}
	}
	for _, want := range []string{"stripe2", `\"old_name\":\"stripe\"`, `\"api_secret\":\"[hidden]\"`, `\"old_api_secret\":\"[hidden]\"`, "victim@example.com"} {
		if !strings.Contains(body, want) {
			t.Errorf("audit log lost %s: %s", want, body)
		}
	}
}

// app.yaml audit: mask: records a column as changed without its value, in the
// row and in its old_ delta; every other column, and the entry, stay.
func TestAuditMaskHidesTheNamedColumns(t *testing.T) {
	app, mux, admin, cleanup := adminPanelApp(t)
	defer cleanup()
	EnsureAuditLogTable(app.DB)
	app.Design = designFromAppYAML(map[string]any{"audit": map[string]any{"mask": map[string]any{"Patients": []any{"Diagnosis_Note"}}}})
	row := map[string]any{"id": 1, "diagnosis_note": "private text", "old_diagnosis_note": "earlier text", "ward": "north"}
	LogAudit(app, "update", "patients", "1", nil, row, row)
	LogAudit(app, "update", "wards", "1", nil, nil, map[string]any{"diagnosis_note": "other table"})
	body := crudScopeRequest(t, mux, http.MethodGet, "/api/_audit", admin, nil).Body.String()
	if strings.Contains(body, "private text") || strings.Contains(body, "earlier text") {
		t.Errorf("the audit log holds a masked value: %s", body)
	}
	for _, want := range []string{`\"diagnosis_note\":\"[hidden]\"`, `\"old_diagnosis_note\":\"[hidden]\"`, `\"ward\":\"north\"`, "other table"} {
		if !strings.Contains(body, want) {
			t.Errorf("the audit log lost %s: %s", want, body)
		}
	}
	if row["diagnosis_note"] != "private text" {
		t.Error("the caller's row was changed")
	}
}

func TestAuditMaskSectionIsCheckedWhenWritten(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", "model Patient {\n  id Int @id @default(autoincrement())\n  diagnosisNote String?\n}\n")
	for section, want := range map[string]string{
		"{ mask: { patients: [diagnosis_note] } }":                   "",
		"{ mask: { patients: [diagnosis_note] }, exclude: [wards] }": "audit.exclude is not read",
		"{ mask: { patients: [diagnosis] } }":                        `audit.mask.patients names "diagnosis"`,
		"{ mask: { patient: [diagnosis_note] } }":                    `audit.mask names the table "patient"`,
		"{ mask: { patients: diagnosis_note } }":                     "audit.mask.patients must be a list",
		"{ mask: [patients] }":                                       "audit.mask must be a mapping",
		"off":                                                        "audit must be a mapping",
	} {
		content := "site_name: Clinic\naudit: " + section + "\n"
		got := ValidateOnWriteIn(dir, "app.yaml", content)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", section, got, want)
		}
		// A deployed file with the same section still loads.
		if _, _, err := parseAppConfigDocument([]byte(content)); err != nil {
			t.Errorf("%s: the load refuses it: %v", section, err)
		}
	}
}
