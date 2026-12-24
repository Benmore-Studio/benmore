//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var cutShortKey = strings.Repeat("rotated-key-", 6)

// rotateAndDie commits a rotation in a process that ends right after it.
func rotateAndDie(t *testing.T, app *App) {
	t.Helper()
	old := rotationCommitted
	t.Cleanup(func() { rotationCommitted = old })
	rotationCommitted = func() { panic("the process ends here") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the rotation did not commit")
			}
		}()
		_, _ = RotateEncryptionKey(app, cutShortKey, false)
	}()
	rotationCommitted = old
}

// The data moves to the new key, and the process ends before the key is saved.
// The next start must read the data, and save the key for the start after it.
func TestStartAfterACutShortKeyRotationReadsTheData(t *testing.T) {
	f := newBlindRotationFixture(t)
	f.seed(t)
	dir := f.app.Dir
	before, err := readAppEnv(dir)
	if err != nil || before["ENCRYPTION_KEY"] == "" {
		t.Fatalf("no first key: %v", err)
	}
	rotateAndDie(t, f.app)
	if left, err := readAppEnv(dir); err != nil || left["ENCRYPTION_KEY"] != before["ENCRYPTION_KEY"] {
		t.Fatalf("the fixture is not cut short: %v", err)
	}
	if left, _ := readAppEnv(dir); left[nextEncryptionKeyEntry] != "" {
		t.Error("the app's flows and templates can read the staged key")
	}
	var sealed string
	if err := f.app.DB.QueryRow("SELECT ssn FROM patients WHERE ssn IS NOT NULL LIMIT 1").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	f.app.Shutdown()

	for _, start := range []string{"first", "second"} {
		app, err := loadApp(dir)
		if err != nil {
			t.Fatalf("%s start: %v", start, err)
		}
		if plain, err := fieldDecryptWithKey(cryptoKeyForQuerier(app.DB), sealed); err != nil || plain == "" {
			t.Errorf("%s start cannot read the data: %v", start, err)
		}
		app.Shutdown()
		file, err := os.ReadFile(filepath.Join(dir, "env.yaml"))
		if err != nil || strings.Contains(string(file), nextEncryptionKeyEntry) || !strings.Contains(string(file), cutShortKey) {
			t.Errorf("%s start did not save the key: %v", start, err)
		}
	}
}

// A staged key whose rotation never committed is not the data's key.
func TestStagedKeyWithoutACommitIsIgnored(t *testing.T) {
	f := newBlindRotationFixture(t)
	f.seed(t)
	dir := f.app.Dir
	if _, err := RotateEncryptionKey(f.app, cutShortKey, false); err != nil {
		t.Fatal(err)
	}
	if err := stageNextEnvYamlKey(dir, strings.Repeat("never-used-", 6)); err != nil {
		t.Fatal(err)
	}
	f.app.Shutdown()
	app, err := loadApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	if app.environment["ENCRYPTION_KEY"] != cutShortKey {
		t.Fatal("a start took a key no data is under")
	}
}

// A rotation that fails leaves the old key, the data, and no staged key.
func TestFailedKeyRotationLeavesNoStagedKey(t *testing.T) {
	f := newBlindRotationFixture(t)
	f.seed(t)
	mustExec(t, f.app.DB, `CREATE TRIGGER refuse_audit BEFORE INSERT ON _benmore_audit_log BEGIN SELECT RAISE(ABORT, 'disk fault'); END`)
	if _, err := RotateEncryptionKey(f.app, cutShortKey, false); err == nil {
		t.Fatal("the rotation did not fail")
	}
	file, err := os.ReadFile(filepath.Join(f.app.Dir, "env.yaml"))
	if err != nil || strings.Contains(string(file), cutShortKey) {
		t.Fatalf("the key of a failed rotation stays in env.yaml: %v", err)
	}
	f.expectFound(t, "after the failed rotation")
}

// Without a place to keep the new key, nothing is re-encrypted.
func TestKeyRotationNeedsAPlaceForTheKey(t *testing.T) {
	f := newBlindRotationFixture(t)
	f.seed(t)
	// A directory in the file's place cannot be replaced by a file.
	env := filepath.Join(f.app.Dir, "env.yaml")
	_ = os.Remove(env)
	if err := os.MkdirAll(filepath.Join(env, "held"), 0o755); err != nil {
		t.Fatal(err)
	}
	w := crudScopeRequest(t, f.mux, http.MethodPost, "/api/_internal/encryption/rotate", f.admin, map[string]any{"new_key": cutShortKey, "confirm": true})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "nothing was changed") || strings.Contains(w.Body.String(), "rotated-key-") {
		t.Errorf("answered %d %s", w.Code, w.Body.String())
	}
	if n := gateScalar(t, f.app, "SELECT count(*) FROM _benmore_audit_log WHERE action='encryption_key_rotated'"); n != "0" {
		t.Errorf("%s rotations recorded", n)
	}
	f.expectFound(t, "after the refused rotation")
}

// An app started with a key its stored values were not written under still
// loads and serves, and says so: in its log, and in the admin health report.
func TestStartWithAnotherKeyNamesTheUnreadableColumns(t *testing.T) {
	dir := t.TempDir()
	envYAML := func(seed string) string { return "ENCRYPTION_KEY: " + strings.Repeat(seed, 8) + "\n" }
	writeTestFile(t, dir, "app.yaml", "auth:\n  identifier: email\n")
	writeTestFile(t, dir, "encrypted.yaml", "tables:\n  patients:\n    fields: [ssn, seen_on]\n  visits:\n    fields: [note]\n")
	writeTestFile(t, dir, "schema.prisma", "model Patient {\n  id Int @id @default(autoincrement())\n  ssn String?\n  seenOn DateTime?\n}\nmodel Visit {\n  id Int @id @default(autoincrement())\n  note String?\n}\n")
	admin := ""
	start := func(seed string, seedRows bool) (logged string, status string, check map[string]any) {
		writeTestFile(t, dir, "env.yaml", envYAML(seed))
		var app *App
		logged = captureLog(t, func() {
			var err error
			if app, err = loadApp(dir); err != nil {
				t.Fatalf("the load was refused: %v", err)
			}
		})
		defer app.Shutdown()
		if seedRows {
			admin = seedAdminSession(t, app)
			mustExec(t, app.DB, `INSERT INTO patients (ssn, seen_on) VALUES (NULL, NULL), ('123-45-6789', '2026-01-02 03:04:05')`)
			mustExec(t, app.DB, `INSERT INTO visits (note) VALUES (NULL)`)
		}
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Header.Set("Authorization", "Bearer "+admin)
		rec := httptest.NewRecorder()
		healthHandler(app)(rec, req)
		var body struct {
			Status string                    `json:"status"`
			Checks map[string]map[string]any `json:"checks"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusOK {
			t.Errorf("health: %d %s", rec.Code, rec.Body.String())
		}
		anonymous := httptest.NewRecorder()
		healthHandler(app)(anonymous, httptest.NewRequest(http.MethodGet, "/health", nil))
		if !strings.Contains(anonymous.Body.String(), `"status":"healthy"`) || strings.Contains(anonymous.Body.String(), "patients") {
			t.Errorf("anonymous health: %s", anonymous.Body.String())
		}
		return logged, body.Status, body.Checks["encryption_key"]
	}
	start("first-key-", true)
	if logged, status, check := start("first-key-", false); strings.Contains(logged, "KEY MISMATCH") || status != "healthy" || check != nil {
		t.Errorf("the right key: %s %v\n%s", status, check, logged)
	}
	logged, status, check := start("other-key-", false)
	for _, column := range []string{"patients.ssn", "patients.seen_on"} {
		if !strings.Contains(logged, "ENCRYPTION KEY MISMATCH: "+column+" ") {
			t.Errorf("the log does not name %s:\n%s", column, logged)
		}
	}
	if strings.Contains(logged, "visits.note") || strings.Contains(logged, "123-45-6789") || strings.Contains(logged, "-key-") || strings.Contains(logged, "enc:v") {
		t.Errorf("the log names a column without values, or shows a value or a key:\n%s", logged)
	}
	if columns, _ := check["columns"].([]any); status != "degraded" || check["status"] != "mismatch" || len(columns) != 2 {
		t.Errorf("health = %s %v", status, check)
	}
}
