//go:build !cli

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// importStatusAfter drives one owner-token import to its terminal state and
// returns the create answer and the final status.
func importStatusAfter(t *testing.T, mux *http.ServeMux, token string, create map[string]any, content string) (int, map[string]any) {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	create["bytes"], create["sha256"] = len(content), hex.EncodeToString(sum[:])
	body, _ := json.Marshal(create)
	call := func(method, path, body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, ownerTokenRequest(method, path, body, token))
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, created := call("POST", "/api/_import", string(body))
	if code != http.StatusOK {
		return code, created
	}
	if want, _ := create["replace"].(bool); created["replace"] != want {
		t.Fatalf("create answered replace %v, want %v", created["replace"], want)
	}
	path := "/api/_import/" + created["import_id"].(string)
	if code, out := call("PUT", path+"/chunk/0", content); code != http.StatusOK {
		t.Fatalf("chunk: %d %v", code, out)
	}
	if code, out := call("POST", path+"/commit", ""); code != http.StatusAccepted {
		t.Fatalf("commit: %d %v", code, out)
	}
	for i := 0; i < 500; i++ {
		if _, st := call("GET", path, ""); st["state"] == importStateCompleted || st["state"] == importStateFailed {
			return http.StatusOK, st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("import did not end")
	return 0, nil
}

func TestImportReportsIgnoredNDJSONKeys(t *testing.T) {
	app, mux, token, cleanup := newOwnedImportApp(t)
	defer cleanup()
	content := `{"sku":"A","qty":1,"colour":"red","id":7}` + "\n" + `{"sku":"B","qty":2,"Qty":3}` + "\n"
	_, st := importStatusAfter(t, mux, token, map[string]any{"table": "products", "format": "ndjson"}, content)
	if st["state"] != importStateCompleted || st["rows_loaded"] != 2.0 {
		t.Fatalf("a file with extra keys must still load: %v", st)
	}
	got := map[string]string{}
	for _, item := range st["ignored_keys"].([]any) {
		entry := item.(map[string]any)
		got[entry["key"].(string)] = entry["reason"].(string)
	}
	if len(got) != 3 || !strings.Contains(got["colour"], "no such column in products") || !strings.Contains(got["id"], "primary key") || !strings.Contains(got["Qty"], "spells it qty") {
		t.Fatalf("ignored_keys = %v", got)
	}
	var audited string
	if err := app.DB.QueryRow(`SELECT new_values FROM _benmore_audit_log WHERE action = 'import'`).Scan(&audited); err != nil || !strings.Contains(audited, "colour") {
		t.Fatalf("audit row = %s (%v)", audited, err)
	}
	_, st = importStatusAfter(t, mux, token, map[string]any{"table": "products", "format": "ndjson"}, `{"sku":"C","qty":1}`)
	if ignored := st["ignored_keys"].([]any); len(ignored) != 0 {
		t.Fatalf("a clean file reports ignored keys: %v", ignored)
	}
	var many strings.Builder
	many.WriteString(`{"sku":"D"`)
	for i := 0; i < 80; i++ {
		many.WriteString(`,"x` + strings.Repeat("y", i) + `":1`)
	}
	many.WriteString("}")
	_, st = importStatusAfter(t, mux, token, map[string]any{"table": "products", "format": "ndjson"}, many.String())
	if ignored := st["ignored_keys"].([]any); len(ignored) != importIgnoredKeysMax+1 {
		t.Fatalf("%d ignored keys listed, want %d and a marker", len(ignored), importIgnoredKeysMax)
	}
}

func TestImportReplaceIsPartOfTheLoad(t *testing.T) {
	app, mux, token, cleanup := newOwnedImportApp(t)
	defer cleanup()
	mustExec(t, app.DB, `INSERT INTO products (sku, qty) VALUES ('old1', 1), ('old2', 2)`)
	mustExec(t, app.DB, `CREATE TABLE parents (id INTEGER PRIMARY KEY, name TEXT)`)
	mustExec(t, app.DB, `CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES Parents(id) ON DELETE CASCADE)`)
	skus := func() string {
		var out string
		if err := app.DB.QueryRow(`SELECT group_concat(sku, ',') FROM (SELECT sku FROM products ORDER BY id)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	replace := func(table, content string) (int, map[string]any) {
		return importStatusAfter(t, mux, token, map[string]any{"table": table, "format": "csv", "replace": true}, content)
	}
	// A load that fails on its last row keeps the rows it would have replaced.
	if _, st := replace("products", "sku,qty\nn1,1\nn2,2,3\n"); st["state"] != importStateFailed || skus() != "old1,old2" {
		t.Fatalf("a failed replace: %v, rows %s", st, skus())
	}
	if _, st := replace("products", "sku,qty\nn1,1\nn2,2\nn3,3\n"); st["state"] != importStateCompleted || skus() != "n1,n2,n3" {
		t.Fatalf("replace: %v, rows %s", st, skus())
	}
	var audited string
	if err := app.DB.QueryRow(`SELECT new_values FROM _benmore_audit_log WHERE action = 'import'`).Scan(&audited); err != nil || !strings.Contains(audited, `"replaced_rows":2`) {
		t.Fatalf("audit row = %s (%v)", audited, err)
	}
	if code, out := replace("parents", "name\nx\n"); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "children references it") {
		t.Fatalf("a referenced table: %d %v", code, out)
	}
	if code, out := importStatusAfter(t, mux, token, map[string]any{"format": "sql", "replace": true}, "SELECT 1"); code != http.StatusBadRequest {
		t.Fatalf("replace with a SQL restore: %d %v", code, out)
	}
	// Without the option the rows are added to.
	if _, st := importStatusAfter(t, mux, token, map[string]any{"table": "products", "format": "csv"}, "sku\nn4\n"); st["state"] != importStateCompleted || skus() != "n1,n2,n3,n4" {
		t.Fatalf("plain import: %v, rows %s", st, skus())
	}
}

func TestImportWaitsForTheWriteLock(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	wait, pause := importBeginWait, importBeginPause
	defer func() { importBeginWait, importBeginPause = wait, pause }()
	importBeginPause = 10 * time.Millisecond
	mustExec(t, app.DB, "PRAGMA busy_timeout=1")
	hold := func() func() {
		tx, err := app.DB.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS held (id INTEGER)"); err != nil {
			t.Fatal(err)
		}
		return func() { _ = tx.Rollback() }
	}
	release := hold()
	importBeginWait = 0
	if tx, err := beginImportTx(app, "test", nil); err == nil {
		_ = tx.Rollback()
		t.Skip("this database lets a second transaction begin")
	} else if !isDatabaseBusyError(err) {
		t.Fatalf("a held lock is not a busy error: %v", err)
	}
	importBeginWait = time.Minute
	stop := make(chan struct{})
	close(stop)
	if _, err := beginImportTx(app, "test", stop); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("a stopping app kept waiting: %v", err)
	}
	time.AfterFunc(100*time.Millisecond, release)
	tx, err := beginImportTx(app, "test", nil)
	if err != nil {
		t.Fatalf("the load did not wait for the lock: %v", err)
	}
	_ = tx.Rollback()
}

// An import's row says completed a moment before its slot is free. The next
// commit waits for the slot then, and is still refused while an import runs.
func TestImportCommitWaitsForAnEndedImport(t *testing.T) {
	app, _, _, cleanup := newOwnedImportApp(t)
	defer cleanup()
	EnsureImportsTable(app)
	flag := importFlagFor(app)
	flag.Store(true)
	time.AfterFunc(60*time.Millisecond, func() { flag.Store(false) })
	if !takeImportSlot(app, flag) {
		t.Fatal("refused, although no import was running and the slot came free")
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_imports (id, table_name, format, gzip, bytes_total, sha256, null_as, state, created_by)
		VALUES ('slot01','products','csv',0,1,'x','','running',1)`)
	started := time.Now()
	if takeImportSlot(app, flag) {
		t.Fatal("took the slot of a running import")
	}
	if waited := time.Since(started); waited > importSlotWait/2 {
		t.Fatalf("a commit beside a running import waited %s to be refused", waited)
	}
	flag.Store(false)
}
