//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What a rotation cannot re-seal must still open after it: an audit entry's
// encrypted values, and what the app's own SQL sealed in a column
// encrypted.yaml does not name.
func TestValuesARotationLeavesBehindStillOpen(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "")
	os.Unsetenv("ENCRYPTION_KEY")
	dir := writeApp(t, map[string]string{
		"app.yaml":       "site_name: Retired keys\n",
		"schema.sql":     "CREATE TABLE people (id INTEGER PRIMARY KEY, ssn TEXT, memo TEXT);\n",
		"encrypted.yaml": "tables:\n  people:\n    fields: [ssn]\n",
		"env.yaml":       "ENCRYPTION_KEY: " + strings.Repeat("first-key-", 5) + "\n",
	})
	app, err := startServedApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { app.Shutdown() }()
	firstKey := append([]byte(nil), cryptoKeyForQuerier(app.DB)...)
	LogAudit(app, "update", "people", "1", nil, map[string]any{"ssn": "111-first"}, map[string]any{"ssn": "222-first"})
	mustExec(t, app.DB, `INSERT INTO people (id, ssn, memo) VALUES (1, '222-first', benmore_encrypt('memo-first'))`)
	logged := func() (out string) {
		if err := app.DB.QueryRow(`SELECT group_concat(COALESCE(old_values,'') || COALESCE(new_values,''), '|') FROM _benmore_audit_log WHERE table_name = 'people'`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	entries := logged()
	check := func(when string) {
		t.Helper()
		for query, want := range map[string]string{
			`SELECT json_extract(old_values, '$.ssn') AS v FROM _benmore_audit_log WHERE table_name = 'people'`:                  "111-first",
			`SELECT benmore_decrypt(json_extract(new_values, '$.ssn')) AS v FROM _benmore_audit_log WHERE table_name = 'people'`: "222-first",

			`SELECT memo AS v FROM people WHERE id = 1`: "memo-first",
			`SELECT ssn AS v FROM people WHERE id = 1`:  "222-first",
		} {
			rows, err := QueryRows(app.DB, query)
			if err != nil || len(rows) != 1 || rows[0]["v"] != want {
				t.Errorf("%s: %s = %v, %v; want %s", when, query, rows, err, want)
			}
		}
		if logged() != entries {
			t.Errorf("%s: the audit log was rewritten", when)
		}
	}
	restart := func() {
		t.Helper()
		app.Shutdown()
		dbCryptoRegistry.Delete(canonicalDBPath(filepath.Join(dir, "data.db")))
		retiredKeys.Clear()
		if app, err = startServedApp(dir); err != nil {
			t.Fatal(err)
		}
	}
	check("before a rotation")
	for _, name := range []string{"second", "third"} {
		if _, err := RotateEncryptionKey(app, strings.Repeat(name+"-key-", 6), false); err != nil {
			t.Fatal(err)
		}
		check("after the " + name + " key")
		restart()
		check("after the " + name + " key and a restart")
	}
	rotateAndDie(t, app)
	restart()
	check("after a rotation cut short")

	// No query hands out a kept key, and none is stored readable.
	rows, err := QueryRows(app.DB, `SELECT id, sealed FROM _benmore_retired_keys`)
	if err != nil || len(rows) != 3 {
		t.Fatalf("kept keys: %v, %v; want 3", rows, err)
	}
	for _, r := range rows {
		if r["sealed"] != decryptFailMask {
			t.Errorf("a query opened a kept key: %v", r["sealed"])
		}
	}
	if _, err := QueryRows(app.DB, `SELECT benmore_decrypt(sealed) AS v FROM _benmore_retired_keys`); err == nil {
		t.Error("benmore_decrypt opened a kept key")
	}

	// A kept key opens nothing that is bound to a column: those values moved.
	bound, err := fieldEncryptCtx(firstKey, "people", "ssn", "planted")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := openSealedValue(cryptoKeyForQuerier(app.DB), "", bound); err == nil {
		t.Errorf("a kept key opened a column's value: %q", plain)
	}
	// Nor does it open anything for an app under another key.
	loose, err := fieldEncryptWithKey(firstKey, "loose")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := openSealedValue(bytesKey(0x21), "", loose); err == nil {
		t.Errorf("another app's key opened it: %q", plain)
	}
}
