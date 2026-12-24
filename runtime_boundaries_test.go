//go:build !cli

package main

import (
	"crypto/hmac"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRuntimeKeyPersistence(t *testing.T) {
	old, ephemeral := appEncryptionKey, appEncryptionKeyEphemeral
	t.Cleanup(func() { appEncryptionKey, appEncryptionKeyEphemeral = old, ephemeral })
	dir := t.TempDir()
	path := filepath.Join(dir, "env.yaml")
	if err := os.WriteFile(path, []byte("# ENCRYPTION_KEY: placeholder\nPII_ENCRYPTION_KEY: unrelated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &EncryptedFieldConfig{Fields: map[string][]EncryptedFieldDef{"notes": {{Column: "body"}}}}
	if err := initFieldEncryption(dir, cfg, ""); err != nil {
		t.Fatal(err)
	}
	vars, err := readAppEnv(dir)
	if err != nil || len(vars["ENCRYPTION_KEY"]) != 64 || vars["PII_ENCRYPTION_KEY"] != "unrelated" {
		t.Fatal("missing or damaged environment after initialization")
	}
	db := filepath.Join(dir, "data.db")
	first := cryptoKeysForDBPath(db)
	if first == nil || first.ephemeral {
		t.Fatal("expected verified persistent key")
	}
	if err := initFieldEncryption(dir, cfg, vars["ENCRYPTION_KEY"]); err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(first.aes, cryptoKeysForDBPath(db).aes) {
		t.Fatal("key changed after restart")
	}
	if err := initFieldEncryption(dir, cfg, ""); err == nil {
		t.Fatal("a different existing key was accepted as the generated key")
	}
}

func TestRuntimeMemberColumn(t *testing.T) {
	app := memberOfTestApp()
	app.Tables[1].Columns[1].Name = "roomId"
	r := parseMemberOf("member-of:room_members(roomid,memberid)")
	if got, ok := r.joinTarget(app, "messages"); !ok || got != "roomId" {
		t.Fatalf("membership check must read the stored column, got %q", got)
	}
}

func TestRuntimeLoginNamespace(t *testing.T) {
	for _, key := range []string{"mfa:7", "otp:member", "ip:127.0.0.1", "password-change:7", "login:name"} {
		if loginAttemptKey(" "+strings.ToUpper(key)+" ") == key || loginAttemptKey(key) == loginAttemptKey("login:"+key) {
			t.Fatal("counter key collision")
		}
	}
	if loginAttemptKey("Member@Example.org") != "member@example.org" {
		t.Fatal("ordinary account lost its existing counter")
	}
	app := signupLimitFixture(t, nil)
	const email = "existing@example.org"
	mustExec(t, app.DB, "INSERT INTO _benmore_users (username,email,verified) VALUES ('member','existing@example.org',1)")
	recordLoginAttempt(app.DB, email, false)
	w := postSignup(app, email, "192.0.2.7:1234")
	if strings.Contains(w.Body.String(), "already exists") {
		t.Fatal("sign-up disclosed the existing address")
	}
	var n int
	if err := app.DB.QueryRow("SELECT count(*) FROM _benmore_login_attempts WHERE email=?", email).Scan(&n); err != nil || n != 1 {
		t.Fatalf("signup changed login history: %d, %v", n, err)
	}
}

func TestRuntimeMarkdownMedia(t *testing.T) {
	for _, content := range []string{"text/plain", "application/json"} {
		r := httptest.NewRequest("POST", "/_internal/markdown", strings.NewReader(`{"text":"hello"}`))
		r.Header.Set("Content-Type", content)
		want := http.StatusUnsupportedMediaType
		if content == "application/json" {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			want = http.StatusForbidden
		}
		w := httptest.NewRecorder()
		handleMarkdownRender(w, r, &App{})
		if w.Code != want {
			t.Fatalf("markdown %s returned %d", content, w.Code)
		}
	}
	const key = "uploads/private/contract.txt"
	if _, err := (&S3Storage{}).Save(key, strings.NewReader("note")); err != errPrivateBucketUpload {
		t.Fatal("unprotected storage should decline before attempting upload")
	}
	if privateBucketUpload("private/instance/uploads/private/x") || privateBucketUpload("uploads/files/x") {
		t.Fatal("managed or public upload refused")
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	if _, err := (&LocalStorage{Dir: dir}).Save(key, strings.NewReader("note")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{key, "uploads", "uploads/private"} {
		st, err := os.Stat(filepath.Join(dir, p))
		if err != nil || st.Mode().Perm()&0077 != 0 {
			t.Fatalf("upload %s not owner-only", p)
		}
	}
}
