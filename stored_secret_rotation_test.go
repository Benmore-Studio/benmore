//go:build !cli

package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Rotating an app's key must not cut off its webhook subscriptions or its
// users' connected accounts, in an app that encrypts nothing else too.
func TestKeyRotationKeepsWebhookSecretsAndOAuthTokens(t *testing.T) {
	dir := webhookDurabilityFixture(t, false)
	app, err := startServedApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	_, token, _ := loginTestUser(app, "owner@example.com", "admin")
	var uid int64
	if err := app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'owner@example.com'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterWebhookRoutes(mux, app)
	rec := webhookAPI(t, mux, "POST", "/api/_webhooks", token, map[string]any{
		"url": webhookDurableURL, "secret": webhookDurableSecret, "tables": "notes", "events": "insert",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create subscription = %d %s", rec.Code, rec.Body.String())
	}
	EnsureOAuthTokensTable(app.DB)
	StoreOAuthToken(app.DB, uid, "google", "access-1", "refresh-1", "Bearer", 0, "email")
	// Sealed under a key this app lost earlier.
	lost, err := fieldEncryptWithKey(bytesKey(0x55), "gone")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`INSERT INTO _benmore_webhooks (user_id, url, secret, active) VALUES (?, ?, ?, 0)`, uid, webhookDurableURL, lost); err != nil {
		t.Fatal(err)
	}

	planned, err := RotateEncryptionKey(app, "", true)
	if err != nil || planned != 4 {
		t.Fatalf("dry run counts %d values, %v; want 4", planned, err)
	}
	old := append([]byte(nil), cryptoKeysForDBPath(filepath.Join(dir, "data.db")).aes...)
	moved, err := RotateEncryptionKey(app, strings.Repeat("n", 40), false)
	if err != nil || moved != 3 {
		t.Fatalf("rotation moved %d values, %v; want 3", moved, err)
	}

	if got := GetOAuthToken(app.DB, dir, uid, "google"); got != "access-1" {
		t.Errorf("access token after the rotation = %q", got)
	}
	var refresh, kept string
	if err := app.DB.QueryRow(`SELECT refresh_token FROM _benmore_oauth_tokens`).Scan(&refresh); err != nil {
		t.Fatal(err)
	}
	if plain, err := fieldDecryptForDB(app.DB, refresh); err != nil || plain != "refresh-1" {
		t.Errorf("refresh token after the rotation = %q, %v", plain, err)
	}
	if _, err := fieldDecryptCtx(old, "", refresh); err == nil {
		t.Error("the old key still opens the refresh token")
	}
	if err := app.DB.QueryRow(`SELECT secret FROM _benmore_webhooks WHERE active = 0`).Scan(&kept); err != nil || kept != lost {
		t.Errorf("the value nobody can open was changed: %v", err)
	}

	got := webhookReceiver(t)
	EnsureJobsTable(app.DB)
	if err := enqueueWebhookSubscriptionsTx(app.DB, app, "insert", "notes", map[string]any{"id": 1, "title": "after rotation"}, nil); err != nil {
		t.Fatal(err)
	}
	FlushJobs(app)
	select {
	case d := <-got:
		checkSubscriptionSignature(t, d, webhookDurableSecret)
	case <-time.After(5 * time.Second):
		t.Fatal("no delivery after the rotation")
	}
}

// A value sealed while a rotation holds the write lock is stored after it, so
// it has to be sealed under the new key: the old one opens nothing any more.
func TestSecretsStoredBehindARotationUseTheNewKey(t *testing.T) {
	dir := webhookDurabilityFixture(t, false)
	app, err := startServedApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	hash, err := bcrypt.GenerateFromPassword([]byte(fixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	_, token, _ := loginTestUser(app, "owner@example.com", "admin")
	mustExec(t, app.DB, `UPDATE _benmore_users SET password_hash = '`+string(hash)+`' WHERE email = 'owner@example.com'`)
	session := GetSessionFromDB(app.DB, token)
	mux := http.NewServeMux()
	RegisterWebhookRoutes(mux, app)
	RegisterMFARoutes(mux, app)
	EnsureOAuthTokensTable(app.DB)
	StoreOAuthToken(app.DB, session.UserID, "google", "access-1", "refresh-1", "Bearer", 3600, "email")
	var stored string
	if err := app.DB.QueryRow(`SELECT access_token FROM _benmore_oauth_tokens`).Scan(&stored); err != nil {
		t.Fatal(err)
	}

	// The rotation: the write lock, the token it seals again, the swap.
	newKey := bytesKey(0x66)
	tx, err := app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	resealed, err := fieldEncryptWithKey(newKey, "access-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE _benmore_oauth_tokens SET access_token = ?`, resealed); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for _, store := range []func(){
		func() {
			storeRefreshedOAuthToken(app.DB, session.UserID, "google", stored, "access-1", oauthRefreshResult{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresIn: 3600})
		},
		func() {
			StoreOAuthToken(app.DB, session.UserID, "github", "gh-access", "gh-refresh", "Bearer", 3600, "")
		},
		func() {
			if rec := webhookAPI(t, mux, "POST", "/api/_webhooks", token, map[string]any{"url": webhookDurableURL, "secret": webhookDurableSecret, "tables": "notes", "events": "insert"}); rec.Code != http.StatusCreated {
				t.Errorf("create subscription = %d %s", rec.Code, rec.Body.String())
			}
		},
		func() {
			if rec := webhookAPI(t, mux, "POST", "/api/_auth/mfa/setup", token, map[string]any{"password": fixturePassword}); rec.Code != http.StatusOK {
				t.Errorf("mfa setup = %d %s", rec.Code, rec.Body.String())
			}
		},
	} {
		wait.Add(1)
		go func() { defer wait.Done(); store() }()
	}
	time.Sleep(1500 * time.Millisecond) // all four wait for the lock (backup codes take a second to hash)
	RegisterDBEncryptionKey(filepath.Join(dir, "data.db"), newKey)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	wait.Wait()

	for what, query := range map[string]string{
		"access-2":           `SELECT access_token FROM _benmore_oauth_tokens WHERE provider = 'google'`,
		"refresh-2":          `SELECT refresh_token FROM _benmore_oauth_tokens WHERE provider = 'google'`,
		"gh-access":          `SELECT access_token FROM _benmore_oauth_tokens WHERE provider = 'github'`,
		"gh-refresh":         `SELECT refresh_token FROM _benmore_oauth_tokens WHERE provider = 'github'`,
		webhookDurableSecret: `SELECT secret FROM _benmore_webhooks`,
	} {
		var sealed string
		if err := app.DB.QueryRow(query).Scan(&sealed); err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if plain, err := fieldDecryptCtx(newKey, "", sealed); err != nil || plain != what {
			t.Errorf("%s is stored as something the new key opens to %q, %v", what, plain, err)
		}
	}
	var totp string
	if err := app.DB.QueryRow(`SELECT totp_secret FROM _benmore_users WHERE id = ?`, session.UserID).Scan(&totp); err != nil {
		t.Fatal(err)
	}
	if _, err := openTOTPSecret(app.DB, totp); err != nil {
		t.Errorf("the second factor being set up: %v", err)
	}
}
