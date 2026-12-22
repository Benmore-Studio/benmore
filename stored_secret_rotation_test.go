//go:build !cli

package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
