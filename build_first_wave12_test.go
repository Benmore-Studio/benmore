//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWave12CreateAPITokenRejectsWhitespaceOnlyName(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	EnsureUsersTable(app.DB)
	EnsureSessionsTable(app.DB)
	EnsureAPITokensTable(app.DB)
	res, err := app.DB.Exec(`INSERT INTO _benmore_users (username, email, password_hash, verified) VALUES ('tokuser', 'tok@example.test', 'x', 1)`)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	sid := CreateSession(app.DB, uid, "tok@example.test", "", time.Hour)

	req := httptest.NewRequest(http.MethodPost, "/api/_auth/api-tokens", strings.NewReader(`{"name":"   \t ","scopes":"*"}`))
	req.Header.Set("Authorization", "Bearer "+sid)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handleCreateAPIToken(rec, req, app)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("whitespace-only token name returned %d, want 400: %s", rec.Code, rec.Body.String())
	}
}
