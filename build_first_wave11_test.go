//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestWave11MFAVerifyLocksOutRepeatedWrongCodes(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	EnsureUsersTable(app.DB)
	EnsureSessionsTable(app.DB)
	EnsureLoginAttemptsTable(app.DB)
	mux := http.NewServeMux()
	RegisterMFARoutes(mux, app)

	hash, _ := bcrypt.GenerateFromPassword([]byte("Correct-Horse-1"), bcrypt.MinCost)
	res, err := app.DB.Exec(`INSERT INTO _benmore_users (username, email, password_hash, verified) VALUES ('mfauser', 'mfa@example.test', ?, 1)`, string(hash))
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	sid := CreateSession(app.DB, uid, "mfa@example.test", "", time.Hour)

	// Start MFA setup so a pending TOTP secret exists.
	setupReq := httptest.NewRequest(http.MethodPost, "/api/_auth/mfa/setup", strings.NewReader(`{"password":"Correct-Horse-1"}`))
	setupReq.Header.Set("Authorization", "Bearer "+sid)
	setupReq.Header.Set("Content-Type", "application/json")
	setupRec := httptest.NewRecorder()
	mux.ServeHTTP(setupRec, setupReq)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("mfa setup returned %d: %s", setupRec.Code, setupRec.Body.String())
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupBody); err != nil || setupBody.Secret == "" {
		t.Fatalf("unexpected setup body: %s", setupRec.Body.String())
	}

	// Send wrong codes until the account's MFA lockout triggers (429).
	wrong := "000000"
	if GenerateTOTP(setupBody.Secret) == wrong {
		wrong = "999999"
	}
	locked := false
	for i := 0; i < 12; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/_auth/mfa/verify", strings.NewReader(`{"code":"`+wrong+`"}`))
		req.Header.Set("Authorization", "Bearer "+sid)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			locked = true
			break
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d returned %d, want 403 or 429: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if !locked {
		t.Fatal("POST /api/_auth/mfa/verify never locked out repeated wrong TOTP codes")
	}

	// Even a valid code must be refused with 429 while locked out.
	validReq := httptest.NewRequest(http.MethodPost, "/api/_auth/mfa/verify", strings.NewReader(`{"code":"`+GenerateTOTP(setupBody.Secret)+`"}`))
	validReq.Header.Set("Authorization", "Bearer "+sid)
	validReq.Header.Set("Content-Type", "application/json")
	validRec := httptest.NewRecorder()
	mux.ServeHTTP(validRec, validReq)
	if validRec.Code != http.StatusTooManyRequests {
		t.Fatalf("valid code during lockout returned %d, want 429", validRec.Code)
	}
}
