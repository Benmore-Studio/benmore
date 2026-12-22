//go:build !cli

package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mfaCodeAccepted is ValidateMFACode for a test that asks only whether.
func mfaCodeAccepted(db *sql.DB, uid int64, code string) bool {
	ok, _ := ValidateMFACode(db, uid, code)
	return ok
}

// A stored factor that cannot be read is not a wrong code: the person is told
// that the code could not be checked. The attempt still counts, because a
// backup code may have been compared.
func TestUnreadableSecondFactorIsNotAWrongCode(t *testing.T) {
	app, _, uid, _, codes := loginChallengeFixture(t)
	call := func(code string) (int, string) {
		body, _ := json.Marshal(map[string]string{"email": "challenge@example.test", "password": "Original!Password1", "mfa_code": code})
		r := httptest.NewRequest(http.MethodPost, "/api/_auth/token", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handleTokenAuth(w, r, app)
		return w.Code, w.Body.String()
	}
	passwordChangeExec(t, app.DB, "UPDATE _benmore_users SET totp_secret=? WHERE id=?", encPrefixV2+"not-a-sealed-value", uid)

	code, body := call("000000")
	if code != http.StatusInternalServerError || !strings.Contains(body, mfaUncheckedText) {
		t.Fatalf("unreadable secret: %d %s", code, body)
	}
	var failures int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_login_attempts WHERE success=0").Scan(&failures); err != nil || failures == 0 {
		t.Fatalf("the attempt was not counted (%d, %v): backup codes could be guessed without a lockout", failures, err)
	}
	if code, body := call(codes[0]); code != http.StatusOK {
		t.Fatalf("a backup code while the authenticator secret is unreadable: %d %s", code, body)
	}

	passwordChangeExec(t, app.DB, "UPDATE _benmore_users SET totp_secret='JBSWY3DPEHPK3PXP', backup_codes='not json' WHERE id=?", uid)
	if ok, err := ValidateMFACode(app.DB, uid, "000000"); ok || err == nil {
		t.Fatalf("unreadable backup codes: accepted=%v err=%v", ok, err)
	}
	passwordChangeExec(t, app.DB, "UPDATE _benmore_users SET backup_codes='[]' WHERE id=?", uid)
	if ok, err := ValidateMFACode(app.DB, uid, "not-a-code"); ok || err != nil {
		t.Fatalf("a wrong code: accepted=%v err=%v", ok, err)
	}
}
