//go:build !cli

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEmailChangeRejectsDeactivatedAccountAndConcurrentDuplicate(t *testing.T) {
	t.Run("deactivated account cannot confirm pending email change", func(t *testing.T) {
		app, _, uid, _ := newEmailChangeTestApp(t)
		ensureEmailChangesTable(app.DB)
		EnsureLoginAttemptsTable(app.DB)
		token := "deactivated-account-token"
		if _, err := app.DB.Exec("INSERT INTO _benmore_email_changes (user_id, new_email, token_hash, expires_at) VALUES (?, 'new@example.com', ?, ?)",
			uid, hashResetToken(token), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if _, err := app.DB.Exec("UPDATE _benmore_users SET deactivated_at = datetime('now') WHERE id = ?", uid); err != nil {
			t.Fatal(err)
		}

		if _, _, _, err := confirmEmailChange(app, token); err == nil {
			t.Fatal("confirmEmailChange succeeded for a deactivated account")
		}
		if got := currentEmail(t, app, uid); got != "amy@example.com" {
			t.Fatalf("deactivated user email changed to %q", got)
		}
	})

	t.Run("emailTakenByOtherWith detects case-variant duplicate inside tx", func(t *testing.T) {
		app, _, uid, _ := newEmailChangeTestApp(t)
		ensureEmailChangesTable(app.DB)
		EnsureLoginAttemptsTable(app.DB)
		mustExec(t, app.DB, "INSERT INTO _benmore_users (username, email, password_hash, verified) VALUES ('bob', 'Target@Example.com', 'x', 1)")
		token := "duplicate-email-token"
		if _, err := app.DB.Exec("INSERT INTO _benmore_email_changes (user_id, new_email, token_hash, expires_at) VALUES (?, 'target@example.com', ?, ?)",
			uid, hashResetToken(token), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}

		_, _, _, err := confirmEmailChange(app, token)
		if err != errEmailInUse {
			t.Fatalf("err = %v, want errEmailInUse", err)
		}
		// Token must not be spent when blocked by an existing account.
		var remaining int
		if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_email_changes WHERE token_hash = ?", hashResetToken(token)).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 1 {
			t.Fatalf("pending email change token was spent on errEmailInUse (remaining=%d)", remaining)
		}
	})
}

func TestAPIDocsHotReloadVisibilitySwitch(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	app.Design = &DesignConfig{
		Features: &FeaturesConfig{DocsVisibility: "public"},
	}
	mux := http.NewServeMux()
	RegisterAPIDocsRoutes(mux, app)

	for _, path := range []string{"/api/_docs", "/openapi.json", "/api/_openapi", "/api/openapi.json", "/docs"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("public %s returned %d, want 200", path, rec.Code)
		}
	}

	// Hot reload flips docs visibility to auth-gated without re-registering routes.
	app.Design.Features.DocsVisibility = "auth"

	for _, path := range []string{"/api/_docs", "/openapi.json", "/api/_openapi", "/api/openapi.json"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth-gated %s after hot reload returned %d, want 401", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/docs?format=md", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("auth-gated /docs?format=md after hot reload returned %d, want 401", rec.Code)
	}
}

func TestSMSRateLimitNormalizesPlusAndIsolatesApps(t *testing.T) {
	smsRateLimit.mu.Lock()
	origSends := smsRateLimit.sends
	smsRateLimit.sends = make(map[string][]time.Time)
	smsRateLimit.mu.Unlock()
	t.Cleanup(func() {
		smsRateLimit.mu.Lock()
		smsRateLimit.sends = origSends
		smsRateLimit.mu.Unlock()
	})

	// Alternating "+14155550199" and "14155550199" in the same app must share one 5-SMS bucket.
	for i := 0; i < 5; i++ {
		num := "+14155550199"
		if i%2 == 1 {
			num = "14155550199"
		}
		if err := checkSMSRateLimitForApp("/srv/apps/alpha", num); err != nil {
			t.Fatalf("send %d unexpectedly blocked: %v", i+1, err)
		}
	}
	if err := checkSMSRateLimitForApp("/srv/apps/alpha", "14155550199"); err == nil {
		t.Fatal("6th SMS without leading '+' bypassed the per-phone rate limit")
	}
	if err := checkSMSRateLimitForApp("/srv/apps/alpha", "+14155550199"); err == nil {
		t.Fatal("6th SMS with leading '+' bypassed the per-phone rate limit")
	}

	// Another app in host mode must still have its own independent quota for that recipient.
	if err := checkSMSRateLimitForApp("/srv/apps/beta", "+14155550199"); err != nil {
		t.Fatalf("separate app was starved by alpha's SMS quota: %v", err)
	}
}

func TestBillingWebhookSignatureWindowOversizeAndDBErrors(t *testing.T) {
	const secret = "whsec_window_test"
	sign := func(ts int64, body string) string {
		tsStr := strconv.FormatInt(ts, 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(tsStr + "." + body))
		return "t=" + tsStr + ",v1=" + hex.EncodeToString(mac.Sum(nil))
	}

	t.Run("rejects future timestamp more than 5m ahead", func(t *testing.T) {
		body := `{"id":"evt_future"}`
		futureSig := sign(time.Now().Add(10*time.Minute).Unix(), body)
		if verifyStripeSignatureBytes([]byte(body), futureSig, secret) {
			t.Fatal("accepted Stripe webhook signed 10 minutes in the future")
		}
		nearFutureSig := sign(time.Now().Add(2*time.Minute).Unix(), body)
		if !verifyStripeSignatureBytes([]byte(body), nearFutureSig, secret) {
			t.Fatal("rejected Stripe webhook within 2-minute clock skew")
		}
	})

	t.Run("returns 413 on payload over 1 MiB", func(t *testing.T) {
		app, cfg, _ := newBillingEventTestApp(t)
		big := strings.Repeat("a", (1<<20)+16)
		req := httptest.NewRequest(http.MethodPost, "/api/_billing/webhook", strings.NewReader(big))
		rec := httptest.NewRecorder()
		handleStripeWebhook(rec, req, app, cfg)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
	})

	t.Run("ignores non-numeric checkout user_id and empty object id", func(t *testing.T) {
		app, _, send := newBillingEventTestApp(t)
		send(`{"id":"evt_bad_uid","type":"checkout.session.completed","created":1700000000,"data":{"object":{"customer":"cus_1","subscription":"sub_bad_uid","metadata":{"user_id":"not-a-number"}}}}`)
		send(`{"id":"evt_empty_sub","type":"customer.subscription.created","created":1700000000,"data":{"object":{"id":"","customer":"cus_1","status":"active"}}}`)
		send(`{"id":"evt_empty_inv","type":"invoice.payment_succeeded","created":1700000000,"data":{"object":{"id":"","customer":"cus_1","status":"paid"}}}`)

		var subs, invs int
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_subscriptions").Scan(&subs)
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_invoices").Scan(&invs)
		if subs != 0 || invs != 0 {
			t.Fatalf("malformed webhook inserted rows: subs=%d invs=%d", subs, invs)
		}
	})

	t.Run("returns 500 without recording event when DB write fails", func(t *testing.T) {
		app, cfg, _ := newBillingEventTestApp(t)
		SetAppEnv(app.Dir, "STRIPE_WEBHOOK_SECRET", secret)
		mustExec(t, app.DB, `CREATE TRIGGER fail_sub_insert BEFORE INSERT ON _benmore_subscriptions BEGIN SELECT RAISE(ABORT, 'simulated db write failure'); END`)

		body := subscriptionEvent("evt_db_fail", "customer.subscription.created", time.Now().Unix(), "active")
		req := httptest.NewRequest(http.MethodPost, "/api/_billing/webhook", strings.NewReader(body))
		req.Header.Set("Stripe-Signature", sign(time.Now().Unix(), body))
		rec := httptest.NewRecorder()
		handleStripeWebhook(rec, req, app, cfg)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500 on DB write failure", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "simulated db write failure") || !strings.Contains(rec.Body.String(), `"request_id"`) {
			t.Fatalf("failed write answered %s", rec.Body.String())
		}
		if countRows(t, app, "_benmore_billing_events") != 0 {
			t.Fatal("failed billing event was recorded as processed")
		}
	})
}

func TestAnalyticsClampsDurationAndCaseInsensitiveSelfReferrer(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	mux := http.NewServeMux()
	RegisterAnalyticsRoutes(mux, app)

	// Negative duration + uppercase self-referrer with explicit port on Host.
	req := httptest.NewRequest(http.MethodPost, "/api/_analytics",
		strings.NewReader(`{"p":"/pricing","r":"https://APP.Example.COM/home","d":-5000}`))
	req.Host = "app.example.com:8443"
	req.AddCookie(&http.Cookie{Name: "bm_cookie_consent", Value: "accepted"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("initial beacon status = %d", rec.Code)
	}
	var vid string
	for _, c := range rec.Result().Cookies() {
		if c.Name == "_bm_vid" {
			vid = c.Value
		}
	}
	if vid == "" {
		t.Fatal("missing _bm_vid cookie")
	}

	var dur int64
	var ref, refDomain string
	if err := app.DB.QueryRow("SELECT duration_ms, referrer, referrer_domain FROM _benmore_analytics ORDER BY id DESC LIMIT 1").Scan(&dur, &ref, &refDomain); err != nil {
		t.Fatal(err)
	}
	if dur != 0 {
		t.Fatalf("negative duration_ms = %d, want 0", dur)
	}
	if ref != "" || refDomain != "" {
		t.Fatalf("case-variant self-referrer not stripped: referrer=%q domain=%q", ref, refDomain)
	}

	// Final beacon with absurd duration must clamp to 24h (86400000ms).
	req2 := httptest.NewRequest(http.MethodPost, "/api/_analytics",
		strings.NewReader(`{"p":"/pricing","d":999999999999,"f":1}`))
	req2.Host = "app.example.com:8443"
	req2.AddCookie(&http.Cookie{Name: "bm_cookie_consent", Value: "accepted"})
	req2.AddCookie(&http.Cookie{Name: "_bm_vid", Value: vid})
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNoContent {
		t.Fatalf("final beacon status = %d", rec2.Code)
	}
	if err := app.DB.QueryRow("SELECT duration_ms FROM _benmore_analytics ORDER BY id DESC LIMIT 1").Scan(&dur); err != nil {
		t.Fatal(err)
	}
	if dur != 86400000 {
		t.Fatalf("oversized duration_ms = %d, want 86400000", dur)
	}
}
