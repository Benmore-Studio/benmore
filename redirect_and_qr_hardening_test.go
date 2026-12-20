//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSwitchGroupBlocksOpenRedirect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Member {
  id      Int    @id @default(autoincrement())
  org_id  String
  user_id Int
  @@map("members")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: SwitchRedirectTest
auth:
  identifier: email
groups:
  table: members
  key: org_id
  user_field: user_id
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, false, "https://app.example.com")

	sess := createCrudScopeSession(t, app, "user@example.com", "user", "tenant-a", "")
	var uid int64
	if err := app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'user@example.com'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`INSERT INTO members (org_id, user_id) VALUES ('tenant-a', ?), ('tenant-b', ?)`, uid, uid); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		referer string
		wantLoc string
	}{
		{"external_https", "https://evil.example/phish", "/"},
		{"protocol_relative", "//evil.example/phish", "/"},
		{"backslash_bypass", `/\evil.example/phish`, "/"},
		{"javascript_scheme", "javascript:alert(1)", "/"},
		{"same_origin_url", "https://app.example.com/projects?tab=2", "/projects?tab=2"},
		{"same_origin_default_port", "https://app.example.com:443/billing", "/billing"},
		{"relative_path", "/settings", "/settings"},
		{"empty_referer", "", "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"group_id": {"tenant-b"}}
			req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/_switch_group", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Authorization", "Bearer "+sess)
			if tc.referer != "" {
				req.Header.Set("Referer", tc.referer)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("status = %d %s, want 303", w.Code, w.Body.String())
			}
			if got := w.Header().Get("Location"); got != tc.wantLoc {
				t.Fatalf("Location = %q, want %q", got, tc.wantLoc)
			}
		})
	}
}

func TestInstallQRBlocksExternalDomains(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	RegisterInstallQRRoute(mux)

	for _, tc := range []struct {
		name       string
		host       string
		target     string
		wantStatus int
	}{
		{"external_domain", "myapp.example.com", "https://evil.example/phish", http.StatusBadRequest},
		{"sibling_subdomain", "myapp.example.com", "https://other.example.com/install", http.StatusBadRequest},
		{"suffix_trick", "myapp.example.com", "https://notmyapp.example.com/install", http.StatusBadRequest},
		{"userinfo_trick", "myapp.example.com", "https://myapp.example.com@evil.example/install", http.StatusBadRequest},
		{"http_scheme", "myapp.example.com", "http://myapp.example.com/install", http.StatusBadRequest},
		{"too_long", "myapp.example.com", "https://myapp.example.com/" + strings.Repeat("a", 600), http.StatusBadRequest},
		{"same_host", "myapp.example.com", "https://myapp.example.com/install", http.StatusOK},
		{"platform_to_app_subdomain", "example.com", "https://myapp.example.com/install", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+"/install/qr?url="+url.QueryEscape(tc.target), nil)
			req.Host = tc.host
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("GET /install/qr (%s on %s) = %d %q, want %d", tc.target, tc.host, w.Code, w.Body.String(), tc.wantStatus)
			}
			if tc.wantStatus == http.StatusOK && w.Header().Get("Content-Type") != "image/png" {
				t.Fatalf("Content-Type = %q, want image/png", w.Header().Get("Content-Type"))
			}
		})
	}
}

func TestAdminLoginRedirectEscapesPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", `site_name: AdminRedirectTest
auth:
  identifier: email
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, false, "https://app.example.com")

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/_admin/notes&error=injected", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	loc := w.Header().Get("Location")
	if strings.Contains(loc, "&error=injected") {
		t.Fatalf("Location contains unescaped query injection: %q", loc)
	}
	want := "/login?redirect=" + url.QueryEscape("/_admin/notes&error=injected")
	if loc != want {
		t.Fatalf("Location = %q, want %q", loc, want)
	}
}

func TestPasskeyListAndMalformedOAuthURL(t *testing.T) {
	t.Parallel()
	// Malformed OAuth email endpoint must return "" cleanly, never panic.
	if got := fetchOAuthEmail("tok", "https://example.com/\x7fbad", false); got != "" {
		t.Fatalf("fetchOAuthEmail malformed URL = %q, want empty", got)
	}

	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", `site_name: PasskeyErrTest
auth:
  identifier: email
  passkeys: true
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, false, "https://app.example.com")
	sess := createCrudScopeSession(t, app, "user@example.com", "user", "", "")

	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_auth/passkeys", sess, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"passkeys":[]`) {
		t.Fatalf("GET /api/_auth/passkeys healthy = %d %s", w.Code, w.Body.String())
	}
	if _, err := app.DB.Exec(`DROP TABLE _benmore_passkeys`); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_auth/passkeys", sess, nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/_auth/passkeys DB error = %d %s, want 500", w.Code, w.Body.String())
	}
}

func TestSignedURLKeyNotPoisonedWhenSecretEmpty(t *testing.T) {
	// Not parallel: temporarily clears package-level serverSecret & signedURLKey.
	origSecret := serverSecret
	signedURLKeyMu.Lock()
	origKey := signedURLKey
	signedURLKey = nil
	signedURLKeyMu.Unlock()
	serverSecret = ""
	t.Cleanup(func() {
		serverSecret = origSecret
		signedURLKeyMu.Lock()
		signedURLKey = origKey
		signedURLKeyMu.Unlock()
	})

	mux := http.NewServeMux()
	RegisterSignedURLRoutes(mux, &App{})
	signedURLKeyMu.Lock()
	cached := signedURLKey
	signedURLKeyMu.Unlock()
	if cached != nil {
		t.Fatalf("RegisterSignedURLRoutes cached signedURLKey when serverSecret was empty")
	}
}

func TestCircuitBreakerPruneEvictsOnEqualTimestamp(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cb := &circuitBreaker{circuits: make(map[string]*circuit, cbMaxCircuits)}
	for i := 0; i < cbMaxCircuits; i++ {
		cb.circuits[string(rune('a'+(i%26)))+strings.Repeat("x", i/26)+"_"+url.QueryEscape(string(rune(i%95+32)))] = &circuit{
			state:       cbStateOpen,
			failures:    cbFailureThreshold,
			lastFailure: now, // equal to now: a strict Before(now) check would never match
		}
	}
	// Ensure exact cap size regardless of key collisions.
	for i := 0; len(cb.circuits) < cbMaxCircuits; i++ {
		cb.circuits["host-"+string(rune('0'+(i%10)))+"-"+strings.Repeat("z", i/10)] = &circuit{
			state:       cbStateOpen,
			failures:    cbFailureThreshold,
			lastFailure: now,
		}
	}
	cb.pruneLocked(now)
	if len(cb.circuits) >= cbMaxCircuits {
		t.Fatalf("pruneLocked left %d entries (>= %d) when lastFailure == now", len(cb.circuits), cbMaxCircuits)
	}
}
