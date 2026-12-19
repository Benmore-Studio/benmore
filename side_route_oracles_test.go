//go:build !cli

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildScopedDocApp(t *testing.T) (*App, http.Handler, string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("schema.prisma", `
model Org {
  id   String @id
  name String
  @@map("org")
}
model Member {
  id     Int    @id @default(autoincrement())
  org_id String
  email  String
  role   String @default("member")
  @@map("member")
}
model SecretItem {
  id     Int    @id @default(autoincrement())
  title  String
  status String @default("draft")
  @@map("secret_item")
}
model AdminItem {
  id     Int    @id @default(autoincrement())
  title  String
  status String @default("draft")
  @@map("admin_item")
}
model Doc {
  id      String @id
  user_id Int
  org_id  String
  title   String
  status  String @default("draft")
  @@map("doc")
}
`)
	mustWrite("app.yaml", `
name: docs-app
auth:
  enabled: true
groups:
  table: member
  key: org_id
  user_field: email
  role_field: role
features:
  sharing: true
  ws_anonymous: true
access:
  secret_item:
    all: off
  admin_item:
    all: admin
  doc:
    all: self
versioned:
  - secret_item
  - admin_item
  - doc
`)
	mustWrite("workflows.yaml", `
secret_wf:
  table: secret_item
  field: status
  initial: draft
  transitions:
    draft:
      published: {}
admin_wf:
  table: admin_item
  field: status
  initial: draft
  transitions:
    draft:
      published: {}
doc_wf:
  table: doc
  field: status
  initial: draft
  transitions:
    draft:
      "review'\"<x>": {}
`)
	mustWrite("pages/index.html", `<page title="Home"><h1>Home</h1></page>`)

	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(func() {
		if app.Stop != nil {
			close(app.Stop)
		}
		if app.DB != nil {
			app.DB.Close()
		}
	})
	mux := buildAppMux(app, false, "http://app.example")

	mustExec(t, app.DB, `INSERT INTO _benmore_users (id, username, email, role, verified) VALUES
		(1, 'admin', 'admin@example.com', 'admin', 1),
		(2, 'alice', 'alice@example.com', 'user', 1)`)
	mustExec(t, app.DB, `INSERT INTO org (id, name) VALUES ('org|pipe', 'Pipe Org')`)
	mustExec(t, app.DB, `INSERT INTO member (org_id, email, role) VALUES ('org|pipe', 'alice@example.com', 'member')`)
	mustExec(t, app.DB, `INSERT INTO secret_item (id, title, status) VALUES (1, 'top-secret', 'draft')`)
	mustExec(t, app.DB, `INSERT INTO admin_item (id, title, status) VALUES (1, 'admin-only', 'draft')`)
	mustExec(t, app.DB, `INSERT INTO doc (id, user_id, org_id, title, status) VALUES ('doc/2', 2, 'org|pipe', 'hello', 'draft')`)
	mustExec(t, app.DB, `INSERT INTO _benmore_notifications (user_id, title, body) VALUES (2, 'hello', 'world')`)

	adminSID := CreateSession(app.DB, 1, "admin@example.com", "", time.Hour)
	aliceSID := CreateSession(app.DB, 2, "alice@example.com", "org|pipe", time.Hour)
	EnsureAPITokensTable(app.DB)
	scopedToken := "bmr_" + generateToken(24)
	if _, err := app.DB.Exec(`INSERT INTO _benmore_api_tokens (user_id, name, token_hash, scopes) VALUES (2, 'doc-read', ?, 'doc:read')`, hashAPIToken(scopedToken)); err != nil {
		t.Fatal(err)
	}
	csrf := authMintCSRFToken(aliceSID)
	return app, mux, adminSID, aliceSID, scopedToken, csrf
}

func sessionOrBearerRequest(mux http.Handler, method, path, sid, bearer, csrfTok, body, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if sid != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if csrfTok != "" {
		req.Header.Set("X-CSRF-Token", csrfTok)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestSideRoutesCloseTableExistenceOracles(t *testing.T) {
	_, mux, _, aliceSID, scopedToken, _ := buildScopedDocApp(t)

	// 1. Anonymous callers on all: off tables receive unmatched-route 404 (not 401/403).
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/secret_item/1/lock"},
		{"POST", "/api/secret_item/1/lock"},
		{"DELETE", "/api/secret_item/1/lock"},
		{"GET", "/api/secret_item/1/permissions"},
		{"POST", "/api/secret_item/1/share"},
		{"DELETE", "/api/secret_item/1/share/1"},
		{"DELETE", "/api/secret_item/1/permissions/a@example.com"},
		{"GET", "/api/secret_item/1/versions"},
		{"GET", "/api/secret_item/1/versions/1"},
		{"POST", "/api/secret_item/1/revert/1"},
		{"GET", "/api/secret_item/1/transitions"},
		{"POST", "/api/secret_item/1/transition"},
	} {
		rec := sessionOrBearerRequest(mux, tc.method, tc.path, "", "", "", "", "")
		assertUnmatchedAPI(t, "anon "+tc.method+" "+tc.path, rec.Code, rec.Body.String())
	}

	// 2. Signed-in non-admin without CSRF on all: admin mutating side routes receives unmatched-route 404 (not 403 CSRF).
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/admin_item/1/lock"},
		{"DELETE", "/api/admin_item/1/lock"},
		{"POST", "/api/admin_item/1/share"},
		{"DELETE", "/api/admin_item/1/share/1"},
		{"DELETE", "/api/admin_item/1/permissions/a@example.com"},
		{"POST", "/api/admin_item/1/revert/1"},
		{"POST", "/api/admin_item/1/transition"},
	} {
		rec := sessionOrBearerRequest(mux, tc.method, tc.path, aliceSID, "", "", `{}`, "")
		assertUnmatchedAPI(t, "nocsrf "+tc.method+" "+tc.path, rec.Code, rec.Body.String())
	}

	// 3. Scoped API token on all: admin lock and workflow side routes receives unmatched-route 404 (not 403 insufficient_scope).
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/admin_item/1/lock"},
		{"DELETE", "/api/admin_item/1/lock"},
		{"GET", "/api/admin_item/1/transitions"},
		{"POST", "/api/admin_item/1/transition"},
	} {
		rec := sessionOrBearerRequest(mux, tc.method, tc.path, "", scopedToken, "", `{"to":"published"}`, "")
		assertUnmatchedAPI(t, "scoped "+tc.method+" "+tc.path, rec.Code, rec.Body.String())
	}
}

func TestBroadcastSubscribeCSRFAndOrigin(t *testing.T) {
	_, mux, _, aliceSID, _, _ := buildScopedDocApp(t)

	// Cookie-authenticated caller without CSRF token is refused.
	rec := sessionOrBearerRequest(mux, http.MethodPost, "/api/_broadcast/subscribe", aliceSID, "", "", `{"slug":"live","sdp":"v=0"}`, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cookie subscribe without CSRF = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// Cross-origin anonymous browser caller is refused.
	rec = sessionOrBearerRequest(mux, http.MethodPost, "/api/_broadcast/subscribe", "", "", "", `{"slug":"live","sdp":"v=0"}`, "https://evil.example")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin anonymous subscribe = %d %s, want 403", rec.Code, rec.Body.String())
	}
}

func TestTransitionTagEscaping(t *testing.T) {
	app, _, _, aliceSID, _, _ := buildScopedDocApp(t)
	sess := GetSessionFromDB(app.DB, aliceSID)

	rendered := expandTransitionTags(`<transitions table="doc" id="doc/2"/>`, app, &RenderContext{User: sess, Data: map[string]any{}})
	if !strings.Contains(rendered, `hx-post="/api/doc/doc%2F2/transition"`) {
		t.Fatalf("path segment not escaped in hx-post: %s", rendered)
	}
	if !strings.Contains(rendered, `hx-vals='{"to":"review\u0027\"\u003cx\u003e"}'`) {
		t.Fatalf("hx-vals not safely JSON/attribute escaped: %s", rendered)
	}
	if strings.Contains(rendered, "<X>") || strings.Contains(rendered, "<x>") {
		t.Fatalf("unescaped HTML tag in transitions output: %s", rendered)
	}

	comment := expandTransitionTags(`<transitions table="bad--comment" id="1"/>`, app, &RenderContext{User: sess, Data: map[string]any{}})
	if !strings.Contains(comment, "no workflow for table badcomment") || strings.Contains(comment, "bad--") {
		t.Fatalf("unexpected workflow comment: %s", comment)
	}
}

func TestNotificationsPaginationOverflowAndDBErrors(t *testing.T) {
	app, mux, _, aliceSID, _, _ := buildScopedDocApp(t)

	hugePage := fmt.Sprintf("/api/_notifications?page=%d&per_page=20", math.MaxInt/2)
	rec := sessionOrBearerRequest(mux, http.MethodGet, hugePage, aliceSID, "", "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("overflow page = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var payload struct {
		Notifications []map[string]any `json:"notifications"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode notifications: %v", err)
	}
	if len(payload.Notifications) != 0 {
		t.Fatalf("huge page wrapped negative and returned %d rows, want 0", len(payload.Notifications))
	}

	// DB errors on locks, broadcast stats/subscribe/stop must return 500, not 200/404.
	mustExec(t, app.DB, `DROP TABLE _benmore_locks`)
	rec = sessionOrBearerRequest(mux, http.MethodGet, "/api/doc/doc%2F2/lock", aliceSID, "", "", "", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("lock status on broken DB = %d %s, want 500", rec.Code, rec.Body.String())
	}
	csrf := authMintCSRFToken(aliceSID)
	rec = sessionOrBearerRequest(mux, http.MethodDelete, "/api/doc/doc%2F2/lock", aliceSID, "", csrf, "", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("lock release on broken DB = %d %s, want 500", rec.Code, rec.Body.String())
	}

	mustExec(t, app.DB, `DROP TABLE _benmore_broadcasts`)
	rec = sessionOrBearerRequest(mux, http.MethodGet, "/api/_broadcast/stats/live", aliceSID, "", "", "", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("broadcast stats on broken DB = %d %s, want 500", rec.Code, rec.Body.String())
	}
	rec = sessionOrBearerRequest(mux, http.MethodPost, "/api/_broadcast/subscribe", aliceSID, "", csrf, `{"slug":"live","sdp":"v=0"}`, "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("broadcast subscribe on broken DB = %d %s, want 500", rec.Code, rec.Body.String())
	}
}

func TestMeteringPipeKeyAndEffectiveGroup(t *testing.T) {
	app, mux, adminSID, aliceSID, _, _ := buildScopedDocApp(t)
	sess := GetSessionFromDB(app.DB, aliceSID)

	// Flush pending counts using a tenant ID containing '|'.
	Increment(app, meterScope(sess), "custom_metric")
	FlushUsage(app)

	var scope, metric, period string
	var count int64
	if err := app.DB.QueryRow(`SELECT scope, metric, period, count FROM _benmore_usage WHERE metric = 'custom_metric'`).Scan(&scope, &metric, &period, &count); err != nil {
		t.Fatalf("query _benmore_usage: %v", err)
	}
	if scope != "group:org|pipe" || metric != "custom_metric" || count != 1 || len(period) != 7 {
		t.Fatalf("stored usage = (%q, %q, %q, %d), want scope=group:org|pipe metric=custom_metric count=1", scope, metric, period, count)
	}

	// Acting-as session meters against the effective group rather than falling back to user_id.
	acting := &Session{UserID: 1, Role: "admin", ActingAsGroup: "tenant-99"}
	if got := meterScope(acting); got != "group:tenant-99" {
		t.Fatalf("meterScope(acting-as) = %q, want group:tenant-99", got)
	}

	// Empty /api/_usage/history returns [] rather than null.
	rec := sessionOrBearerRequest(mux, http.MethodGet, "/api/_usage/history?scope=group:empty", adminSID, "", "", "", "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty usage history = %d %s, want 200 []", rec.Code, rec.Body.String())
	}
}
