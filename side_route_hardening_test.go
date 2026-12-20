//go:build !cli

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func bearerJSONRequest(mux http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case string:
			buf.WriteString(v)
		default:
			_ = json.NewEncoder(&buf).Encode(v)
		}
	}
	r := httptest.NewRequest(method, path, &buf)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		r.Header.Set("Origin", "http://example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestWebhooksRejectScopedTokens(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Deal {
  id         Int      @id @default(autoincrement())
  user_id    Int
  title      String
  created_at DateTime @default(now())
  @@map("deals")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: WebhookScopeTest
auth:
  identifier: email
access:
  deals:
    all: everyone
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")
	var adminID int64
	if err := app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'admin@example.com'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	res, err := app.DB.Exec(`INSERT INTO _benmore_webhooks (user_id, url, secret, tables, events, active) VALUES (?, 'https://hooks.example.com/wh', 'secret1234', 'deals', 'insert', 1)`, adminID)
	if err != nil {
		t.Fatal(err)
	}
	whID, _ := res.LastInsertId()

	// Mint a narrow read-only API token for admin
	tokW := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/api-tokens", adminSess, map[string]any{
		"name": "deals-reader", "scopes": "deals:read",
	})
	if tokW.Code != http.StatusOK {
		t.Fatalf("mint token: %d %s", tokW.Code, tokW.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(tokW.Body.Bytes(), &tokResp)
	scopedTok, _ := tokResp["token"].(string)

	// Scoped token MUST be refused on GET and DELETE /api/_webhooks
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_webhooks", scopedTok, nil); w.Code != http.StatusForbidden {
		t.Fatalf("GET /api/_webhooks with scoped token: got %d %s, want 403", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, fmt.Sprintf("/api/_webhooks/%d", whID), scopedTok, nil); w.Code != http.StatusForbidden {
		t.Fatalf("DELETE /api/_webhooks/%d with scoped token: got %d %s, want 403", whID, w.Code, w.Body.String())
	}

	// Admin console login session retains full access
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_webhooks", adminSess, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hooks.example.com") {
		t.Fatalf("GET /api/_webhooks as admin session: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, fmt.Sprintf("/api/_webhooks/%d", whID), adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("DELETE /api/_webhooks/%d as admin session: %d %s", whID, w.Code, w.Body.String())
	}
}

func TestShareRefusesSoftDeletedAndMissingRows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Task {
  id         Int       @id @default(autoincrement())
  user_id    Int
  title      String
  deleted_at DateTime?
  created_at DateTime  @default(now())
  @@map("tasks")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: ShareSoftDeleteTest
auth:
  identifier: email
features:
  sharing: true
access:
  tasks:
    all: everyone
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")
	_ = createCrudScopeSession(t, app, "bob@example.com", "user", "", "")

	w := bearerJSONRequest(mux, http.MethodPost, "/api/tasks", adminSess, map[string]any{"title": "T1"})
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	taskID := int64(created["id"].(float64))

	// Sharing nonexistent row returns 404
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/tasks/999999/share", adminSess, map[string]any{"email": "bob@example.com", "permission": "view"}); w.Code != http.StatusNotFound {
		t.Fatalf("share nonexistent task: got %d %s, want 404", w.Code, w.Body.String())
	}

	// Soft-delete task, then attempt to share as admin -> 404
	if w := bearerJSONRequest(mux, http.MethodDelete, fmt.Sprintf("/api/tasks/%d", taskID), adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("delete task: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPost, fmt.Sprintf("/api/tasks/%d/share", taskID), adminSess, map[string]any{"email": "bob@example.com", "permission": "view"}); w.Code != http.StatusNotFound {
		t.Fatalf("share soft-deleted task: got %d %s, want 404", w.Code, w.Body.String())
	}
	var grantCount int
	_ = app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_permissions WHERE resource_type = 'tasks'`).Scan(&grantCount)
	if grantCount != 0 {
		t.Fatalf("expected 0 grants on deleted/missing tasks, got %d", grantCount)
	}
}

func TestCustomFieldDropOnVersionedTable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Doc {
  id         Int      @id @default(autoincrement())
  user_id    Int
  title      String
  created_at DateTime @default(now())
  updated_at DateTime @default(now())
  @@map("docs")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: CustomFieldVersionedTest
auth:
  identifier: email
versioned:
  - docs
access:
  docs:
    all: everyone
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")

	// Create a doc, add custom field `region` to the versioned table, update it, then DROP `region`
	w := bearerJSONRequest(mux, http.MethodPost, "/api/docs", adminSess, map[string]any{"title": "Spec v1"})
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("create doc: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_schema/docs/fields", adminSess, map[string]any{"name": "region", "type": "text"}); w.Code != http.StatusCreated {
		t.Fatalf("add custom field on versioned table: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/docs/1", adminSess, map[string]any{"title": "Spec v2", "region": "EMEA"}); w.Code != http.StatusOK {
		t.Fatalf("patch with custom field: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_schema/docs/fields/region", adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("delete custom field from versioned table failed: %d %s", w.Code, w.Body.String())
	}

	// Subsequent updates and reverts on the versioned table MUST continue working cleanly!
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/docs/1", adminSess, map[string]any{"title": "Spec v3"}); w.Code != http.StatusOK {
		t.Fatalf("update after dropping custom field: %d %s", w.Code, w.Body.String())
	}
	revW := bearerJSONRequest(mux, http.MethodPost, "/api/docs/1/revert/1", adminSess, nil)
	if revW.Code != http.StatusOK {
		t.Fatalf("revert after dropping custom field: %d %s", revW.Code, revW.Body.String())
	}
	if strings.Contains(revW.Body.String(), `"owned_fields_kept":null`) || strings.Contains(revW.Body.String(), `"kept":null`) {
		t.Fatalf("revert emitted null array fields: %s", revW.Body.String())
	}
}

func TestPresenceHeartbeatRecoversAfterSweep(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  body    String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: PresenceRecoveryTest
auth:
  identifier: email
access:
  notes:
    all: everyone
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	aliceSess := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_presence/heartbeat", aliceSess, map[string]any{"slug": "room:1", "action": "join"}); w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	// Simulate sweeper removing expired row
	if _, err := app.DB.Exec(`DELETE FROM _benmore_presence`); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_presence/heartbeat", aliceSess, map[string]any{"slug": "room:1", "action": "heartbeat"}); w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	w := bearerJSONRequest(mux, http.MethodGet, "/api/_presence?slug=room:1", aliceSess, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list presence: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if cnt, _ := resp["count"].(float64); int(cnt) != 1 {
		t.Fatalf("expected count=1 after heartbeat recovery, got %v (%s)", resp["count"], w.Body.String())
	}
}

func TestBroadcastStopRespectsOwnership(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  body    String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: BroadcastOwnershipTest
auth:
  identifier: email
access:
  notes:
    all: everyone
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	aliceSess := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	bobSess := createCrudScopeSession(t, app, "bob@example.com", "user", "", "")
	var bobID int64
	_ = app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'bob@example.com'`).Scan(&bobID)

	if _, err := app.DB.Exec(`INSERT INTO _benmore_broadcasts (slug, publisher_session_id, publisher_user_id) VALUES ('live-1', 'cf-1', ?)`, bobID); err != nil {
		t.Fatal(err)
	}
	// Alice cannot stop Bob's stream
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_broadcast/stop", aliceSess, map[string]any{"slug": "live-1"}); w.Code != http.StatusForbidden {
		t.Fatalf("alice stop bob's broadcast: got %d %s, want 403", w.Code, w.Body.String())
	}
	// Bob stops his own stream
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_broadcast/stop", bobSess, map[string]any{"slug": "live-1"}); w.Code != http.StatusOK {
		t.Fatalf("bob stop own broadcast: got %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestSideRouteNullsAndMissingIDsAndJobsLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Item {
  id      Int    @id @default(autoincrement())
  user_id Int
  name    String
  @@map("items")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: SideRoutesTest
auth:
  identifier: email
roles:
  viewer:
    scopes: [items:read]
access:
  items:
    all: everyone
`)
	// Enable testing/feedback routes via app dir file? RegisterFeedbackRoutes runs on testing apps;
	// check analytics, roles, saved views, and jobs directly on full mux, and feedback on dedicated mux.
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")
	RegisterDemoRoutes(mux, app, "demo-pass")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")

	// 1. Empty GET /api/_analytics/funnels -> [] (not null)
	w := bearerJSONRequest(mux, http.MethodGet, "/api/_analytics/funnels", adminSess, nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("GET /api/_analytics/funnels empty: %d %q, want 200 []", w.Code, w.Body.String())
	}
	// 2. DELETE /api/_analytics/funnel missing id -> 400; nonexistent id -> 404
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_analytics/funnel", adminSess, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("DELETE /api/_analytics/funnel blank id: %d %s, want 400", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_analytics/funnel?id=999999", adminSess, nil); w.Code != http.StatusNotFound {
		t.Fatalf("DELETE /api/_analytics/funnel?id=999999: %d %s, want 404", w.Code, w.Body.String())
	}

	// 3. GET /api/_auth/roles inherits -> [] (not null)
	w = bearerJSONRequest(mux, http.MethodGet, "/api/_auth/roles", adminSess, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"inherits":null`) {
		t.Fatalf("GET /api/_auth/roles emitted null inherits: %d %s", w.Code, w.Body.String())
	}

	// 4. DELETE /api/_query/views/999999 -> 404
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/_query/views/999999", adminSess, nil); w.Code != http.StatusNotFound {
		t.Fatalf("DELETE /api/_query/views/999999: %d %s, want 404", w.Code, w.Body.String())
	}

	// 5. GET /api/_jobs?limit=-1 and ?limit=abc -> 200 with clamped limit (no 500, no unbounded scan)
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_jobs?limit=-1", adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("GET /api/_jobs?limit=-1: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_jobs?limit=abc", adminSess, nil); w.Code != http.StatusOK {
		t.Fatalf("GET /api/_jobs?limit=abc: %d %s", w.Code, w.Body.String())
	}

	// 6. Feedback: empty GET -> []; PATCH/comment on nonexistent id -> 404
	w = bearerJSONRequest(mux, http.MethodGet, "/api/_feedback", adminSess, nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("GET /api/_feedback empty: %d %q, want 200 []", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/_feedback/999999", adminSess, map[string]any{"status": "resolved"}); w.Code != http.StatusNotFound {
		t.Fatalf("PATCH /api/_feedback/999999: %d %s, want 404", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_feedback/999999/comment", adminSess, map[string]any{"body": "orphan"}); w.Code != http.StatusNotFound {
		t.Fatalf("POST /api/_feedback/999999/comment: %d %s, want 404", w.Code, w.Body.String())
	}
	var orphanComments int
	_ = app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_feedback_comments`).Scan(&orphanComments)
	if orphanComments != 0 {
		t.Fatalf("expected 0 orphan feedback comments, got %d", orphanComments)
	}
}

func TestReadAuditRefusesScopedTokens(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: ReadAuditScopeTest
auth:
  identifier: email
access:
  notes:
    all: self
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	aliceSess := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	tokW := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/api-tokens", aliceSess, map[string]any{
		"name": "narrow-notes", "scopes": "notes:read",
	})
	if tokW.Code != http.StatusOK {
		t.Fatalf("mint scoped token: %d %s", tokW.Code, tokW.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(tokW.Body.Bytes(), &tokResp)
	scopedTok, _ := tokResp["token"].(string)

	// Narrow scoped token MUST be refused on GET /api/_audit/reads
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_audit/reads", scopedTok, nil); w.Code != http.StatusForbidden {
		t.Fatalf("scoped token GET /api/_audit/reads: got %d %s, want 403", w.Code, w.Body.String())
	}
	// Full login session still reads its own history
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_audit/reads", aliceSess, nil); w.Code != http.StatusOK {
		t.Fatalf("full session GET /api/_audit/reads: got %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestImpersonateRefusesDeactivatedAndPendingPasswordChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: ImpersonateStateTest
auth:
  identifier: email
access:
  notes:
    all: self
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")
	_ = createCrudScopeSession(t, app, "bob@example.com", "user", "", "")
	var adminID, bobID int64
	_ = app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'admin@example.com'`).Scan(&adminID)
	_ = app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'bob@example.com'`).Scan(&bobID)

	adminHash, err := bcrypt.GenerateFromPassword([]byte("AdminPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`UPDATE _benmore_users SET password_hash = ?, verified = 1 WHERE id = ?`, string(adminHash), adminID); err != nil {
		t.Fatal(err)
	}

	// 1. Deactivated target -> 403, no impersonation session created
	if _, err := app.DB.Exec(`UPDATE _benmore_users SET deactivated_at = CURRENT_TIMESTAMP WHERE id = ?`, bobID); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/impersonate", adminSess, map[string]any{
		"user_id": bobID, "password": "AdminPass123!",
	}); w.Code != http.StatusForbidden {
		t.Fatalf("impersonate deactivated user: got %d %s, want 403", w.Code, w.Body.String())
	}
	if _, err := app.DB.Exec(`UPDATE _benmore_users SET deactivated_at = NULL WHERE id = ?`, bobID); err != nil {
		t.Fatal(err)
	}

	// 2. password_change_required=1 target -> 403, no impersonation session created
	if _, err := app.DB.Exec(`UPDATE _benmore_users SET password_change_required = 1 WHERE id = ?`, bobID); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/impersonate", adminSess, map[string]any{
		"user_id": bobID, "password": "AdminPass123!",
	}); w.Code != http.StatusForbidden {
		t.Fatalf("impersonate password_change_required user: got %d %s, want 403", w.Code, w.Body.String())
	}
	var impSessions int
	_ = app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_sessions WHERE COALESCE(is_impersonation, 0) = 1`).Scan(&impSessions)
	if impSessions != 0 {
		t.Fatalf("expected 0 impersonation sessions after refusals, got %d", impSessions)
	}

	// 3. Active target still succeeds
	if _, err := app.DB.Exec(`UPDATE _benmore_users SET password_change_required = 0 WHERE id = ?`, bobID); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/impersonate", adminSess, map[string]any{
		"user_id": bobID, "password": "AdminPass123!",
	}); w.Code != http.StatusOK {
		t.Fatalf("impersonate active user: got %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestLockReleaseRequiresWriteScopeAndIgnoresExpired(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Doc {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("docs")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: LockReleaseTest
auth:
  identifier: email
features:
  sharing: true
access:
  docs:
    all: self
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	aliceSess := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	bobSess := createCrudScopeSession(t, app, "bob@example.com", "user", "", "")
	var aliceID int64
	_ = app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'alice@example.com'`).Scan(&aliceID)

	cw := bearerJSONRequest(mux, http.MethodPost, "/api/docs", aliceSess, map[string]any{"title": "Locked"})
	if cw.Code != http.StatusOK {
		t.Fatalf("create doc: %d %s", cw.Code, cw.Body.String())
	}
	var doc map[string]any
	_ = json.Unmarshal(cw.Body.Bytes(), &doc)
	docID := fmt.Sprintf("%v", doc["id"])

	// Share doc with Bob so Bob passes lockRowReadable
	if sw := bearerJSONRequest(mux, http.MethodPost, "/api/docs/"+docID+"/share", aliceSess, map[string]any{
		"email": "bob@example.com", "permission": "edit",
	}); sw.Code != http.StatusOK {
		t.Fatalf("share doc: %d %s", sw.Code, sw.Body.String())
	}

	// Alice acquires lock
	if lw := bearerJSONRequest(mux, http.MethodPost, "/api/docs/"+docID+"/lock", aliceSess, nil); lw.Code != http.StatusOK {
		t.Fatalf("acquire lock: %d %s", lw.Code, lw.Body.String())
	}

	// Mint read-only (docs:read) and read-write (docs:read docs:write) tokens for Alice
	roW := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/api-tokens", aliceSess, map[string]any{
		"name": "ro", "scopes": "docs:read",
	})
	rwW := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/api-tokens", aliceSess, map[string]any{
		"name": "rw", "scopes": "docs:read docs:write",
	})
	var roResp, rwResp map[string]any
	_ = json.Unmarshal(roW.Body.Bytes(), &roResp)
	_ = json.Unmarshal(rwW.Body.Bytes(), &rwResp)
	roTok, _ := roResp["token"].(string)
	rwTok, _ := rwResp["token"].(string)

	// Read-only token MUST be refused with 403 and leave the lock intact
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/docs/"+docID+"/lock", roTok, nil); w.Code != http.StatusForbidden {
		t.Fatalf("docs:read DELETE lock: got %d %s, want 403", w.Code, w.Body.String())
	}
	var lockCnt int
	_ = app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_locks WHERE table_name='docs' AND row_id=?`, docID).Scan(&lockCnt)
	if lockCnt != 1 {
		t.Fatalf("read-only token deleted lock; remaining=%d", lockCnt)
	}

	// Write-scoped token releases Alice's own lock
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/docs/"+docID+"/lock", rwTok, nil); w.Code != http.StatusOK {
		t.Fatalf("docs:write DELETE lock: got %d %s, want 200", w.Code, w.Body.String())
	}

	// Expired lock row held by Alice: Bob (who can read/edit the shared doc) gets 404, not 403
	if _, err := app.DB.Exec(`INSERT OR REPLACE INTO _benmore_locks (table_name, row_id, user_id, user_email, expires_at) VALUES ('docs', ?, ?, 'alice@example.com', datetime('now', '-5 minutes'))`, docID, aliceID); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodDelete, "/api/docs/"+docID+"/lock", bobSess, nil); w.Code != http.StatusNotFound {
		t.Fatalf("DELETE expired lock by peer: got %d %s, want 404", w.Code, w.Body.String())
	}
}

func TestAggregatesRefreshEmitsEmptyArrayNotNull(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Item {
  id      Int    @id @default(autoincrement())
  user_id Int
  name    String
  @@map("items")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: AggregatesNullTest
auth:
  identifier: email
aggregates:
  bad_multi_col:
    sql: "SELECT COUNT(*), 1 FROM items"
    refresh: 1m
access:
  items:
    all: everyone
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")
	w := bearerJSONRequest(mux, http.MethodPost, "/api/_aggregates/refresh", adminSess, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/_aggregates/refresh: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"refreshed":null`) || !strings.Contains(w.Body.String(), `"refreshed":[]`) {
		t.Fatalf("POST /api/_aggregates/refresh emitted non-empty/null refreshed: %s", w.Body.String())
	}
}

func TestProfilePatchDoesNotWriteNonEditableColumns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: ProfileNonEditableTest
auth:
  identifier: email
access:
  notes:
    all: self
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	if _, err := app.DB.Exec(`ALTER TABLE _benmore_users ADD COLUMN approved_at DATETIME DEFAULT NULL`); err != nil {
		t.Fatal(err)
	}
	mux := buildAppMux(app, true, "http://example.com")

	aliceSess := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	var aliceID int64
	_ = app.DB.QueryRow(`SELECT id FROM _benmore_users WHERE email = 'alice@example.com'`).Scan(&aliceID)

	// Echoing a NULL non-editable column as "" must NOT overwrite NULL -> ""
	w := bearerJSONRequest(mux, http.MethodPatch, "/api/_auth/profile", aliceSess, map[string]any{
		"first_name":  "Alice",
		"approved_at": "",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/_auth/profile: got %d %s, want 200", w.Code, w.Body.String())
	}
	var isNull int
	var firstName string
	if err := app.DB.QueryRow(`SELECT approved_at IS NULL, COALESCE(first_name, '') FROM _benmore_users WHERE id = ?`, aliceID).Scan(&isNull, &firstName); err != nil {
		t.Fatal(err)
	}
	if firstName != "Alice" {
		t.Fatalf("expected first_name=Alice, got %q", firstName)
	}
	if isNull != 1 {
		t.Fatalf("non-editable column approved_at was mutated from NULL to non-NULL")
	}
}

func TestAdminSetRoleRejectsMissingUserAndUnknownAPIAction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: AdminRoleAuditTest
auth:
  identifier: email
access:
  notes:
    all: self
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")
	csrf := authMintCSRFToken(adminSess)

	postSetRole := func(uid, role string) *httptest.ResponseRecorder {
		form := url.Values{"user_id": {uid}, "role": {role}, "_csrf": {csrf}}
		r := httptest.NewRequest(http.MethodPost, "/_admin/set-role", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminSess})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	if w := postSetRole("abc", "admin"); w.Code != http.StatusBadRequest {
		t.Fatalf("set-role invalid user_id: got %d %s, want 400", w.Code, w.Body.String())
	}
	if w := postSetRole("999999", "admin"); w.Code != http.StatusNotFound {
		t.Fatalf("set-role missing user_id: got %d %s, want 404", w.Code, w.Body.String())
	}
	var forged int
	_ = app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_audit_log WHERE action = 'role_changed' AND row_id IN ('0', '999999')`).Scan(&forged)
	if forged != 0 {
		t.Fatalf("expected 0 forged role_changed audit rows, got %d", forged)
	}

	if w := bearerJSONRequest(mux, http.MethodPost, "/_admin/api/notes/unknown_action", adminSess, map[string]any{}); w.Code != http.StatusNotFound {
		t.Fatalf("POST /_admin/api/notes/unknown_action: got %d %s, want 404", w.Code, w.Body.String())
	}
}

func TestImportStatusAndRecordingsEmptyArrays(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model Note {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("notes")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: EmptyArraysTest
auth:
  identifier: email
recording:
  production: true
access:
  notes:
    all: self
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, true, "http://example.com")

	adminSess := createCrudScopeSession(t, app, "admin@example.com", "admin", "", "")

	// 1. GET /api/_import/{id} with 0 chunks -> received_chunks: []
	csvData := []byte("title\nhello\n")
	sum := sha256.Sum256(csvData)
	cw := bearerJSONRequest(mux, http.MethodPost, "/api/_import", adminSess, map[string]any{
		"table":  "notes",
		"format": "csv",
		"bytes":  len(csvData),
		"sha256": hex.EncodeToString(sum[:]),
	})
	if cw.Code != http.StatusOK {
		t.Fatalf("create import: %d %s", cw.Code, cw.Body.String())
	}
	var ir map[string]any
	_ = json.Unmarshal(cw.Body.Bytes(), &ir)
	impID, _ := ir["import_id"].(string)

	sw := bearerJSONRequest(mux, http.MethodGet, "/api/_import/"+impID, adminSess, nil)
	if sw.Code != http.StatusOK || strings.Contains(sw.Body.String(), `"received_chunks":null`) || !strings.Contains(sw.Body.String(), `"received_chunks":[]`) {
		t.Fatalf("GET /api/_import/{id} empty chunks: %d %s", sw.Code, sw.Body.String())
	}

	// 2. GET /_internal/recordings when empty -> [] (not null)
	rw := bearerJSONRequest(mux, http.MethodGet, "/_internal/recordings", adminSess, nil)
	if rw.Code != http.StatusOK || strings.TrimSpace(rw.Body.String()) != "[]" {
		t.Fatalf("GET /_internal/recordings empty: %d %q, want 200 []", rw.Code, rw.Body.String())
	}
}

func TestSingletonAndTransactionHideTableExistence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model UserPref {
  id      Int     @id @default(autoincrement())
  user_id Int     @unique
  theme   String?
  @@map("user_prefs")
}

model WriteOncePref {
  id      Int     @id @default(autoincrement())
  user_id Int     @unique
  theme   String?
  @@map("write_once_prefs")
}

model Catalog {
  id    Int    @id @default(autoincrement())
  title String
  @@map("catalog")
}

model Secret {
  id   Int    @id @default(autoincrement())
  note String
  @@map("secrets")
}

model HiddenTbl {
  id  Int    @id @default(autoincrement())
  val String
  @@map("hidden_tbl")
}

model Post {
  id      Int    @id @default(autoincrement())
  user_id Int
  title   String
  @@map("posts")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: OracleTest
auth:
  identifier: email
access:
  secrets:
    all: admin
  hidden_tbl:
    all: off
  catalog:
    read: everyone
    write: admin
    update: admin
  write_once_prefs:
    read: self
    write: self
    update: admin
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, false, "http://example.com")

	userSess := createCrudScopeSession(t, app, "user@example.com", "user", "", "")
	tokW := bearerJSONRequest(mux, http.MethodPost, "/api/_auth/api-tokens", userSess, map[string]any{
		"name": "ro", "scopes": "posts:read",
	})
	if tokW.Code != http.StatusOK {
		t.Fatalf("mint token: %d %s", tokW.Code, tokW.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(tokW.Body.Bytes(), &tokResp)
	roToken, _ := tokResp["token"].(string)

	// Singleton PATCH must answer identically (404) for forbidden/off/nonexistent tables.
	wMissing := bearerJSONRequest(mux, http.MethodPatch, "/api/no_such_table", userSess, map[string]any{"x": 1})
	wSecret := bearerJSONRequest(mux, http.MethodPatch, "/api/secrets", userSess, map[string]any{"note": "x"})
	wHidden := bearerJSONRequest(mux, http.MethodPatch, "/api/hidden_tbl", userSess, map[string]any{"val": "x"})
	if wMissing.Code != http.StatusNotFound || wSecret.Code != http.StatusNotFound || wHidden.Code != http.StatusNotFound {
		t.Fatalf("singleton user oracle: missing=%d secret=%d(%s) hidden=%d(%s)",
			wMissing.Code, wSecret.Code, wSecret.Body.String(), wHidden.Code, wHidden.Body.String())
	}
	if wSecret.Body.String() != wMissing.Body.String() || wHidden.Body.String() != wMissing.Body.String() {
		t.Fatalf("singleton 404 body mismatch: missing=%q secret=%q hidden=%q",
			wMissing.Body.String(), wSecret.Body.String(), wHidden.Body.String())
	}

	// Anonymous PATCH on an `all: off` table must match nonexistent (404, not 401).
	wHiddenAnon := bearerJSONRequest(mux, http.MethodPatch, "/api/hidden_tbl", "", map[string]any{"val": "x"})
	wMissingAnon := bearerJSONRequest(mux, http.MethodPatch, "/api/no_such_table", "", map[string]any{"val": "x"})
	if wHiddenAnon.Code != http.StatusNotFound || wHiddenAnon.Body.String() != wMissingAnon.Body.String() {
		t.Fatalf("singleton anon off oracle: hidden=%d(%q) missing=%d(%q)",
			wHiddenAnon.Code, wHiddenAnon.Body.String(), wMissingAnon.Code, wMissingAnon.Body.String())
	}

	// Readable table whose writes are admin-only returns 403 (not 400 schema error).
	wCat := bearerJSONRequest(mux, http.MethodPatch, "/api/catalog", userSess, map[string]any{"title": "x"})
	if wCat.Code != http.StatusForbidden {
		t.Fatalf("singleton readable admin-write table: got %d %s, want 403", wCat.Code, wCat.Body.String())
	}

	// Scoped read-only token is refused before schema/DB probe.
	wRO := bearerJSONRequest(mux, http.MethodPatch, "/api/user_prefs", roToken, map[string]any{"theme": "dark"})
	if wRO.Code != http.StatusForbidden {
		t.Fatalf("singleton ro token: got %d %s, want 403", wRO.Code, wRO.Body.String())
	}

	// Happy path: singleton create + update still work.
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/user_prefs", userSess, map[string]any{"theme": "dark"}); w.Code != http.StatusOK {
		t.Fatalf("singleton create: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/user_prefs", userSess, map[string]any{"theme": "light"}); w.Code != http.StatusOK {
		t.Fatalf("singleton update: %d %s", w.Code, w.Body.String())
	}

	// Table with write:self and update:admin still allows first create via singleton PATCH,
	// then refuses the second PATCH at handleUpdate's OpUpdate gate.
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/write_once_prefs", userSess, map[string]any{"theme": "init"}); w.Code != http.StatusOK {
		t.Fatalf("singleton write-once create: %d %s", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPatch, "/api/write_once_prefs", userSess, map[string]any{"theme": "change"}); w.Code != http.StatusForbidden {
		t.Fatalf("singleton write-once update: %d %s, want 403", w.Code, w.Body.String())
	}

	// Transaction syntax errors must answer 400 identically for unknown, admin-only, and off tables.
	for _, tc := range []struct {
		name string
		op   func(tbl string) map[string]any
	}{
		{"invalid_action", func(tbl string) map[string]any { return map[string]any{"table": tbl, "action": "bogus"} }},
		{"invalid_ref_op", func(tbl string) map[string]any {
			return map[string]any{"table": tbl, "action": "insert", "ref": "x", "ref_op": 5}
		}},
	} {
		wMiss := bearerJSONRequest(mux, http.MethodPost, "/api/_transaction", userSess, map[string]any{"operations": []any{tc.op("no_such_table")}})
		wSec := bearerJSONRequest(mux, http.MethodPost, "/api/_transaction", userSess, map[string]any{"operations": []any{tc.op("secrets")}})
		wHid := bearerJSONRequest(mux, http.MethodPost, "/api/_transaction", userSess, map[string]any{"operations": []any{tc.op("hidden_tbl")}})
		if wMiss.Code != http.StatusBadRequest || wSec.Code != http.StatusBadRequest || wHid.Code != http.StatusBadRequest {
			t.Fatalf("tx %s: missing=%d secret=%d hidden=%d, want all 400", tc.name, wMiss.Code, wSec.Code, wHid.Code)
		}
		if wMiss.Body.String() != wSec.Body.String() || wMiss.Body.String() != wHid.Body.String() {
			t.Fatalf("tx %s body mismatch: missing=%q secret=%q hidden=%q", tc.name, wMiss.Body.String(), wSec.Body.String(), wHid.Body.String())
		}
	}
}

func TestCursorPaginationNonIDTable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.prisma", `
model KvStore {
  key String @id
  val String
  @@map("kv_store")
}

model Post {
  id    Int    @id @default(autoincrement())
  title String
  @@map("posts")
}
`)
	writeTestFile(t, dir, "app.yaml", `site_name: CursorTest
access:
  kv_store:
    all: anon
  posts:
    all: anon
`)
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	if _, err := app.DB.Exec(`INSERT INTO kv_store (key, val) VALUES ('k1', 'v1'), ('k2', 'v2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`INSERT INTO posts (title) VALUES ('p1'), ('p2')`); err != nil {
		t.Fatal(err)
	}
	mux := buildAppMux(app, false, "http://example.com")

	if w := bearerJSONRequest(mux, http.MethodGet, "/api/kv_store", "", nil); w.Code != http.StatusOK {
		t.Fatalf("offset list kv_store: %d %s", w.Code, w.Body.String())
	}
	wCursor := bearerJSONRequest(mux, http.MethodGet, "/api/kv_store?cursor=k1", "", nil)
	if wCursor.Code != http.StatusBadRequest {
		t.Fatalf("cursor list kv_store: got %d %s, want 400", wCursor.Code, wCursor.Body.String())
	}

	wPosts := bearerJSONRequest(mux, http.MethodGet, "/api/posts?cursor=0&fields=title&limit=1", "", nil)
	if wPosts.Code != http.StatusOK {
		t.Fatalf("cursor list posts: %d %s", wPosts.Code, wPosts.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(wPosts.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode posts cursor: %v", err)
	}
	if resp["next_cursor"] == nil {
		t.Fatalf("posts cursor missing next_cursor: %s", wPosts.Body.String())
	}
}

func TestPublicRolePDFAndDiscovery(t *testing.T) {
	// Not parallel: overrides package-level pdfChromeLocator during sub-check.
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", `site_name: DiscoveryTest
auth:
  identifier: email
features:
  exports: true
seo:
  url: "https://example.test/a&b"
  site_name: "Acme & Co"
`)
	writeTestFile(t, dir, "index.html", `<page title="Home"><p>Home</p></page>`)
	writeTestFile(t, dir, "brochure.html", `<page role="public" title="Brochure"><p>Public brochure</p></page>`)
	writeTestFile(t, dir, "about.html", `<page title="About"><p>About</p></page>`)
	writeTestFile(t, dir, "staff.html", `<page role="admin" title="Staff"><p>Staff only</p></page>`)

	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, false, "https://example.test")
	userSess := createCrudScopeSession(t, app, "user@example.com", "user", "", "")

	// Stub Chrome lookup to empty so PDF checks verify auth/role gates deterministically without launching Chrome.
	origLocator := pdfChromeLocator
	pdfChromeLocator = func() string { return "" }
	t.Cleanup(func() { pdfChromeLocator = origLocator })

	// role="public" must pass auth/role on /pdf/brochure for both anon and regular users (reaching 501 Chrome unavailable, not 401/403).
	if w := bearerJSONRequest(mux, http.MethodGet, "/pdf/brochure", "", nil); w.Code != http.StatusNotImplemented {
		t.Fatalf("GET /pdf/brochure anon: got %d %s, want 501", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/pdf/brochure", userSess, nil); w.Code != http.StatusNotImplemented {
		t.Fatalf("GET /pdf/brochure user: got %d %s, want 501", w.Code, w.Body.String())
	}
	// role="admin" must still be refused on /pdf/staff.
	if w := bearerJSONRequest(mux, http.MethodGet, "/pdf/staff", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("GET /pdf/staff anon: got %d, want 401", w.Code)
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/pdf/staff", userSess, nil); w.Code != http.StatusForbidden {
		t.Fatalf("GET /pdf/staff user: got %d, want 403", w.Code)
	}

	// Sitemap must be valid XML (escaping `&`), deterministic, include /brochure, and exclude /staff.
	wMap1 := bearerJSONRequest(mux, http.MethodGet, "/sitemap.xml", "", nil)
	if wMap1.Code != http.StatusOK {
		t.Fatalf("GET /sitemap.xml: %d", wMap1.Code)
	}
	var parsed any
	if err := xml.Unmarshal(wMap1.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("sitemap.xml invalid XML: %v\nbody=%s", err, wMap1.Body.String())
	}
	sMap := wMap1.Body.String()
	if !strings.Contains(sMap, "/brochure") || strings.Contains(sMap, "/staff") {
		t.Fatalf("sitemap.xml unexpected pages: %s", sMap)
	}
	for i := 0; i < 10; i++ {
		if got := GenerateSitemap(app, "https://example.test/a&b"); got != sMap {
			t.Fatalf("GenerateSitemap non-deterministic:\ngot:  %s\nwant: %s", got, sMap)
		}
	}

	// llms.txt and feed.xml must include /brochure, exclude /staff, and llms.txt must be deterministic.
	wLLMs := bearerJSONRequest(mux, http.MethodGet, "/llms.txt", "", nil)
	sLLMs := wLLMs.Body.String()
	if !strings.Contains(sLLMs, "/brochure") || strings.Contains(sLLMs, "/staff") {
		t.Fatalf("llms.txt unexpected pages: %s", sLLMs)
	}
	for i := 0; i < 10; i++ {
		if got := GenerateLLMsTxt(app, "https://example.test/a&b"); got != sLLMs {
			t.Fatalf("GenerateLLMsTxt non-deterministic:\ngot:  %s\nwant: %s", got, sLLMs)
		}
	}
	wFeed := bearerJSONRequest(mux, http.MethodGet, "/feed.xml", "", nil)
	if !strings.Contains(wFeed.Body.String(), "/brochure") || strings.Contains(wFeed.Body.String(), "/staff") {
		t.Fatalf("feed.xml unexpected pages: %s", wFeed.Body.String())
	}
}

func TestI18nTranslateTemplateSinglePass(t *testing.T) {
	t.Parallel()
	in := &I18n{
		DefaultLang: "en",
		Translations: map[string]map[string]string{
			"en": {
				"self": `Use {{t "self"}} here`,
				"a":    `{{t 'b'}}`,
				"b":    `{{t "a"}}`,
				"hi":   "Hello",
			},
		},
	}
	got := in.TranslateTemplate(`<p>{{t "self"}} | {{t 'a'}} | {{t "hi"}} | {{t 'hi'}}</p>`, "en")
	want := `<p>Use {{t "self"}} here | {{t 'b'}} | Hello | Hello</p>`
	if got != want {
		t.Fatalf("TranslateTemplate:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestBillingDBErrorsNotMasked(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", `site_name: BillingErrTest
auth:
  identifier: email
  billing_provider: stripe
`)
	writeTestFile(t, dir, "env.yaml", "STRIPE_SECRET_KEY: sk_test_dummy\n")
	app, err := loadApp(dir)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	t.Cleanup(app.Shutdown)
	mux := buildAppMux(app, false, "http://example.com")
	userSess := createCrudScopeSession(t, app, "user@example.com", "user", "", "")

	// Healthy DB with no subscription row -> 200 {"status":"none"}
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_billing/me", userSess, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"none"`) {
		t.Fatalf("GET /api/_billing/me empty: %d %s", w.Code, w.Body.String())
	}
	// Drop _benmore_subscriptions to force a real SQLite error -> must return 500, not 200 "none" or 404.
	if _, err := app.DB.Exec(`DROP TABLE _benmore_subscriptions`); err != nil {
		t.Fatal(err)
	}
	if w := bearerJSONRequest(mux, http.MethodGet, "/api/_billing/me", userSess, nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/_billing/me DB error: got %d %s, want 500", w.Code, w.Body.String())
	}
	if w := bearerJSONRequest(mux, http.MethodPost, "/api/_billing/portal", userSess, map[string]any{}); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/_billing/portal DB error: got %d %s, want 500", w.Code, w.Body.String())
	}
}
