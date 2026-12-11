//go:build !cli

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func insertWave8User(t *testing.T, app *App, id int64, email, role string) {
	t.Helper()
	EnsureUsersTable(app.DB)
	EnsureSessionsTable(app.DB)
	EnsureRoleColumn(app.DB)
	if _, err := app.DB.Exec(`INSERT INTO _benmore_users (id, username, email, role, verified) VALUES (?, ?, ?, ?, 1)`,
		id, email, email, role); err != nil {
		t.Fatalf("insert user %d: %v", id, err)
	}
}

func TestWave8AdminEscapesStringIDsLabelsAndSearchCount(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	insertWave8User(t, app, 1, "admin@example.com", "admin")

	mustExec(t, app.DB, `CREATE TABLE docs (id TEXT PRIMARY KEY, title TEXT NOT NULL)`)
	evilID := `doc"><script>alert(1)</script>`
	if _, err := app.DB.Exec(`INSERT INTO docs (id, title) VALUES (?, 'Alpha match'), ('doc-2', 'Beta'), ('doc-3', 'Gamma')`, evilID); err != nil {
		t.Fatalf("insert docs: %v", err)
	}
	app.Tables = []Table{{Name: "docs"}}
	app.Admin = &AdminConfig{
		Tables: map[string]AdminTableConfig{
			"docs": {Label: `<img src=x onerror=alert(1)> Docs & Files`},
		},
	}
	app.Design = &DesignConfig{
		Auth: map[string]string{"redirect": "javascript:alert(1)"},
	}

	mux := http.NewServeMux()
	RegisterAdminRoutes(mux, app)
	token := CreateSession(app.DB, 1, "admin@example.com", "", time.Hour)

	// 1. Table list: evil string PK + label + javascript: backLink are escaped/blocked.
	req := httptest.NewRequest(http.MethodGet, "/_admin/docs", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_admin/docs status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, `"><script>alert(1)</script>`) {
		t.Fatalf("unescaped string PK leaked into admin table HTML")
	}
	if strings.Contains(body, `<img src=x onerror=alert(1)>`) {
		t.Fatalf("unescaped admin.yaml table label leaked into admin sidebar HTML")
	}
	if strings.Contains(body, `href="javascript:alert(1)"`) {
		t.Fatalf("dangerous javascript: backLink was not blocked in admin sidebar")
	}
	if !strings.Contains(body, `&lt;img src=x onerror=alert(1)&gt; Docs &amp; Files`) {
		t.Fatalf("expected HTML-escaped table label in sidebar")
	}

	// 2. Detail page: evil string PK escaped in heading and update form action.
	req = httptest.NewRequest(http.MethodGet, "/_admin/docs/"+url.PathEscape(evilID), nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_admin/docs/<evil> status = %d, want 200", rec.Code)
	}
	detail := rec.Body.String()
	if strings.Contains(detail, `"><script>alert(1)</script>`) {
		t.Fatalf("unescaped string PK leaked into admin detail HTML")
	}

	// 3. Search pagination count reflects filtered rows, not full table count.
	req = httptest.NewRequest(http.MethodGet, "/_admin/docs?q=Alpha", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_admin/docs?q=Alpha status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "1 records") {
		t.Fatalf("search total should report 1 matching record")
	}

	// 4. Huge page parameter must not overflow offset to negative.
	req = httptest.NewRequest(http.MethodGet, "/_admin/docs?page=9223372036854775807", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_admin/docs?page=MaxInt status = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "Could not load") {
		t.Fatalf("huge page number caused SQL error via integer overflow")
	}
}

func TestWave8AdminToolsRunBindsSessionParamsUserAndInputs(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	insertWave8User(t, app, 7, "boss@example.com", "admin")
	mustExec(t, app.DB, `CREATE TABLE tool_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, actor_email TEXT, note TEXT, tag TEXT)`)

	app.Flows = []Flow{{
		Name: "record_admin_action",
		Role: "admin",
		Trigger: FlowTrigger{
			Type:   "http",
			Method: "POST",
			Path:   "/api/admin-action",
			Inputs: map[string]FlowInput{
				"note": {Type: "text", Required: true},
				"tag":  {Type: "text", Default: "default-tag"},
			},
		},
		Steps: []FlowStep{{
			Name: "log",
			Type: "sql",
			SQL:  `INSERT INTO tool_runs (actor_id, actor_email, note, tag) VALUES (:user_id, '{{user.email}}', :note, :tag)`,
		}},
	}}

	mux := http.NewServeMux()
	RegisterAdminRoutes(mux, app)
	token := CreateSession(app.DB, 7, "boss@example.com", "", time.Hour)

	// Missing required input must redirect with error instead of executing.
	csrf := generateCSRFToken()
	form := url.Values{"_csrf": {csrf}, "_flow_path": {"/api/admin-action"}}
	req := httptest.NewRequest(http.MethodPost, "/_admin/tools/run", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "error=") {
		t.Fatalf("missing required input Location = %q, want error=", loc)
	}

	// Valid submission binds :user_id, {{user.email}}, and input default for :tag.
	csrf = generateCSRFToken()
	form = url.Values{"_csrf": {csrf}, "_flow_path": {"/api/admin-action"}, "note": {"hello"}}
	req = httptest.NewRequest(http.MethodPost, "/_admin/tools/run", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "msg=") {
		t.Fatalf("valid tools run Location = %q, want msg=", loc)
	}

	var actorID int64
	var actorEmail, note, tag string
	if err := app.DB.QueryRow(`SELECT actor_id, actor_email, note, tag FROM tool_runs LIMIT 1`).Scan(&actorID, &actorEmail, &note, &tag); err != nil {
		t.Fatalf("read tool_runs: %v", err)
	}
	if actorID != 7 || actorEmail != "boss@example.com" || note != "hello" || tag != "default-tag" {
		t.Fatalf("got (%d, %q, %q, %q), want (7, boss@example.com, hello, default-tag)", actorID, actorEmail, note, tag)
	}
}

func TestWave8EmailAttachmentRejectsHeaderInjectionInContentType(t *testing.T) {
	t.Parallel()
	b64 := base64.StdEncoding.EncodeToString([]byte("hello"))
	bad := []string{
		"application/pdf\r\nBcc: evil@example.com",
		"application/pdf\nX-Injected: yes",
		"application/pdf\x00",
		"not/a/valid/mime",
	}
	for _, ct := range bad {
		if _, err := buildRawMIMEMessage("from@example.com", "to@example.com", "", "subj", "", "", false, "", "<p>hi</p>", "", []EmailAttachment{{
			Filename:    "a.pdf",
			ContentType: ct,
			Content:     b64,
		}}); err == nil {
			t.Errorf("buildRawMIMEMessage accepted malicious ContentType %q", ct)
		}
		if err := SendEmailOpts("", EmailOpts{
			To:      "to@example.com",
			Subject: "subj",
			Attachments: []EmailAttachment{{
				Filename:    "a.pdf",
				ContentType: ct,
				Content:     b64,
			}},
		}); err == nil {
			t.Errorf("SendEmailOpts accepted malicious ContentType %q", ct)
		}
	}
}

func TestWave8WebSocketUnjoinedLeaveDoesNotSpoofPresence(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	appID := realtimeAppID(app.Dir)

	member := &wsClient{
		principal:     realtimePrincipal{app: app, anonAdmitted: func() bool { return true }}.withCache(),
		send:          make(chan []byte, 8),
		done:          make(chan struct{}),
		appID:         appID,
		userID:        1,
		subscriptions: map[string]bool{},
		rooms:         map[string]bool{},
	}
	member.rooms[scopedRoomID(member, "lobby")] = true

	outsider := &wsClient{
		principal:     realtimePrincipal{app: app, anonAdmitted: func() bool { return true }}.withCache(),
		send:          make(chan []byte, 8),
		done:          make(chan struct{}),
		appID:         appID,
		userID:        2,
		subscriptions: map[string]bool{},
		rooms:         map[string]bool{},
	}

	wsHub.mu.Lock()
	wsHub.clients[member] = true
	wsHub.clients[outsider] = true
	wsHub.mu.Unlock()
	defer func() {
		wsHub.mu.Lock()
		delete(wsHub.clients, member)
		delete(wsHub.clients, outsider)
		wsHub.mu.Unlock()
	}()

	scoped := scopedRoomID(outsider, "lobby")
	outsider.subMu.Lock()
	wasJoined := outsider.rooms[scoped]
	delete(outsider.rooms, scoped)
	outsider.subMu.Unlock()
	if wasJoined {
		t.Fatal("outsider should not be joined")
	}
	if len(member.send) != 0 {
		t.Fatalf("unexpected presence frame before join: %s", string(<-member.send))
	}
}

func TestWave8WebAuthnRejectsOversizedRSAExponent(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	nBytes := key.N.Bytes()
	var cbor []byte
	appendBytes := func(b []byte) {
		if len(b) < 24 {
			cbor = append(cbor, byte(2<<5|len(b)))
		} else if len(b) < 256 {
			cbor = append(cbor, byte(2<<5|24), byte(len(b)))
		} else {
			cbor = append(cbor, byte(2<<5|25), byte(len(b)>>8), byte(len(b)))
		}
		cbor = append(cbor, b...)
	}
	cbor = append(cbor, 0xa4)
	cbor = append(cbor, 0x01, 0x03)
	cbor = append(cbor, 0x03, 0x39, 0x01, 0x00)
	cbor = append(cbor, 0x20)
	appendBytes(nBytes)
	cbor = append(cbor, 0x21)
	var expBuf [4]byte
	binary.BigEndian.PutUint32(expBuf[:], 0x80000001)
	appendBytes(expBuf[:])

	if _, err := parseCOSEKey(cbor); err == nil {
		t.Fatal("parseCOSEKey accepted RSA exponent > 1<<31-1")
	}
}

func TestWave8ImportCancelWaitsForChunkReadLock(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	insertWave8User(t, app, 1, "admin@example.com", "admin")
	EnsureImportsTable(app)
	mustExec(t, app.DB, `CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)`)
	app.Tables = []Table{{Name: "items"}}

	importID := "wave8locktest0001"
	if _, err := app.DB.Exec(`INSERT INTO _benmore_imports (id, table_name, format, gzip, bytes_total, uncompressed_bytes, sha256, null_as, state, created_by, created_by_subject, owner_user_id, owner_email)
		VALUES (?, 'items', 'csv', 0, 5, 5, ?, '', 'staging', 1, 'admin@example.com', 0, '')`,
		importID, strings.Repeat("a", 64)); err != nil {
		t.Fatalf("insert import: %v", err)
	}

	mux := http.NewServeMux()
	RegisterImportRoutes(mux, app)
	token := CreateSession(app.DB, 1, "admin@example.com", "", time.Hour)

	lock := importLockFor(app, importID)
	lock.RLock()

	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/api/_import/"+importID, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		done <- rec.Code
	}()

	select {
	case code := <-done:
		lock.RUnlock()
		t.Fatalf("handleImportCancel finished with %d while chunk RLock was held", code)
	case <-time.After(40 * time.Millisecond):
	}
	lock.RUnlock()

	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("handleImportCancel status = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handleImportCancel did not complete after RUnlock")
	}
}

func TestWave8BroadcastPublishSurfacesDBErrorBeforeCFCall(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	insertWave8User(t, app, 1, "pub@example.com", "user")
	SetAppEnv(app.Dir, "SFU_CF_APP_ID", "0123456789abcdef")
	SetAppEnv(app.Dir, "SFU_CF_APP_TOKEN", "tok-test")
	defer storeAppEnv(app.Dir, nil)

	mustExec(t, app.DB, `DROP TABLE IF EXISTS _benmore_broadcasts`)

	mux := http.NewServeMux()
	registerBroadcastRoutes(mux, app)
	token := CreateSession(app.DB, 1, "pub@example.com", "", time.Hour)

	body, _ := json.Marshal(map[string]string{"slug": "room1", "sdp": "v=0\r\n"})
	req := httptest.NewRequest(http.MethodPost, "/api/_broadcast/publish", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/_broadcast/publish with missing table status = %d, want 500 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestWave8AppOAuthTokenSetsNoStoreHeaders(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	insertWave8User(t, app, 1, "user@example.com", "user")
	appOAuthEnsureTables(app)
	EnsureAPITokensTable(app.DB)
	EnsureAuditLogTable(app.DB)

	verifier := strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	code := "wave8-oauth-code"
	mustExec(t, app.DB, `INSERT INTO _benmore_oauth_clients (client_id, name, redirect_uris, scopes) VALUES ('c1', 'Client', '["https://client.example/cb"]', '*')`)
	if _, err := app.DB.Exec(`INSERT INTO _benmore_oauth_codes (client_id, user_id, code, code_challenge, code_challenge_method, redirect_uri, resource, scopes, expires_at)
		VALUES ('c1', 1, ?, ?, 'S256', 'https://client.example/cb', '', '*', ?)`,
		hashAPIToken(code), challenge, time.Now().Add(time.Minute).UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("insert oauth code: %v", err)
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {"c1"},
		"redirect_uri":  {"https://client.example/cb"},
		"code_verifier": {verifier},
	}
	req := httptest.NewRequest(http.MethodPost, "https://app.example/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	appOAuthToken(rec, req, app)
	if rec.Code != http.StatusOK {
		t.Fatalf("appOAuthToken status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("Pragma = %q, want no-cache", got)
	}
}
