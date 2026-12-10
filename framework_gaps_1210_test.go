//go:build !cli

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransactionCascadesSoftDeleteToChildren(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, ddl := range []string{
		`CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, deleted_at DATETIME)`,
		`CREATE TABLE order_items (id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER REFERENCES orders(id), name TEXT, deleted_at DATETIME)`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	_ = EnsureUsersTable(db)
	EnsureSessionsTable(db)
	EnsureAuditLogTable(db)
	EnsureJobsTable(db)
	EnsureWebhooksTable(db)

	if _, err := db.Exec(`INSERT INTO orders (id, title) VALUES (1, 'Order A'), (2, 'Order B')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO order_items (id, order_id, name) VALUES (10, 1, 'Item A1'), (11, 2, 'Item B1')`); err != nil {
		t.Fatal(err)
	}

	app := &App{
		Dir: dir,
		DB:  db,
		Tables: []Table{
			{Name: "orders", Columns: []Column{{Name: "id", PK: true}, {Name: "title"}, {Name: "deleted_at"}}},
			{Name: "order_items", Columns: []Column{{Name: "id", PK: true}, {Name: "order_id"}, {Name: "name"}, {Name: "deleted_at"}}},
		},
		JoinMap: map[string]map[string]ForeignKey{
			"order_items": {"order_id": {Table: "orders", Column: "id"}},
		},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{
			"orders":      {OpRead: "admin", OpWrite: "admin", OpUpdate: "admin", OpDelete: "admin"},
			"order_items": {OpRead: "admin", OpWrite: "admin", OpUpdate: "admin", OpDelete: "admin"},
		}},
	}
	sid := seedTestAdminSession(t, db, "admin@example.com")

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/_transaction", func(w http.ResponseWriter, r *http.Request) {
		handleTransaction(w, r, app)
	})

	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/_transaction", strings.NewReader(
		`{"operations":[{"table":"orders","action":"delete","id":1}]}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sid)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("transaction delete status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var parentDel, childADel, childBDel sql.NullString
	if err := db.QueryRow(`SELECT deleted_at FROM orders WHERE id = 1`).Scan(&parentDel); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT deleted_at FROM order_items WHERE id = 10`).Scan(&childADel); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT deleted_at FROM order_items WHERE id = 11`).Scan(&childBDel); err != nil {
		t.Fatal(err)
	}
	if !parentDel.Valid {
		t.Fatal("expected parent order 1 to be soft-deleted")
	}
	if !childADel.Valid {
		t.Fatal("expected child item 10 to be cascade soft-deleted via /api/_transaction")
	}
	if childBDel.Valid {
		t.Fatal("expected unrelated child item 11 to remain live")
	}
}

func TestTransactionAndFormJSONObjectsOnSQLSchemaTables(t *testing.T) {
	t.Parallel()
	if got := jsonToFormValue(map[string]any{"a": 1}); got != `{"a":1}` {
		t.Fatalf("jsonToFormValue(map) = %q, want JSON object", got)
	}
	if got := jsonToFormValue([]any{"x", "y"}); got != `["x","y"]` {
		t.Fatalf("jsonToFormValue(slice) = %q, want JSON array", got)
	}

	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE configs (id INTEGER PRIMARY KEY AUTOINCREMENT, meta TEXT, tags TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = EnsureUsersTable(db)
	EnsureSessionsTable(db)
	EnsureAuditLogTable(db)
	EnsureJobsTable(db)
	EnsureWebhooksTable(db)

	app := &App{
		Dir: dir,
		DB:  db,
		Tables: []Table{
			{Name: "configs", Columns: []Column{{Name: "id", PK: true}, {Name: "meta", Type: "TEXT"}, {Name: "tags", Type: "TEXT"}}},
		},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{
			"configs": {OpRead: "admin", OpWrite: "admin", OpUpdate: "admin", OpDelete: "admin"},
		}},
	}
	sid := seedTestAdminSession(t, db, "admin@example.com")

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/_transaction", func(w http.ResponseWriter, r *http.Request) {
		handleTransaction(w, r, app)
	})

	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/_transaction", strings.NewReader(
		`{"operations":[{"table":"configs","action":"insert","data":{"meta":{"k":"v"},"tags":["a","b"]}}]}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sid)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("transaction insert status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var meta, tags string
	if err := db.QueryRow(`SELECT meta, tags FROM configs WHERE id = 1`).Scan(&meta, &tags); err != nil {
		t.Fatal(err)
	}
	if meta != `{"k":"v"}` || tags != `["a","b"]` {
		t.Fatalf("stored meta=%q tags=%q, want JSON literals", meta, tags)
	}

	upd := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/_transaction", strings.NewReader(
		`{"operations":[{"table":"configs","action":"update","id":1,"data":{"meta":{"k":"v2"},"tags":["c"]}}]}`,
	))
	upd.Header.Set("Content-Type", "application/json")
	upd.Header.Set("Authorization", "Bearer "+sid)
	urec := httptest.NewRecorder()
	mux.ServeHTTP(urec, upd)
	if urec.Code != http.StatusOK {
		t.Fatalf("transaction update status = %d, body = %s", urec.Code, urec.Body.String())
	}
	if err := db.QueryRow(`SELECT meta, tags FROM configs WHERE id = 1`).Scan(&meta, &tags); err != nil {
		t.Fatal(err)
	}
	if meta != `{"k":"v2"}` || tags != `["c"]` {
		t.Fatalf("updated meta=%q tags=%q, want JSON literals", meta, tags)
	}
}

func TestFieldsProjectionPreservesIncludes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, ddl := range []string{
		`CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)`,
		`CREATE TABLE deals (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, contact_id INTEGER REFERENCES contacts(id))`,
		`CREATE TABLE tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, deal_id INTEGER REFERENCES deals(id), summary TEXT)`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO contacts (id, name) VALUES (10, 'Ada')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO deals (id, title, contact_id) VALUES (1, 'Enterprise', 10)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tasks (id, deal_id, summary) VALUES (100, 1, 'Send contract')`); err != nil {
		t.Fatal(err)
	}

	app := &App{
		Dir: dir,
		DB:  db,
		Tables: []Table{
			{Name: "contacts", Columns: []Column{{Name: "id", PK: true}, {Name: "name"}}},
			{Name: "deals", Columns: []Column{{Name: "id", PK: true}, {Name: "title"}, {Name: "contact_id"}}},
			{Name: "tasks", Columns: []Column{{Name: "id", PK: true}, {Name: "deal_id"}, {Name: "summary"}}},
		},
		JoinMap: map[string]map[string]ForeignKey{
			"deals": {"contact_id": {Table: "contacts", Column: "id"}},
			"tasks": {"deal_id": {Table: "deals", Column: "id"}},
		},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{
			"contacts": {OpRead: "anon"},
			"deals":    {OpRead: "anon"},
			"tasks":    {OpRead: "anon"},
		}},
	}

	checkDealRow := func(t *testing.T, row map[string]any) {
		t.Helper()
		if row["title"] != "Enterprise" {
			t.Fatalf("title = %v, want Enterprise", row["title"])
		}
		if _, leaked := row["contact_id"]; leaked {
			t.Fatalf("unrequested helper column contact_id leaked into projected row: %v", row)
		}
		if _, leaked := row["id"]; leaked {
			t.Fatalf("unrequested helper column id leaked into projected row: %v", row)
		}
		contact, ok := row["contact"].(map[string]any)
		if !ok || contact["name"] != "Ada" {
			t.Fatalf("contact include missing or wrong under ?fields=title: %#v", row["contact"])
		}
		tasks, ok := row["tasks"].([]any)
		if !ok || len(tasks) != 1 {
			t.Fatalf("tasks include missing or empty under ?fields=title: %#v", row["tasks"])
		}
	}

	// 1. Offset list
	rec := httptest.NewRecorder()
	handleList(rec, httptest.NewRequest(http.MethodGet, "/api/deals?fields=title&include=contact,tasks", nil), app, "deals")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var listRows []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &listRows); err != nil || len(listRows) != 1 {
		t.Fatalf("list body = %s, err = %v", rec.Body.String(), err)
	}
	checkDealRow(t, listRows[0])

	// 2. Cursor list
	crec := httptest.NewRecorder()
	handleList(crec, httptest.NewRequest(http.MethodGet, "/api/deals?cursor=0&fields=title&include=contact,tasks", nil), app, "deals")
	if crec.Code != http.StatusOK {
		t.Fatalf("cursor list status = %d, body = %s", crec.Code, crec.Body.String())
	}
	var cursorResp struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(crec.Body.Bytes(), &cursorResp); err != nil || len(cursorResp.Data) != 1 {
		t.Fatalf("cursor body = %s, err = %v", crec.Body.String(), err)
	}
	checkDealRow(t, cursorResp.Data[0])

	// 3. Single-row read
	srec := httptest.NewRecorder()
	handleRead(srec, httptest.NewRequest(http.MethodGet, "/api/deals/1?fields=title&include=contact,tasks", nil), app, "deals")
	if srec.Code != http.StatusOK {
		t.Fatalf("single read status = %d, body = %s", srec.Code, srec.Body.String())
	}
	var singleRow map[string]any
	if err := json.Unmarshal(srec.Body.Bytes(), &singleRow); err != nil {
		t.Fatalf("single read body = %s, err = %v", srec.Body.String(), err)
	}
	checkDealRow(t, singleRow)
}

func TestEmptyListEndpointsReturnJSONArraysNotNull(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO notes (id, title) VALUES (1, 'hello')`); err != nil {
		t.Fatal(err)
	}
	_ = EnsureUsersTable(db)
	EnsureSessionsTable(db)
	EnsureAuditLogTable(db)
	EnsureJobsTable(db)
	EnsureWebhooksTable(db)
	EnsureSavedViewsTable(db)

	app := &App{
		Dir: dir,
		DB:  db,
		Tables: []Table{
			{Name: "notes", Columns: []Column{{Name: "id", PK: true}, {Name: "title"}}},
		},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{
			"notes": {OpRead: "anon", OpWrite: "admin"},
		}},
	}
	sid := seedTestAdminSession(t, db, "admin@example.com")

	// Empty cursor list
	crec := httptest.NewRecorder()
	handleList(crec, httptest.NewRequest(http.MethodGet, "/api/notes?cursor=999", nil), app, "notes")
	if crec.Code != http.StatusOK || !strings.Contains(crec.Body.String(), `"data":[]`) {
		t.Fatalf("empty cursor page = %d %s, want data:[]", crec.Code, crec.Body.String())
	}

	// Empty saved views + missing/non-object spec rejection
	mux := http.NewServeMux()
	RegisterQueryAPI(mux, app)
	vreq := httptest.NewRequest(http.MethodGet, "/api/_query/views", nil)
	vreq.Header.Set("Authorization", "Bearer "+sid)
	vrec := httptest.NewRecorder()
	mux.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusOK || !strings.Contains(vrec.Body.String(), `"views":[]`) {
		t.Fatalf("empty saved views = %d %s, want views:[]", vrec.Code, vrec.Body.String())
	}

	for _, bad := range []string{`{"name":"missing-spec"}`, `{"name":"arr-spec","spec":[1,2]}`} {
		breq := httptest.NewRequest(http.MethodPost, "/api/_query/views", strings.NewReader(bad))
		breq.Header.Set("Authorization", "Bearer "+sid)
		brec := httptest.NewRecorder()
		mux.ServeHTTP(brec, breq)
		if brec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/_query/views with %s: status = %d, want 400", bad, brec.Code)
		}
	}

	// Empty batch create (all items lack writable fields)
	batchReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/notes/batch", strings.NewReader(`[{"unknown":1}]`))
	batchReq.Header.Set("Authorization", "Bearer "+sid)
	batchRec := httptest.NewRecorder()
	handleBatchCreate(batchRec, batchReq, app, "notes")
	if batchRec.Code != http.StatusOK || !strings.Contains(batchRec.Body.String(), `"ids":[]`) {
		t.Fatalf("empty batch create = %d %s, want ids:[]", batchRec.Code, batchRec.Body.String())
	}
}

func TestNDJSONImportSerializesNestedJSONOnSQLTables(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT, tags TEXT)`); err != nil {
		t.Fatal(err)
	}
	app := &App{
		Dir: dir,
		DB:  db,
		Tables: []Table{
			{Name: "events", Columns: []Column{{Name: "id", PK: true}, {Name: "payload", Type: "TEXT"}, {Name: "tags", Type: "TEXT"}}},
		},
	}
	EnsureImportsTable(app)

	ndjson := "{\"payload\":{\"kind\":\"click\",\"n\":3},\"tags\":[\"web\",\"ios\"]}\n"
	sum := sha256.Sum256([]byte(ndjson))
	sess := &importSession{
		ID:         "imp-nested-json",
		TableName:  "events",
		Format:     "ndjson",
		State:      importStateRunning,
		BytesTotal: int64(len(ndjson)),
		SHA256:     hex.EncodeToString(sum[:]),
	}
	if _, err := db.Exec(`INSERT INTO _benmore_imports (id, table_name, format, state, bytes_total, sha256) VALUES (?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.TableName, sess.Format, sess.State, sess.BytesTotal, sess.SHA256); err != nil {
		t.Fatal(err)
	}
	stageDir := importStagingDir(app, sess.ID)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "part-0"), []byte(ndjson), 0o600); err != nil {
		t.Fatal(err)
	}

	rows, err := runImportInner(app, sess)
	if err != nil {
		t.Fatalf("runImportInner failed on nested NDJSON object/array: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rows = %d, want 1", rows)
	}
	var payload, tags string
	if err := db.QueryRow(`SELECT payload, tags FROM events WHERE id = 1`).Scan(&payload, &tags); err != nil {
		t.Fatal(err)
	}
	if payload != `{"kind":"click","n":3}` || tags != `["web","ios"]` {
		t.Fatalf("imported payload=%q tags=%q, want JSON strings", payload, tags)
	}
}

func TestWorkflowTransitionRecordsCommentAndHXTrigger(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, status TEXT NOT NULL DEFAULT 'draft', updated_at DATETIME)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO orders (id, status) VALUES (1, 'draft')`); err != nil {
		t.Fatal(err)
	}
	_ = EnsureUsersTable(db)
	EnsureSessionsTable(db)
	EnsureAuditLogTable(db)
	EnsureJobsTable(db)
	EnsureWebhooksTable(db)

	wf := &Workflow{
		Name:    "order",
		Table:   "orders",
		Field:   "status",
		Initial: "draft",
		States:  []string{"draft", "approved"},
		Transitions: map[string]map[string]Transition{
			"draft": {"approved": {}},
		},
	}
	app := &App{
		Dir:       dir,
		DB:        db,
		Tables:    []Table{{Name: "orders", Columns: []Column{{Name: "id", PK: true}, {Name: "status"}, {Name: "updated_at"}}}},
		Workflows: &WorkflowConfig{Workflows: map[string]*Workflow{"order": wf}},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{
			"orders": {OpRead: "admin", OpUpdate: "admin"},
		}},
	}
	sid := seedTestAdminSession(t, db, "admin@example.com")

	mux := http.NewServeMux()
	registerWorkflows(mux, app)

	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/orders/1/transition", strings.NewReader(`{"to":"approved","comment":"verified PO"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sid)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("transition status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("HX-Trigger"), "benmore:changed") {
		t.Fatalf("HX-Trigger = %q, want benmore:changed", rec.Header().Get("HX-Trigger"))
	}
	var newVals string
	if err := db.QueryRow(`SELECT new_values FROM _benmore_audit_log WHERE action = 'transition' AND table_name = 'orders' ORDER BY id DESC LIMIT 1`).Scan(&newVals); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(newVals, `"comment":"verified PO"`) {
		t.Fatalf("audit new_values = %s, want recorded transition comment", newVals)
	}
}

func TestPasskeyRPNormalizesCaseAndDefaultPorts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		host   string
		tls    bool
		wantRP string
		wantOr string
	}{
		{"Example.COM:443", true, "example.com", "https://example.com"},
		{"Example.COM:80", false, "example.com", "http://example.com"},
		{"Example.COM:8443", true, "example.com", "https://example.com:8443"},
		{"[::1]:443", true, "::1", "https://[::1]"},
		{"localhost:8080", false, "localhost", "http://localhost:8080"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/_auth/passkeys/login/options", nil)
		req.Host = tc.host
		if tc.tls {
			req.TLS = &tls.ConnectionState{}
		}
		gotRP, gotOr := passkeyRP(req)
		if gotRP != tc.wantRP || gotOr != tc.wantOr {
			t.Errorf("passkeyRP(%q, tls=%v) = (%q, %q), want (%q, %q)", tc.host, tc.tls, gotRP, gotOr, tc.wantRP, tc.wantOr)
		}
	}
}

func seedTestAdminSession(t *testing.T, db *sql.DB, email string) string {
	t.Helper()
	res, err := db.Exec(`INSERT INTO _benmore_users (email, username, password_hash, role, verified) VALUES (?, ?, 'x', 'admin', 1)`, email, email)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	tok := generateToken(24)
	if _, err := db.Exec(`INSERT INTO _benmore_sessions (id, user_id, email, expires_at) VALUES (?, ?, ?, datetime('now', '+1 day'))`, tok, uid, email); err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestLockRenewAndReleaseRespectOwnership(t *testing.T) {
	t.Parallel()
	app := newCrudScopeApp(t)
	EnsureLocksTable(app.DB)
	app.Access.rules["notes"] = map[AccessOp]string{"read": "everyone", "update": "everyone"}
	mux := buildAppMux(app, true, "http://localhost")
	alice := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	bob := createCrudScopeSession(t, app, "bob@example.com", "user", "", "")

	// Give bob read access to row 1 via ACL so lockRowReadable passes and ownership check runs
	EnsurePermissionsTable(app.DB)
	if _, err := app.DB.Exec(`INSERT INTO _benmore_permissions (resource_type, resource_id, grant_type, grantee_id, permission) VALUES ('notes', '1', 'user', 'bob@example.com', 'edit')`); err != nil {
		t.Fatal(err)
	}

	// Alice acquires and renews her own lock
	acq := crudScopeRequest(t, mux, http.MethodPost, "/api/notes/1/lock", alice, nil)
	if acq.Code != http.StatusOK {
		t.Fatalf("acquire = %d %s", acq.Code, acq.Body.String())
	}
	renew := crudScopeRequest(t, mux, http.MethodPost, "/api/notes/1/lock", alice, nil)
	if renew.Code != http.StatusOK {
		t.Fatalf("renew = %d %s", renew.Code, renew.Body.String())
	}
	// Bob cannot release Alice's lock
	badRel := crudScopeRequest(t, mux, http.MethodDelete, "/api/notes/1/lock", bob, nil)
	if badRel.Code != http.StatusForbidden {
		t.Fatalf("bob release = %d %s, want 403", badRel.Code, badRel.Body.String())
	}
	// Alice releases her own lock cleanly
	rel := crudScopeRequest(t, mux, http.MethodDelete, "/api/notes/1/lock", alice, nil)
	if rel.Code != http.StatusOK {
		t.Fatalf("alice release = %d %s", rel.Code, rel.Body.String())
	}
}
