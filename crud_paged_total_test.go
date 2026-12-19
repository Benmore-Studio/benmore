//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// The count and paged endpoints must agree even if a filter excludes
// every row in the caller's scope. Otherwise clients can request pages forever.
func TestPagedTotal_HonorsWhereFilters(t *testing.T) {
	dir := t.TempDir()
	db := openTestAppDB(t, dir)
	defer db.Close()
	mustExec(t, db, `CREATE TABLE docs (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, project_id INTEGER, filename TEXT)`)
	mustExec(t, db, `INSERT INTO docs (user_id, project_id, filename) VALUES (1, 60, 'a.pdf'), (1, 60, 'b.pdf'), (1, 99, 'c.pdf')`)

	app := &App{
		Dir: dir, DB: db, SessionDuration: time.Hour, Stop: make(chan struct{}),
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{"docs": {OpRead: "everyone"}}},
		Tables: []Table{{Name: "docs", Columns: []Column{{Name: "id"}, {Name: "user_id"}, {Name: "project_id"}, {Name: "filename"}}}},
	}
	defer app.Shutdown()
	mux := buildAppMux(app, true, "http://localhost")
	tok := createCrudScopeSession(t, app, "paged-total@example.com", "user", "", "")

	page := func(path string) (dataLen, total int) {
		t.Helper()
		rec := crudScopeRequest(t, mux, http.MethodGet, path, tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var envelope struct {
			Data  []map[string]any `json:"data"`
			Total int              `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("GET %s: not a paged envelope: %v (%s)", path, err, rec.Body.String())
		}
		return len(envelope.Data), envelope.Total
	}

	// Filtered: 2 of 3 rows match, and the total is 2, not 3.
	if dataLen, total := page("/api/docs?where[project_id]=60&page=1&per_page=500"); dataLen != 2 || total != 2 {
		t.Fatalf("filtered page: data=%d total=%d, want data=2 total=2 — total is not honoring where filters", dataLen, total)
	}

	// All three rows are filtered out.
	if dataLen, total := page("/api/docs?where[project_id]=7&page=1&per_page=500"); dataLen != 0 || total != 0 {
		t.Fatalf("empty filtered page: data=%d total=%d, want data=0 total=0", dataLen, total)
	}

	// Unfiltered: total is the full (scoped) table.
	if dataLen, total := page("/api/docs?page=1&per_page=500"); dataLen != 3 || total != 3 {
		t.Fatalf("unfiltered page: data=%d total=%d, want data=3 total=3", dataLen, total)
	}

	// Operator-style filter (`col__op=`) goes through the same where builder
	// and must agree with its own data too.
	if dataLen, total := page("/api/docs?project_id__gte=90&page=1&per_page=500"); dataLen != 1 || total != 1 {
		t.Fatalf("operator-filtered page: data=%d total=%d, want data=1 total=1", dataLen, total)
	}
}

func TestPagedMetadataMatchesDefaultAndCappedPageSize(t *testing.T) {
	dir := t.TempDir()
	db := openTestAppDB(t, dir)
	defer db.Close()
	mustExec(t, db, `CREATE TABLE docs (id INTEGER PRIMARY KEY, filename TEXT)`)
	mustExec(t, db, `WITH RECURSIVE rows(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM rows WHERE id<501) INSERT INTO docs SELECT id, printf('doc-%03d.pdf', id) FROM rows`)

	app := &App{
		Dir: dir, DB: db, SessionDuration: time.Hour, Stop: make(chan struct{}),
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{"docs": {OpRead: "everyone"}}},
		Tables: []Table{{Name: "docs", Columns: []Column{{Name: "id"}, {Name: "filename"}}}},
	}
	defer app.Shutdown()
	mux := buildAppMux(app, true, "http://localhost")
	tok := createCrudScopeSession(t, app, "paged-size@example.com", "user", "", "")

	check := func(path string, wantRows, wantPerPage int) {
		t.Helper()
		rec := crudScopeRequest(t, mux, http.MethodGet, path, tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var envelope struct {
			Data    []map[string]any `json:"data"`
			PerPage int              `json:"per_page"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("GET %s: invalid page envelope: %v (%s)", path, err, rec.Body.String())
		}
		if len(envelope.Data) != wantRows || envelope.PerPage != wantPerPage {
			t.Fatalf("GET %s: rows=%d per_page=%d, want rows=%d per_page=%d", path, len(envelope.Data), envelope.PerPage, wantRows, wantPerPage)
		}
	}

	check("/api/docs?page=1", 50, 50)
	check("/api/docs?page=1&per_page=999", 500, 500)
}
