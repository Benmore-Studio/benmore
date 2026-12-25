//go:build !cli

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ownerRowsApp serves an app with 1234 owner rows in ledger (half kind=in),
// 40 rows of another user, and a docs table of 700 rows with UUID text ids.
func ownerRowsApp(t *testing.T) (*App, string) {
	t.Helper()
	app := newGateApp(t,
		"CREATE TABLE ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, kind TEXT, note TEXT)",
		"CREATE TABLE docs (id TEXT PRIMARY KEY, user_id INTEGER, title TEXT)",
	)
	owner, sid := gateUser(t, app, "exporter@example.com")
	other, _ := gateUser(t, app, "other@example.com")
	tx, err := app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	insert := func(q string, args ...any) {
		if _, err := tx.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for i := 0; i < 1234; i++ {
		kind := "out"
		if i%2 == 0 {
			kind = "in"
		}
		insert("INSERT INTO ledger (user_id, kind, note) VALUES (?, ?, ?)", owner, kind, fmt.Sprintf("row %d", i))
	}
	for i := 0; i < 40; i++ {
		insert("INSERT INTO ledger (user_id, kind, note) VALUES (?, 'in', 'other user')", other)
	}
	for i := 0; i < 700; i++ {
		// Spread over the whole hex range, including ids that start with 0.
		insert("INSERT INTO docs (id, user_id, title) VALUES (?, ?, ?)", fmt.Sprintf("%08x-0000-4000-8000-%012x", uint32(i)*6135607, i), owner, fmt.Sprintf("doc %d", i))
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return app, sid
}

// A list page holds at most 500 rows. A request for more is capped and the
// response names the cap (X-Limit-Capped), so a client can tell a short
// table from a capped page.
func TestListLimitCapIsVisible(t *testing.T) {
	app, sid := ownerRowsApp(t)
	mux := buildAppMux(app, false, "http://localhost")
	get := func(query string) (*httptest.ResponseRecorder, int) {
		r := httptest.NewRequest(http.MethodGet, "/api/ledger?"+query, nil)
		r.Header.Set("Authorization", "Bearer "+sid)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body.String())
		}
		var rows []any
		if json.Unmarshal(w.Body.Bytes(), &rows) != nil {
			var env struct{ Data []any }
			json.Unmarshal(w.Body.Bytes(), &env)
			rows = env.Data
		}
		return w, len(rows)
	}
	for _, query := range []string{"limit=5000", "page=1&per_page=900", "cursor=0&limit=5000"} {
		w, n := get(query)
		if n != 500 || w.Header().Get("X-Limit-Capped") != "500" {
			t.Fatalf("%s: %d rows, X-Limit-Capped=%q; want 500 rows and the cap named", query, n, w.Header().Get("X-Limit-Capped"))
		}
	}
	// A count ignores the page size, so it is never capped.
	for _, query := range []string{"limit=500", "limit=20", "", "cursor=0&limit=100", "page=2&per_page=50", "count=true&limit=5000"} {
		if w, _ := get(query); w.Header().Get("X-Limit-Capped") != "" {
			t.Fatalf("%s: X-Limit-Capped=%q on a request that was not capped", query, w.Header().Get("X-Limit-Capped"))
		}
	}
}

// GET /api/_my-data is the caller's own rows, complete: more rows than one
// list page holds, nobody else's, and no credential column. It needs a
// signed-in user, and an app that turns exports off does not serve it.
func TestMyDataExportIsCompleteAndOnlyTheCallers(t *testing.T) {
	get := func(app *App, sid string) *httptest.ResponseRecorder {
		return crudScopeRequest(t, buildAppMux(app, false, "http://localhost"), http.MethodGet, "/api/_my-data", sid, nil)
	}
	app, sid := ownerRowsApp(t)
	w := get(app, sid)
	var out struct {
		UserID  any                         `json:"user_id"`
		Email   string                      `json:"email"`
		Profile map[string]any              `json:"profile"`
		Tables  map[string][]map[string]any `json:"tables"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		t.Fatalf("my-data: %d %v", w.Code, err)
	}
	if _, leaked := out.Profile["password_hash"]; leaked || out.Email != "exporter@example.com" || out.Profile["email"] != "exporter@example.com" {
		t.Errorf("profile of %q: %v", out.Email, out.Profile)
	}
	if len(out.Tables["ledger"]) != 1234 || len(out.Tables["docs"]) != 700 {
		t.Errorf("exported %d of 1234 ledger rows and %d of 700 docs", len(out.Tables["ledger"]), len(out.Tables["docs"]))
	}
	seen := map[any]bool{}
	for _, row := range out.Tables["ledger"] {
		seen[row["id"]] = true
		if row["user_id"] != out.UserID || row["note"] == "other user" {
			t.Fatalf("another user's row is in the export: %v", row)
		}
	}
	if len(seen) != 1234 {
		t.Errorf("%d different ledger rows, want 1234", len(seen))
	}
	if w := get(app, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("signed out: %d %s", w.Code, w.Body.String())
	}
	off, offSID := ownerRowsApp(t)
	off.Design = &DesignConfig{Features: parseFeaturesConfig(map[string]any{"exports": false})}
	if w := get(off, offSID); w.Code != http.StatusNotFound {
		t.Errorf("exports turned off: %d %s", w.Code, w.Body.String())
	}
}
