//go:build !cli

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// A body field that is no column (a typo) is named in X-Ignored-Fields on
// create and update; the write still succeeds as before.
func TestCRUDNamesIgnoredFields(t *testing.T) {
	app, _ := auditApp(t)
	sid := createCrudScopeSession(t, app, "typo@example.com", "user", "", "")
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)
	w := crudScopeRequest(t, mux, http.MethodPost, "/api/notes", sid, map[string]any{"title": "kept", "titel": "typo", "_expected_updated_at": ""})
	if w.Code != http.StatusOK {
		t.Fatalf("create %d %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get(ignoredFieldsHeader); got != "titel" {
		t.Fatalf("create X-Ignored-Fields = %q", got)
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id := created["id"]
	w = crudScopeRequest(t, mux, http.MethodPatch, "/api/notes/"+fmt.Sprint(id), sid, map[string]any{"title": "renamed", "tilte": "typo", "qty": 2})
	if w.Code != http.StatusOK {
		t.Fatalf("update %d %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get(ignoredFieldsHeader); got != "qty,tilte" {
		t.Fatalf("update X-Ignored-Fields = %q", got)
	}
	w = crudScopeRequest(t, mux, http.MethodPatch, "/api/notes/"+fmt.Sprint(id), sid, map[string]any{"title": "clean"})
	if got := w.Header().Get(ignoredFieldsHeader); got != "" {
		t.Fatalf("clean update named %q", got)
	}
}

// A list filter on a column the table does not have is named in
// X-Ignored-Params instead of silently answering every row.
func TestListNamesIgnoredParams(t *testing.T) {
	app, _ := auditApp(t)
	sid := createCrudScopeSession(t, app, "filter@example.com", "user", "", "")
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)
	for _, title := range []string{"a", "b"} {
		if w := crudScopeRequest(t, mux, http.MethodPost, "/api/notes", sid, map[string]any{"title": title}); w.Code != http.StatusOK {
			t.Fatalf("seed %d %s", w.Code, w.Body.String())
		}
	}
	w := crudScopeRequest(t, mux, http.MethodGet, "/api/notes?titel=a&title__bogus=x&title=a&page=1&_=123", sid, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list %d %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get(ignoredParamsHeader); got != "titel,title__bogus" {
		t.Fatalf("X-Ignored-Params = %q", got)
	}
	w = crudScopeRequest(t, mux, http.MethodGet, "/api/notes?title__in=a,b&per_page=10", sid, nil)
	if got := w.Header().Get(ignoredParamsHeader); got != "" {
		t.Fatalf("applied filters named as ignored: %q", got)
	}
}

// A list with ?_strict=1 refuses what it would otherwise leave unapplied, on
// every list form; without it, or with nothing unapplied, it answers as usual.
func TestStrictListRefusesUnappliedParams(t *testing.T) {
	app, _ := auditApp(t)
	sid := createCrudScopeSession(t, app, "strict@example.com", "user", "", "")
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)
	for query, names := range map[string][]string{
		"_strict=1&titel=a":                  {"titel"},
		"_strict=1&titel=a&sort=nope":        {"sort", "titel"},
		"_strict=1&titel=a&count_only=1":     {"titel"},
		"_strict=1&titel=a&cursor=0&sort=id": {"sort", "titel"},
		"_strict=1&title=a&sort=title":       nil,
		"_strict=0&titel=a":                  nil,
		"titel=a":                            nil,
	} {
		w := crudScopeRequest(t, mux, http.MethodGet, "/api/notes?"+query, sid, nil)
		if names == nil {
			if w.Code != http.StatusOK {
				t.Errorf("%s: %d %s, want 200", query, w.Code, w.Body.String())
			}
			continue
		}
		var body struct {
			Error   string   `json:"error"`
			Ignored []string `json:"ignored_params"`
			Docs    string   `json:"docs"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusBadRequest ||
			body.Error != "unknown_parameters" || !slices.Equal(body.Ignored, names) || body.Docs != "scoping.list_filters" {
			t.Errorf("%s: %d %s, want 400 naming %v", query, w.Code, w.Body.String(), names)
		}
	}
}

// Text sorts byte by byte (capitals first) unless the list asks for
// collate=nocase, which applies to a text column only.
func TestListSortCollateNocase(t *testing.T) {
	app, _ := auditApp(t)
	sid := createCrudScopeSession(t, app, "sorter@example.com", "user", "", "")
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)
	for _, title := range []string{"beta", "Zed", "Alpha", "alto"} {
		if w := crudScopeRequest(t, mux, http.MethodPost, "/api/notes", sid, map[string]any{"title": title}); w.Code != http.StatusOK {
			t.Fatalf("seed %d %s", w.Code, w.Body.String())
		}
	}
	for _, tc := range []struct{ query, want, ignored string }{
		{"sort=title", "Alpha Zed alto beta", ""},
		{"sort=title&collate=nocase", "Alpha alto beta Zed", ""},
		{"orderBy=title:desc&collate=NOCASE", "Zed beta alto Alpha", ""},
		{"sort=title&collate=french", "Alpha Zed alto beta", "collate"},
		{"sort=id&collate=nocase", "beta Zed Alpha alto", "collate"},
	} {
		w := crudScopeRequest(t, mux, http.MethodGet, "/api/notes?"+tc.query, sid, nil)
		var rows []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatalf("%s: %d %s", tc.query, w.Code, w.Body.String())
		}
		var titles []string
		for _, row := range rows {
			titles = append(titles, fmt.Sprint(row["title"]))
		}
		if got := strings.Join(titles, " "); got != tc.want || w.Header().Get(ignoredParamsHeader) != tc.ignored {
			t.Errorf("%s: %q ignored=%q, want %q ignored=%q", tc.query, got, w.Header().Get(ignoredParamsHeader), tc.want, tc.ignored)
		}
	}
}

// Every bulk write names the fields it dropped, as a single write does: a
// protected column in stripped_fields and a name that is no column in
// ignored_fields, in the headers and the body.
func TestBulkWritesNameDroppedFields(t *testing.T) {
	app, _ := auditApp(t)
	sid := createCrudScopeSession(t, app, "bulk@example.com", "user", "", "")
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)
	first := crudScopeRequest(t, mux, http.MethodPost, "/api/notes", sid, map[string]any{"title": "seed"})
	var seed map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &seed); err != nil {
		t.Fatal(err)
	}
	item := map[string]any{"title": "kept", "titel": "typo", "user_id": 424242}
	for name, tc := range map[string]struct {
		method, path      string
		body              any
		stripped, ignored string
	}{
		"batch create": {http.MethodPost, "/api/notes/batch", []any{item}, "user_id", "titel"},
		"batch update": {http.MethodPatch, "/api/notes/batch", map[string]any{"ids": []any{seed["id"]}, "fields": item}, "user_id", "titel"},
		"transaction": {http.MethodPost, "/api/_transaction", map[string]any{"operations": []any{
			map[string]any{"action": "insert", "table": "notes", "data": item},
			map[string]any{"action": "update", "table": "notes", "id": seed["id"], "data": item},
		}}, "notes.user_id", "notes.titel"},
	} {
		w := crudScopeRequest(t, mux, tc.method, tc.path, sid, tc.body)
		var body struct {
			Stripped []string `json:"stripped_fields"`
			Ignored  []string `json:"ignored_fields"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code >= 300 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
			continue
		}
		if !slices.Equal(body.Stripped, []string{tc.stripped}) || !slices.Equal(body.Ignored, []string{tc.ignored}) ||
			w.Header().Get("X-Stripped-Fields") != tc.stripped || w.Header().Get(ignoredFieldsHeader) != tc.ignored {
			t.Errorf("%s: %s headers %q %q", name, w.Body.String(), w.Header().Get("X-Stripped-Fields"), w.Header().Get(ignoredFieldsHeader))
		}
	}
	// Nothing submitted is a column: the 400 names it and what can be written.
	w := crudScopeRequest(t, mux, http.MethodPatch, "/api/notes/"+fmt.Sprint(seed["id"]), sid, map[string]any{"titel": "x"})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"ignored_fields":["titel"]`) || !strings.Contains(w.Body.String(), "An update may write: title") {
		t.Errorf("typo-only PATCH: %d %s", w.Code, w.Body.String())
	}
}

// A create that stores no tenant because a global admin acts outside every
// tenant says so in a header; a member's create does not carry it.
func TestAdminCreateWithoutTenantIsNamed(t *testing.T) {
	app, mux := auditApp(t)
	admin := createCrudScopeSession(t, app, "root@example.com", "admin", "", "")
	mustExec(t, app.DB, `INSERT INTO members (id, org_id, email) VALUES (1, 'tenant-a', 'member@example.com')`)
	member := createCrudScopeSession(t, app, "member@example.com", "user", "tenant-a", "")
	for _, tc := range []struct {
		name, sid string
		body      map[string]any
		want      string
	}{
		{"admin, no tenant sent", admin, map[string]any{"title": "loose"}, "org_id"},
		{"admin, tenant sent", admin, map[string]any{"title": "filed", "org_id": "tenant-a"}, ""},
		{"member", member, map[string]any{"title": "mine"}, ""},
	} {
		w := crudScopeRequest(t, mux, http.MethodPost, "/api/orgdocs", tc.sid, tc.body)
		if w.Code != http.StatusOK || w.Header().Get(unsetTenantHeader) != tc.want {
			t.Errorf("%s: %d %s = %q, want %q (%s)", tc.name, w.Code, unsetTenantHeader, w.Header().Get(unsetTenantHeader), tc.want, w.Body.String())
		}
	}
}

// A create whose required tenant key the caller cannot supply answers one
// stable code, a sentence a page can show and a hint for the author.
func TestTenantRequiredAnswer(t *testing.T) {
	app, _ := auditApp(t)
	mustExec(t, app.DB, `CREATE TABLE projects (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL, title TEXT)`)
	app.Access.rules["projects"] = map[AccessOp]string{"write": "everyone"}
	cols, err := GetTableColumns(app.DB, "projects")
	if err != nil {
		t.Fatal(err)
	}
	app.Tables = append(app.Tables, Table{Name: "projects", Columns: cols})
	mux := http.NewServeMux()
	RegisterCRUD(mux, app)
	for role, want := range map[string][2]string{
		"user":  {"does not belong to an organization", "POST /api/_groups/create"},
		"admin": {"Choose the organization", "POST /api/_auth/act_as"},
	} {
		sid := createCrudScopeSession(t, app, role+"-none@example.com", role, "", "")
		w := crudScopeRequest(t, mux, http.MethodPost, "/api/projects", sid, map[string]any{"title": "x"})
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		message, hint := fmt.Sprint(body["message"]), fmt.Sprint(body["hint"])
		if w.Code != http.StatusUnprocessableEntity || body["error"] != "tenant_required" || body["docs"] != "scoping.tenant_bootstrap" ||
			!strings.Contains(message, want[0]) || strings.Contains(message, "org_id") || !strings.Contains(hint, want[1]) || !strings.Contains(hint, "org_id") {
			t.Errorf("%s: %d %s", role, w.Code, w.Body.String())
		}
	}
}

// The message of the app's own trigger reaches the caller; what SQLite says
// about a constraint or the framework's own triggers does not.
func TestTriggerMessageReachesTheCaller(t *testing.T) {
	app, mux := auditApp(t)
	sid := createCrudScopeSession(t, app, "trigger@example.com", "user", "", "")
	mustExec(t, app.DB, `CREATE UNIQUE INDEX notes_title ON notes(title)`)
	mustExec(t, app.DB, `CREATE TRIGGER notes_check BEFORE INSERT ON notes WHEN NEW.title LIKE 'bad%' BEGIN SELECT RAISE(ABORT, 'The title cannot start with bad'); END`)
	mustExec(t, app.DB, `CREATE TRIGGER notes_ledger BEFORE INSERT ON notes WHEN NEW.title = 'ledger' BEGIN SELECT RAISE(ABORT, 'revision overflow'); END`)
	post := func(title string) string {
		w := crudScopeRequest(t, mux, http.MethodPost, "/api/notes", sid, map[string]any{"title": title})
		return fmt.Sprintf("%d %s", w.Code, w.Body.String())
	}
	if got := post("bad one"); !strings.HasPrefix(got, "4") || !strings.Contains(got, "The title cannot start with bad") {
		t.Errorf("trigger refusal: %s", got)
	}
	if got := post("ledger"); strings.Contains(got, "revision overflow") {
		t.Errorf("a framework trigger's text reached the caller: %s", got)
	}
	post("once")
	if got := post("once"); !strings.HasPrefix(got, "4") || strings.Contains(got, "notes.title") {
		t.Errorf("duplicate: %s", got)
	}
}
