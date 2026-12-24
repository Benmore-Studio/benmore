//go:build !cli

package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// limit caps at 1000 (api(at:"query") spec). An oversized limit is clamped
// to it, not reset to the 200-row default, so asking for more rows never
// returns fewer.
func TestQueryLimitClampsToMaximum(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, stmt := range []string{
		`CREATE TABLE events (id INTEGER PRIMARY KEY, category TEXT)`,
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 1200) INSERT INTO events (id, category) SELECT i, 'c' FROM n`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	app := &App{
		DB:     db,
		Tables: []Table{{Name: "events", Columns: []Column{{Name: "id"}, {Name: "category"}}}},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{"events": {OpRead: "anon"}}},
	}
	mux := http.NewServeMux()
	RegisterQueryAPI(mux, app)

	for _, tc := range []struct {
		limit, want int
	}{
		{0, 200}, {-5, 200}, {5, 5}, {1000, 1000}, {1001, 1000}, {5000, 1000},
	} {
		body := fmt.Sprintf(`{"table":"events","select":["id"],"limit":%d}`, tc.limit)
		req := httptest.NewRequest(http.MethodPost, "/api/_query", strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("limit %d: status %d %s", tc.limit, rec.Code, rec.Body.String())
		}
		var out struct {
			Rows  []map[string]any `json:"rows"`
			Count int              `json:"count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("limit %d: %v", tc.limit, err)
		}
		if len(out.Rows) != tc.want || out.Count != tc.want {
			t.Errorf("limit %d: %d rows (count %d), want %d", tc.limit, len(out.Rows), out.Count, tc.want)
		}
	}
}

// Report sources share the clamp. overflow: error keeps refusing a limit
// outside 1..1000 at authoring time, so its cap is never the clamped value.
func TestReportSourceLimitSharesQueryClamp(t *testing.T) {
	t.Parallel()
	for limit, want := range map[int]int{0: 200, -1: 200, 1: 1, 1000: 1000, 1001: 1000, 5000: 1000} {
		if got := queryResultLimit(limit); got != want {
			t.Errorf("queryResultLimit(%d) = %d, want %d", limit, got, want)
		}
	}
	if err := (reportSource{querySpec: querySpec{Table: "t", Limit: 5000}, Overflow: "error"}).validate(); err == nil {
		t.Error("overflow: error accepted limit 5000")
	}
	if err := (reportSource{querySpec: querySpec{Table: "t", Limit: 5000}}).validate(); err != nil {
		t.Errorf("a source without overflow: error refused limit 5000: %v", err)
	}
}

// offset pages through rows whose sort values are equal without repeating or
// losing one, for plain and grouped queries, and a key nothing reads is named
// in the answer.
func TestQueryOffsetPagesAndNamesIgnoredKeys(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, stmt := range []string{
		`CREATE TABLE events (id INTEGER PRIMARY KEY, category TEXT, rank INTEGER)`,
		`CREATE INDEX by_rank ON events (rank, category)`,
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 30) INSERT INTO events SELECT i, 'c' || (31 - i), i % 3 FROM n`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	app := &App{
		DB:     db,
		Tables: []Table{{Name: "events", Columns: []Column{{Name: "id"}, {Name: "category"}, {Name: "rank"}}}},
		Access: &AccessConfig{rules: map[string]map[AccessOp]string{"events": {OpRead: "anon"}}},
	}
	mux := http.NewServeMux()
	RegisterQueryAPI(mux, app)
	post := func(body string) (*httptest.ResponseRecorder, []map[string]any, []string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/_query", strings.NewReader(body)))
		var out struct {
			Rows    []map[string]any `json:"rows"`
			Ignored []string         `json:"ignored"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out.Rows, out.Ignored
	}
	for name, spec := range map[string]string{
		"sorted":  `"select":["category"],"order_by":[{"col":"rank"}]`,
		"no sort": `"select":["category"]`,
		"grouped": `"group_by":["category"],"aggregates":[{"fn":"count","as":"n"}],"order_by":[{"col":"n"}]`,
	} {
		seen := map[any]bool{}
		for offset := 0; offset < 35; offset += 7 {
			rec, rows, _ := post(fmt.Sprintf(`{"table":"events",%s,"limit":7,"offset":%d}`, spec, offset))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s offset %d: %d %s", name, offset, rec.Code, rec.Body)
			}
			for _, row := range rows {
				if seen[row["category"]] {
					t.Errorf("%s: %v on two pages", name, row["category"])
				}
				seen[row["category"]] = true
			}
		}
		if len(seen) != 30 {
			t.Errorf("%s: %d of 30 rows over the pages", name, len(seen))
		}
	}
	for _, offset := range []string{"-1", "100001"} {
		if rec, _, _ := post(`{"table":"events","offset":` + offset + `}`); rec.Code != http.StatusBadRequest {
			t.Errorf("offset %s: %d", offset, rec.Code)
		}
	}
	rec, rows, ignored := post(`{"Table":"events","limit":1,"filter":{"rank":1},"_note":"x","page":2}`)
	if rec.Code != http.StatusOK || len(rows) != 1 || strings.Join(ignored, ",") != "filter,page" || rec.Header().Get("X-Ignored-Params") != "filter,page" {
		t.Errorf("ignored keys: %d %s header %q", rec.Code, rec.Body, rec.Header().Get("X-Ignored-Params"))
	}
	if rec, _, _ := post(`{"table":"events","limit":1}`); strings.Contains(rec.Body.String(), "ignored") {
		t.Errorf("ignored list without an ignored key: %s", rec.Body)
	}
}
