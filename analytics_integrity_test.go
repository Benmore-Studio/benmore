//go:build !cli

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func analyticsIntegrityFixture(t *testing.T) (*App, func(string) *httptest.ResponseRecorder) {
	t.Helper()
	app := newJobsTestApp(t)
	db := app.DB
	EnsureSessionsTable(db)
	if err := EnsureUsersTable(db); err != nil {
		t.Fatal(err)
	}
	EnsureAnalyticsTables(db)
	mustExec(t, db, `INSERT INTO _benmore_users (id,username,email,role) VALUES(1,'admin','admin@example.invalid','admin')`)
	sid := CreateSession(db, 1, "admin@example.invalid", "", time.Hour)
	// Old writers left a bounce on every session's last page.
	mustExec(t, db, `INSERT INTO _benmore_analytics(visitor_id,session_id,path,is_entry,is_bounce,created_at) VALUES
 ('x','a','/',1,1,datetime('now')),
 ('y','b','/',1,0,datetime('now')),
 ('y','b','/done',0,1,datetime('now')),
 ('z','c','/',1,0,datetime('now')),
 ('z','c','/middle',0,0,datetime('now')),
 ('z','c','/done',0,1,datetime('now')),
 ('w','d','/middle',1,0,datetime('now','-7 days','-1 minute')),
 ('w','d','/',0,1,datetime('now','-7 days','+1 minute'))`)
	mustExec(t, db, `INSERT INTO _benmore_funnels(name,steps) VALUES('fixture','["/","/middle","/done"]')`)
	mux := http.NewServeMux()
	RegisterAnalyticsRoutes(mux, app)
	return app, func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/_analytics/"+path+"?days=7", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
}

func TestAnalyticsIntegritySummary(t *testing.T) {
	app, read := analyticsIntegrityFixture(t)
	r := read("summary")
	var data map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &data); err != nil || data["bounce_rate"] != float64(25) || data["sessions"] != float64(4) {
		t.Errorf("summary %d bounce=%v sessions=%v: %v", r.Code, data["bounce_rate"], data["sessions"], err)
	}
	mustExec(t, app.DB, "DROP TABLE _benmore_visitors")
	if got := read("summary").Code; got != 503 {
		t.Errorf("broken visitor counts returned %d", got)
	}
}

func TestAnalyticsIntegrityFunnels(t *testing.T) {
	app, read := analyticsIntegrityFixture(t)
	r := read("funnels")
	var data []struct {
		Steps []struct {
			Visitors int
			Dropoff  float64
		}
	}
	if err := json.Unmarshal(r.Body.Bytes(), &data); err != nil || len(data) != 1 || len(data[0].Steps) != 3 {
		t.Fatalf("funnels: %d %v", r.Code, err)
	}
	for i, want := range []int{4, 1, 1} {
		if got := data[0].Steps[i]; got.Visitors != want || got.Dropoff < 0 {
			t.Errorf("step %d: %+v, want %d", i, got, want)
		}
	}
	mustExec(t, app.DB, "UPDATE _benmore_funnels SET steps='broken'")
	if got := read("funnels").Code; got != 503 {
		t.Errorf("broken funnel returned %d", got)
	}
}

func TestAnalyticsIntegrityIgnoredWrites(t *testing.T) {
	app := newJobsTestApp(t)
	mux := http.NewServeMux()
	RegisterAnalyticsRoutes(mux, app)
	mustExec(t, app.DB, "CREATE TRIGGER ignore_page BEFORE INSERT ON _benmore_analytics BEGIN SELECT RAISE(IGNORE); END")
	rec := analyticsTestBeacon(mux, "00000000000000cc", `{"p":"/test"}`)
	if rec.Code != 503 {
		t.Fatalf("skipped event returned %d", rec.Code)
	}
	var count int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_visitors").Scan(&count); err != nil || count != 0 {
		t.Fatalf("visitor count=%d: %v", count, err)
	}
}

func TestAnalyticsIntegrityBeaconInput(t *testing.T) {
	app := newJobsTestApp(t)
	mux := http.NewServeMux()
	RegisterAnalyticsRoutes(mux, app)
	const vid = "00000000000000dd"
	for _, body := range []string{"null", `{"p":"/"}{}`, `{"p":"/"}` + strings.Repeat(" ", 2050)} {
		if rec := analyticsTestBeacon(mux, vid, body); rec.Code != 204 {
			t.Fatalf("invalid beacon: %d", rec.Code)
		}
	}
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_visitors").Scan(&n); err != nil || n != 0 {
		t.Fatalf("invalid beacon recorded %d visitors: %v", n, err)
	}
	path := "/" + strings.Repeat("x", 498)
	for _, suffix := range []string{"}", `,"fin":1,"d":123}`} {
		if rec := analyticsTestBeacon(mux, vid, `{"p":"`+path+`雪"`+suffix); rec.Code != 204 {
			t.Fatalf("valid beacon: %d", rec.Code)
		}
	}
	var got string
	var duration int
	if err := app.DB.QueryRow("SELECT path,duration_ms FROM _benmore_analytics").Scan(&got, &duration); err != nil || got != path || duration != 123 {
		t.Fatalf("stored path bytes=%d duration=%d: %v", len(got), duration, err)
	}
}

func TestAnalyticsIntegrityFunnelWrites(t *testing.T) {
	app := newGateApp(t, "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT)")
	admin := adminGateUser(t, app, "admin@example.invalid")
	mux := http.NewServeMux()
	RegisterAnalyticsRoutes(mux, app)
	const body = `{"name":"signup","steps":["/","/signup"]}`
	call := func(data string) int { return bearerCall(mux, "POST", "/api/_analytics/funnel", data, admin).Code }
	if got := call(body + "{}"); got != 400 {
		t.Fatalf("trailing input returned %d", got)
	}
	if got := call(body); got != 200 {
		t.Fatalf("valid funnel returned %d", got)
	}
	mustExec(t, app.DB, "CREATE TRIGGER skip_funnel BEFORE INSERT ON _benmore_funnels BEGIN SELECT RAISE(IGNORE); END")
	if got := call(body); got != 500 {
		t.Fatalf("ignored insert returned %d", got)
	}
}
