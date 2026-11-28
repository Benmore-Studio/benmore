//go:build !cli

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A request's session lookup waits for a pool connection only while the
// request is alive. With every connection taken, a lookup whose client has
// gone answers nobody when its context ends instead of waiting for a
// connection to free up (issue #1192: abandoned requests kept 49k goroutines
// waiting here).
func TestRequestSessionLookupStopsWithItsRequest(t *testing.T) {
	app, _ := auditApp(t)
	res, err := app.DB.Exec("INSERT INTO _benmore_users (username, email, password_hash, role, verified) VALUES ('ctx', 'ctx@example.com', 'x', 'user', 1)")
	if err != nil {
		t.Fatal(err)
	}
	userID, _ := res.LastInsertId()
	sid := CreateSession(app.DB, userID, "ctx@example.com", "", time.Hour)
	const apiToken = "bmr_requestscopedlookuptesttoken"
	if ok, err := insertAPITokenWithinCap(app.DB, userID, "ctx", hashToken(apiToken), "", nil); err != nil || !ok {
		t.Fatalf("api token: %v %v", ok, err)
	}

	cookieRequest := func(ctx context.Context) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/notes", nil).WithContext(ctx)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		return r
	}
	bearerRequest := func(ctx context.Context) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/notes", nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+apiToken)
		return r
	}

	// With a connection free, both credentials resolve: the refusals below
	// come from the ended context, not from the fixture.
	for name, r := range map[string]*http.Request{"cookie": cookieRequest(context.Background()), "api token": bearerRequest(context.Background())} {
		if s := resolveRequestSession(app, r); s == nil || s.UserID != userID {
			t.Fatalf("%s with a live request: %+v", name, s)
		}
	}

	// Take the pool's only connection and keep it.
	app.DB.SetMaxOpenConns(1)
	conn, err := app.DB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	for name, build := range map[string]func(context.Context) *http.Request{"cookie": cookieRequest, "api token": bearerRequest} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		done := make(chan *Session, 1)
		go func() { done <- resolveRequestSession(app, build(ctx)) }()
		select {
		case s := <-done:
			if s != nil {
				t.Errorf("%s: a lookup whose request ended resolved %+v", name, s)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the lookup was still waiting for a connection 5 s after its request ended", name)
		}
		cancel()
	}
}
