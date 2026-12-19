//go:build !cli

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The bm SDK sends a mutation once more when the server refuses its CSRF
// token (embedded/bm.js, csrfRefused): it fetches GET /api/_csrf and repeats
// the request. That is only correct while two things hold on the server, and
// this test holds them:
//
//   - the refusal is a 403 whose `error` the SDK's pattern recognises, for
//     every way a page's token goes stale (older than 24 hours, signed with a
//     key that has since been rotated, bound to a session the page left);
//   - the refusal happens before the handler does anything: no row, no
//     idempotency record. The repeated request, with a token from
//     /api/_csrf and the same idempotency key, then runs exactly once.
func TestSDKRetryAfterCSRFRefusalRunsTheRequestOnce(t *testing.T) {
	source, err := os.ReadFile("embedded/bm.js")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`&& /(\^\(invalid csrf[^\n]*?)/i\.test\(data\.error\)`).FindSubmatch(source)
	if found == nil {
		t.Fatal("embedded/bm.js: csrfRefused's pattern was not found; update this test with it")
	}
	sdkRefusal, err := regexp.Compile("(?i)" + string(found[1]))
	if err != nil {
		t.Fatalf("the SDK's refusal pattern %q does not compile here: %v", found[1], err)
	}

	app, mux := newAccessScopeFixture(t,
		map[string]map[AccessOp]string{"records": {"all": "self"}},
		`INSERT INTO records (org_id, user_id, title) VALUES ('org-a', 1, 'kept')`,
	)
	EnsureIdempotencyTable(app.DB)
	sid := createCrudScopeSession(t, app, "alice@example.com", "user", "org-a", "")
	other := createCrudScopeSession(t, app, "bob@example.com", "user", "org-a", "")

	expired := func() string {
		payload := "nonce-expired|" + fmt.Sprint(time.Now().Add(-25*time.Hour).Unix())
		return payload + "|" + authCSRFSign(payload, sid)
	}()
	stale := map[string]string{
		"older than 24 hours":          expired,
		"signed before a key rotation": authMintCSRFTokenWithSecret(sid, strings.Repeat("previous-signing-key-", 3)),
		"bound to another session":     authMintCSRFToken(other),
		"missing":                      "",
		"not a token":                  "framework-csrf",
		"older than 24 hours and unbound": func() string {
			p := "n|" + fmt.Sprint(time.Now().Add(-49*time.Hour).Unix())
			return p + "|" + authCSRFSign(p, "")
		}(),
	}

	send := func(method, path, token, idempotencyKey string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var reader *bytes.Reader
		contentType := "application/json"
		if form, ok := body.(*bytes.Buffer); ok {
			reader = bytes.NewReader(form.Bytes())
			contentType = "multipart/form-data; boundary=sdkretry"
		} else {
			raw, _ := json.Marshal(body)
			reader = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		if token != "" {
			req.Header.Set("X-CSRF-Token", token)
		}
		if idempotencyKey != "" {
			req.Header.Set("X-Idempotency-Key", idempotencyKey)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := app.DB.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	upload := func() *bytes.Buffer {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		_ = w.SetBoundary("sdkretry")
		part, _ := w.CreateFormFile("file", "note.txt")
		_, _ = part.Write([]byte("hello"))
		_ = w.Close()
		return &buf
	}

	mutations := []struct {
		name, method, path string
		body               func() any
	}{
		{"create", "POST", "/api/records", func() any { return map[string]any{"title": "new"} }},
		{"update", "PATCH", "/api/records/1", func() any { return map[string]any{"title": "changed"} }},
		{"delete", "DELETE", "/api/records/1", func() any { return map[string]any{} }},
		{"batch create", "POST", "/api/records/batch", func() any { return []map[string]any{{"title": "b1"}, {"title": "b2"}} }},
		{"upload", "POST", "/api/_upload", func() any { return upload() }},
	}
	state := func() string {
		var title string
		_ = app.DB.QueryRow(`SELECT title FROM records WHERE id = 1`).Scan(&title)
		return fmt.Sprintf("rows=%d first=%q idempotency=%d", count(`SELECT COUNT(*) FROM records`), title, count(`SELECT COUNT(*) FROM _benmore_idempotency`))
	}
	before := state()
	for why, token := range stale {
		for _, m := range mutations {
			key := ""
			if m.name == "create" {
				key = "retry-" + why
			}
			rec := send(m.method, m.path, token, key, m.body())
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s with a token %s: status %d, want 403 (%s)", m.name, why, rec.Code, rec.Body.String())
			}
			var answer struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || !sdkRefusal.MatchString(answer.Error) {
				t.Errorf("%s with a token %s: the SDK would not recognise the refusal %q (pattern %s)", m.name, why, rec.Body.String(), sdkRefusal)
			}
			if after := state(); after != before {
				t.Fatalf("%s with a token %s changed state before refusing: %s, was %s", m.name, why, after, before)
			}
		}
	}

	// What the SDK does next: a token from /api/_csrf under the same session,
	// and the same request again, idempotency key included.
	fresh := func() string {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/_csrf", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 || out.Token == "" {
			t.Fatalf("GET /api/_csrf: %d %s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("GET /api/_csrf must not be cached or readable cross-origin: %v", rec.Header())
		}
		return out.Token
	}
	if rec := send("POST", "/api/records", expired, "retry-check-in", map[string]any{"title": "check-in"}); rec.Code != http.StatusForbidden {
		t.Fatalf("first send: %d", rec.Code)
	}
	if rec := send("POST", "/api/records", fresh(), "retry-check-in", map[string]any{"title": "check-in"}); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("the repeated create with a fresh token: %d %s", rec.Code, rec.Body.String())
	}
	if n := count(`SELECT COUNT(*) FROM records WHERE title = 'check-in'`); n != 1 {
		t.Fatalf("the refused create and its repeat made %d rows, want 1", n)
	}
	// A third send with the same key (the person tapping again) replays the
	// stored answer; it does not create a second row.
	if rec := send("POST", "/api/records", fresh(), "retry-check-in", map[string]any{"title": "check-in"}); rec.Code >= 300 {
		t.Fatalf("replay of the same idempotency key: %d %s", rec.Code, rec.Body.String())
	}
	if n := count(`SELECT COUNT(*) FROM records WHERE title = 'check-in'`); n != 1 {
		t.Fatalf("a replayed idempotency key made %d rows, want 1", n)
	}
	// A token another session fetched does not pass for this one.
	foreign := func() string {
		req := httptest.NewRequest("GET", "/api/_csrf", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: other})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Token
	}()
	if rec := send("POST", "/api/records", foreign, "", map[string]any{"title": "foreign"}); rec.Code != http.StatusForbidden {
		t.Fatalf("a token fetched under another session was accepted: %d", rec.Code)
	}
}
