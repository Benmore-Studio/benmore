//go:build !cli

package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// multipartCreate posts one text field and one file to handleCreate.
func multipartCreate(t *testing.T, app *App, table, sid string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("title", "scan"); err != nil {
		t.Fatal(err)
	}
	fw, err := mw.CreateFormFile("attachment", "scan.png")
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte("\x89PNG\r\n\x1a\nnot really an image"))
	mw.Close()
	return gateCall(app, handleCreate, table, "POST", "/api/"+table, mw.FormDataContentType(), body.String(), sid)
}

func storedUploadFiles(t *testing.T, app *App, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(app.Dir, "uploads", folder))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A multipart create stores its files before the before-hooks run. When a
// hook refuses the row, the stored bytes (and, for a private folder, the
// ownership row) must not outlive the refusal.
func TestRefusedMultipartCreateRemovesStoredFiles(t *testing.T) {
	for _, table := range []string{"docs", "private"} {
		t.Run(table, func(t *testing.T) {
			app := newGateApp(t, "CREATE TABLE "+quoteIdent(table)+" (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, title TEXT, attachment TEXT)")
			if err := EnsureUploadOwnersTable(app.DB); err != nil {
				t.Fatal(err)
			}
			_, sid := gateUser(t, app, "owner@example.com")

			// Control: an accepted create keeps its file.
			if w := multipartCreate(t, app, table, sid); w.Code != http.StatusOK && w.Code != http.StatusCreated {
				t.Fatalf("accepted create: %d %s", w.Code, w.Body.String())
			}
			kept := storedUploadFiles(t, app, table)
			if len(kept) != 1 {
				t.Fatalf("accepted create stored %d files, want 1", len(kept))
			}
			owners := gateScalar(t, app, "SELECT COUNT(*) FROM _benmore_upload_owners")
			if want := map[string]string{"docs": "0", "private": "1"}[table]; owners != want {
				t.Fatalf("accepted create recorded %s ownership rows, want %s", owners, want)
			}

			app.Hooks = &HookConfig{BeforeInsert: map[string][]Hook{
				table: {{SQL: "SELECT 'scans are closed' AS error"}},
			}}
			w := multipartCreate(t, app, table, sid)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "scans are closed") {
				t.Fatalf("hook did not refuse the create: %d %s", w.Code, w.Body.String())
			}
			if got := storedUploadFiles(t, app, table); len(got) != 1 || got[0] != kept[0] {
				t.Fatalf("refused create left files behind: %v (kept %v)", got, kept)
			}
			if got := gateScalar(t, app, "SELECT COUNT(*) FROM _benmore_upload_owners"); got != owners {
				t.Fatalf("refused create left an ownership row: %s rows, want %s", got, owners)
			}
		})
	}
}
