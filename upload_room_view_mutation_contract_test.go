//go:build !cli

package main

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newUploadRoomFixture registers uploads, live broadcasts, presence and saved
// views. The video service is a stub.
func newUploadRoomFixture(t *testing.T) *credentialFixture {
	t.Helper()
	f := newCredentialFixture(t)
	t.Setenv("BENMORE_PLATFORM_SFU_CF_APP_ID", platformCFAppID)
	t.Setenv("BENMORE_PLATFORM_SFU_CF_APP_TOKEN", "fixture")
	old := http.DefaultTransport
	http.DefaultTransport = &sfuStub{}
	t.Cleanup(func() { http.DefaultTransport = old })
	if err := EnsureUploadOwnersTable(f.app.DB); err != nil {
		t.Fatal(err)
	}
	f.app.Pages = map[string]*Page{"/": {Auth: "required"}} // an app with sign-in
	RegisterUploadRoute(f.mux, f.app)
	RegisterFileUploadRoute(f.mux, f.app)
	RegisterBroadcastRoutes(f.mux, f.app)
	EnsurePresenceTable(f.app.DB)
	RegisterPresenceRoutes(f.mux, f.app)
	EnsureSavedViewsTable(f.app.DB)
	RegisterQueryAPI(f.mux, f.app)
	return f
}

type uploadCall struct {
	path, sid, bearer, csrf, kind string
	size                          int
	during                        func()
}

func (f *credentialFixture) upload(c uploadCall) *httptest.ResponseRecorder {
	f.t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if c.kind != "" {
		_ = form.WriteField("kind", c.kind)
	}
	part, err := form.CreateFormFile("file", "notes.txt")
	if err != nil {
		f.t.Fatal(err)
	}
	_, _ = io.WriteString(part, strings.Repeat("a", max(c.size, 16)))
	_ = form.Close()
	var in io.Reader = &body
	if c.during != nil {
		in = &endingBody{strings.NewReader(body.String()), c.during}
	}
	r := httptest.NewRequest("POST", c.path, in)
	r.Header.Set("Content-Type", form.FormDataContentType())
	if c.bearer != "" {
		r.Header.Set("Authorization", "Bearer "+c.bearer)
	} else {
		r.AddCookie(&http.Cookie{Name: sessionCookieNameFor(!f.app.DevMode), Value: c.sid})
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	w := httptest.NewRecorder()
	requestSessionCacheMiddleware(f.mux).ServeHTTP(w, r)
	return w
}

// stored lists the uploaded files and whose they are.
func (f *credentialFixture) stored() string {
	f.t.Helper()
	files := 0
	_ = filepath.WalkDir(filepath.Join(f.app.Dir, "uploads"), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files++
		}
		return nil
	})
	return itoa(files) + " files, owners " + gateScalar(f.t, f.app, `SELECT IFNULL(group_concat(user_id),'') FROM
		(SELECT user_id FROM _benmore_upload_owners UNION ALL SELECT user_id FROM _benmore_public_upload_owners)`)
}

func TestUploadRouteContracts(t *testing.T) {
	for name, call := range map[string]uploadCall{
		"private upload": {path: "/api/_upload", kind: "private"},
		"public upload":  {path: "/api/_upload"},
		"file":           {path: "/api/_files"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUploadRoomFixture(t)
			good := call
			good.sid, good.csrf = f.sid, authMintCSRFToken(f.sid)
			refused := func(why string, status int, change func(*uploadCall)) {
				t.Helper()
				c := good
				change(&c)
				w := f.upload(c)
				if w.Code != status || f.stored() != "0 files, owners " {
					t.Errorf("%s: %d %s, stored %s", why, w.Code, w.Body.String(), f.stored())
				}
				if status >= 500 && (!strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "fixture") || strings.Contains(w.Body.String(), f.app.Dir)) {
					t.Errorf("%s: %s", why, w.Body.String())
				}
				f.silent(t, why)
			}
			refused("signed out", http.StatusUnauthorized, func(c *uploadCall) { c.sid = "" })
			refused("no CSRF token", http.StatusForbidden, func(c *uploadCall) { c.csrf = "" })
			refused("another session's CSRF token", http.StatusForbidden, func(c *uploadCall) { c.csrf = authMintCSRFToken(f.peerSID) })
			refused("narrowed token", http.StatusForbidden, func(c *uploadCall) { c.bearer = f.readOnly })

			// Storage that cannot take the file: the body's spill to disk
			// first, then the file itself or its ownership row.
			t.Run("no temporary space", func(t *testing.T) {
				t.Setenv("TMPDIR", filepath.Join(f.app.Dir, "fixture-missing"))
				refused("no temporary space", http.StatusInternalServerError, func(c *uploadCall) { c.size = uploadMemoryThreshold * 5 })
			})
			if call.kind == "private" {
				mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE INSERT ON _benmore_upload_owners BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
				refused("no ownership row", http.StatusInternalServerError, func(*uploadCall) {})
				mustExec(t, f.app.DB, "DROP TRIGGER fail_write")
			}

			if w := f.upload(good); w.Code != http.StatusOK || f.stored() != "1 files, owners "+itoa(int(f.uid)) {
				t.Errorf("authorized: %d %s, stored %s", w.Code, w.Body.String(), f.stored())
			}
			f.silent(t, name)
		})
	}
}

// A large file can take minutes to arrive. One sent by a session that ended
// meanwhile is not stored for the account.
func TestAPasswordResetBeatsAnUploadStillArriving(t *testing.T) {
	for _, path := range []string{"/api/_upload", "/api/_files"} {
		t.Run(path, func(t *testing.T) {
			f := newUploadRoomFixture(t)
			w := f.upload(uploadCall{path: path, sid: f.sid, csrf: authMintCSRFToken(f.sid), during: f.takeBack})
			if w.Code != http.StatusUnauthorized || f.stored() != "0 files, owners " {
				t.Fatalf("%d %s, stored %s", w.Code, w.Body.String(), f.stored())
			}
		})
	}
}

const roomViewState = `SELECT 'live:'||(SELECT IFNULL(group_concat(slug||'/'||publisher_user_id||'/'||(date(last_seen_at)>'2001')),'') FROM _benmore_broadcasts)||
	' present:'||(SELECT IFNULL(group_concat(slug||'/'||user_id||'/'||(date(last_seen_at)>'2001')),'') FROM _benmore_presence)||
	' views:'||(SELECT IFNULL(group_concat(user_id||'/'||name),'') FROM _benmore_saved_views)`

// Every row here belongs to one account: a caller changes only its own, and
// another account's row is left as it was.
func TestRoomAndSavedViewRouteContracts(t *testing.T) {
	const view = `{"name":"new","spec":{"table":"notes"}}`
	for _, tc := range []struct {
		name, method, path, body, theirs string
		fails                            string // the statement storage refuses
		theirsStatus                     int    // the answer when aimed at another account's row
		change                           [2]string
	}{
		{"publish", "POST", "/api/_broadcast/publish", `{"slug":"new","sdp":"v=0"}`, `{"slug":"theirs","sdp":"v=0"}`, "INSERT ON _benmore_broadcasts", 409, [2]string{"mine/ME/0", "mine/ME/0,new/ME/1"}},
		{"keep live", "POST", "/api/_broadcast/heartbeat", `{"slug":"mine"}`, `{"slug":"theirs"}`, "UPDATE ON _benmore_broadcasts", 404, [2]string{"mine/ME/0", "mine/ME/1"}},
		{"stop", "POST", "/api/_broadcast/stop", `{"slug":"mine"}`, `{"slug":"theirs"}`, "DELETE ON _benmore_broadcasts", 403, [2]string{",mine/ME/0", ""}},
		{"join a room", "POST", "/api/_presence/heartbeat", `{"slug":"new","action":"join"}`, "", "INSERT ON _benmore_presence", 0, [2]string{"room/ME/0", "room/ME/0,new/ME/1"}},
		{"stay in a room", "POST", "/api/_presence/heartbeat", `{"slug":"room"}`, "", "UPDATE ON _benmore_presence", 0, [2]string{"room/ME/0", "room/ME/1"}},
		{"leave a room", "POST", "/api/_presence/heartbeat", `{"slug":"room","action":"leave"}`, "", "DELETE ON _benmore_presence", 0, [2]string{",room/ME/0", ""}},
		{"save a view", "POST", "/api/_query/views", view, "", "INSERT ON _benmore_saved_views", 0, [2]string{"ME/mine", "ME/mine,ME/new"}},
		{"delete a view", "DELETE", "/api/_query/views/2", "", "/api/_query/views/1", "DELETE ON _benmore_saved_views", 404, [2]string{",ME/mine", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUploadRoomFixture(t)
			// The writer acts as an ordinary user: an admin may stop any
			// stream (TestBroadcastStopNeedsAdminConsole).
			mustExecArgs(t, f.app.DB, "UPDATE _benmore_users SET role='user' WHERE id=?", f.uid)
			mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_broadcasts (slug,publisher_session_id,publisher_user_id,last_seen_at) VALUES ('theirs','s',?,datetime('now')),('mine','s',?,'2000-01-01 00:00:00')", f.peerID, f.uid)
			mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_presence (slug,user_id,last_seen_at) VALUES ('room',?,'2000-01-01 00:00:00'),('room',?,'2000-01-01 00:00:00')", f.peerID, f.uid)
			mustExecArgs(t, f.app.DB, `INSERT INTO _benmore_saved_views (user_id,name,spec) VALUES (?,'theirs','{"table":"notes"}'),(?,'mine','{"table":"notes"}')`, f.peerID, f.uid)
			state := func() string { return gateScalar(t, f.app, roomViewState) }
			before := state()
			refused := func(why string, status int, w *httptest.ResponseRecorder) {
				t.Helper()
				if w.Code != status || state() != before {
					t.Errorf("%s: %d %s\n from %s\n   to %s", why, w.Code, w.Body.String(), before, state())
				}
				f.silent(t, why)
			}
			refused("no CSRF token", http.StatusForbidden, f.browse(tc.method, tc.path, tc.body, "", nil))
			refused("another session's CSRF token", http.StatusForbidden, f.browse(tc.method, tc.path, tc.body, authMintCSRFToken(f.peerSID), nil))
			if tc.theirs != "" {
				path, body := tc.path, tc.theirs
				if tc.method == "DELETE" {
					path, body = tc.theirs, ""
				}
				refused("another account's row", tc.theirsStatus, f.browse(tc.method, path, body, authMintCSRFToken(f.sid), nil))
			}

			mustExec(t, f.app.DB, "CREATE TRIGGER fail_write BEFORE "+tc.fails+" BEGIN SELECT RAISE(ABORT, 'fixture storage detail'); END")
			w := f.browse(tc.method, tc.path, tc.body, authMintCSRFToken(f.sid), nil)
			if !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "fixture storage detail") {
				t.Errorf("storage failure: %s", w.Body.String())
			}
			refused("storage failure", http.StatusInternalServerError, w)
			mustExec(t, f.app.DB, "DROP TRIGGER fail_write")

			mine := itoa(int(f.uid))
			want := strings.Replace(before, strings.ReplaceAll(tc.change[0], "ME", mine), strings.ReplaceAll(tc.change[1], "ME", mine), 1)
			if w := f.browse(tc.method, tc.path, tc.body, authMintCSRFToken(f.sid), nil); w.Code != http.StatusOK || state() != want || want == before {
				t.Errorf("authorized: %d %s\n got %s\nwant %s", w.Code, w.Body.String(), state(), want)
			}
			// A room's members hear who is present
			// (TestPresenceEventsReachSignedInStreamsInTenant), and nothing else.
			if !strings.Contains(tc.path, "_presence") {
				f.silent(t, tc.name)
			}
		})
	}
}

// Watching a broadcast counts one viewer, tells no other page, and hides why
// the lookup failed.
func TestBroadcastSubscribeContract(t *testing.T) {
	f := newUploadRoomFixture(t)
	mustExecArgs(t, f.app.DB, "INSERT INTO _benmore_broadcasts (slug,publisher_session_id,publisher_user_id) VALUES ('theirs','s',?)", f.peerID)
	watch := func(csrf string) *httptest.ResponseRecorder {
		return f.browse("POST", "/api/_broadcast/subscribe", `{"slug":"theirs","sdp":"v=0"}`, csrf, nil)
	}
	viewers := func() string { return gateScalar(t, f.app, "SELECT viewer_count FROM _benmore_broadcasts") }
	if w := watch(""); w.Code != http.StatusForbidden || viewers() != "0" {
		t.Fatalf("no CSRF token: %d %s, %s viewers", w.Code, w.Body.String(), viewers())
	}
	if w := watch(authMintCSRFToken(f.sid)); w.Code != http.StatusOK || viewers() != "1" {
		t.Fatalf("authorized: %d %s, %s viewers", w.Code, w.Body.String(), viewers())
	}
	mustExec(t, f.app.DB, "DROP TABLE _benmore_broadcasts")
	if w := watch(authMintCSRFToken(f.sid)); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "_benmore_broadcasts") {
		t.Fatalf("storage failure: %d %s", w.Code, w.Body.String())
	}
	f.silent(t, "watching")
}

// A create with a file is told the server had nowhere to put it, not that
// its body was malformed.
func TestCreateWithAFileNamesTheServersOwnDiskFault(t *testing.T) {
	f := newUploadRoomFixture(t)
	t.Setenv("TMPDIR", filepath.Join(f.app.Dir, "fixture-missing"))
	w := f.upload(uploadCall{path: "/api/notes", sid: f.sid, csrf: authMintCSRFToken(f.sid), size: uploadMemoryThreshold * 5})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"request_id"`) || strings.Contains(w.Body.String(), "fixture-missing") || countRows(t, f.app, "notes") != 0 {
		t.Fatalf("%d %s, %d notes", w.Code, w.Body.String(), countRows(t, f.app, "notes"))
	}
}
