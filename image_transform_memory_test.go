//go:build !cli

package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A source under the 40 MP pixel cap can still need far more memory to
// resample than to decode: x/image/draw's kernel scaler allocates a
// dstWidth x srcHeight buffer of [4]float64. A 1000x40000 grayscale PNG
// (40 MB decoded, a few KB on disk) scaled to 999 px wide needs ~1.3 GB,
// enough for one anonymous request to get a memory-limited process killed.
// The transform must be refused before decoding.
func TestImageTransformRefusesOversizedResampleBuffer(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, 1000, 40000))); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(app.Dir, "uploads", "files", "tall.png")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterImageTransformRoute(mux, app)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/_images/transform?src=/uploads/files/tall.png&w=999&fmt=png", nil))
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("oversized resample: status %d, want 415 (body %q)", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(app.Dir, ".benmore", "image-transforms")); err == nil {
		t.Error("refused transform left a cache entry")
	}
}

// Common photo shapes keep working: the estimate must stay under the budget
// for a 40 MP landscape photo and a 12 MP portrait phone photo scaled to the
// 2000 px maximum width, and for a 40 MP photo re-encoded at full size.
func TestImageTransformWorkingBytesAdmitsCommonPhotos(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		cfg  image.Config
		w    int
		ext  string
	}{
		{"40MP landscape jpeg", image.Config{ColorModel: color.YCbCrModel, Width: 7300, Height: 5477}, 2000, "jpg"},
		{"12MP portrait jpeg", image.Config{ColorModel: color.YCbCrModel, Width: 3024, Height: 4032}, 2000, "jpg"},
		{"24MP landscape png", image.Config{ColorModel: color.NRGBAModel, Width: 6000, Height: 4000}, 1600, "png"},
		{"40MP jpeg to png, no resize", image.Config{ColorModel: color.YCbCrModel, Width: 7300, Height: 5477}, 0, "png"},
		{"40MP jpeg to jpeg, no resize", image.Config{ColorModel: color.YCbCrModel, Width: 7300, Height: 5477}, 0, "jpg"},
	} {
		if got := imageTransformWorkingBytes(tc.cfg, tc.w, 0, tc.ext); got > imageTransformMemoryBudget {
			t.Errorf("%s: estimate %d MiB exceeds the %d MiB budget", tc.name, got>>20, imageTransformMemoryBudget>>20)
		}
	}
	tall := image.Config{ColorModel: color.GrayModel, Width: 1000, Height: 40000}
	if got := imageTransformWorkingBytes(tall, 999, 0, "png"); got <= imageTransformMemoryBudget {
		t.Errorf("1000x40000 -> 999 px: estimate %d MiB is within the budget", got>>20)
	}
	// The encoded output is buffered whole: a 40 MP 16-bit source re-encoded
	// to PNG at full size needs its decode plus up to twice its raw size.
	deep := image.Config{ColorModel: color.NRGBA64Model, Width: 7300, Height: 5477}
	if got := imageTransformWorkingBytes(deep, 0, 0, "png"); got <= imageTransformMemoryBudget {
		t.Errorf("40MP 16-bit -> png at full size: estimate %d MiB is within the budget", got>>20)
	}
}

// Transforms that fit the budget together run at once; one that does not
// fit beside a running transform waits for it instead of failing.
func TestImageTransformMemoryBudgetQueues(t *testing.T) {
	half := int64(imageTransformMemoryBudget/2 + 1)
	if !acquireImageTransformMemory(nil, half) {
		t.Fatal("first reservation refused")
	}
	got := make(chan bool, 1)
	go func() { got <- acquireImageTransformMemory(nil, half) }()
	select {
	case <-got:
		t.Fatal("second reservation did not wait for the first")
	case <-time.After(50 * time.Millisecond):
	}
	releaseImageTransformMemory(half)
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("queued reservation refused after release")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued reservation never woke")
	}
	releaseImageTransformMemory(half)
	done := make(chan struct{})
	close(done)
	if acquireImageTransformMemory(done, imageTransformMemoryBudget+1) {
		t.Fatal("over-budget reservation accepted")
	}
}

// On the hosted platform the source of a transform is an object on the media
// CDN. A public one needs no more than its address; a private one needs a
// record the caller may read that holds it and vouches for the uploader, is
// never cached, and its signed URL stays in the process. The source is asked
// for before the cache is read.
func TestImageTransformOfMediaCDNSources(t *testing.T) {
	t.Setenv("BENMORE_BIND_LOOPBACK", "")
	t.Setenv("BENMORE_PRESIGN_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))
	app, mux, cleanup := signedURLApp(t)
	defer cleanup()
	mustExec(t, app.DB, `DELETE FROM docs`)
	alice := createCrudScopeSession(t, app, "alice@example.com", "user", "", "")
	bob := createCrudScopeSession(t, app, "bob@example.com", "user", "", "")
	var photo bytes.Buffer
	if err := png.Encode(&photo, image.NewGray(image.Rect(0, 0, 80, 40))); err != nil {
		t.Fatal(err)
	}
	const file = "/uploads/files/photo.png"
	privateFile := "/uploads/private/photo.png"
	publicCDN := startFakeMediaCDN(t, "public/"+appMediaPrefix(app)+file, photo.Bytes())
	privateCDN := startFakeMediaCDN(t, "private/"+appMediaPrefix(app)+privateFile, photo.Bytes())
	cfg := testMediaConfig(t)
	withPlatformMedia(t, cfg)
	get := func(token, src, more string) *httptest.ResponseRecorder {
		return crudScopeRequest(t, mux, http.MethodGet, "/api/_images/transform?w=20&fmt=png&src="+url.QueryEscape(src)+more, token, nil)
	}
	width := func(rec *httptest.ResponseRecorder) int {
		got, err := png.DecodeConfig(rec.Body)
		if err != nil {
			t.Fatalf("answer is no image: %d %v", rec.Code, err)
		}
		return got.Width
	}

	cfg.CDNDomain = strings.TrimPrefix(publicCDN.srv.URL, "https://")
	origin := publicCDN.srv.URL + "/public/"
	for i, src := range []string{origin + appMediaPrefix(app) + file, file, file} {
		if rec := get("", src, ""); rec.Code != http.StatusOK || width(rec) != 20 {
			t.Fatalf("public source %s: %d", src, rec.Code)
		}
		if asked := len(publicCDN.requests()); asked != i+1 {
			t.Errorf("the source was asked for %d times after %d transforms", asked, i+1)
		}
	}
	if rec := get("", origin+"other-x9y8z7"+file, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("another app's object: %d", rec.Code)
	}
	if rec := get("", "https://example.com"+file, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("another host: %d", rec.Code)
	}
	if rec := get("", "/uploads/files/gone.png", ""); rec.Code != http.StatusNotFound {
		t.Errorf("a missing object: %d", rec.Code)
	}

	cfg.CDNDomain = strings.TrimPrefix(privateCDN.srv.URL, "https://")
	src := privateCDN.srv.URL + "/private/" + appMediaPrefix(app) + privateFile
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/photo.png', 1)`)
	mine, copied := createDocAs(t, mux, alice, src), createDocAs(t, mux, bob, src)
	record := func(id string) string { return "&record_table=docs&record_id=" + id }
	for name, c := range map[string]struct {
		token, more string
		want        int
	}{
		"no session":               {"", record(mine), http.StatusUnauthorized},
		"no record":                {alice, "", http.StatusForbidden},
		"another user's record":    {bob, record(mine), http.StatusForbidden},
		"a copy in an own record":  {bob, record(copied), http.StatusForbidden},
		"the uploader, own record": {alice, record(mine), http.StatusOK},
	} {
		before := len(privateCDN.requests())
		rec := get(c.token, src, c.more)
		if rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body.String(), c.want)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, cc)
		}
		if asked := len(privateCDN.requests()) - before; (asked == 1) != (c.want == http.StatusOK) {
			t.Errorf("%s: the object was asked for %d times", name, asked)
		}
	}
	cached, err := os.ReadDir(filepath.Join(app.Dir, ".benmore", "image-transforms"))
	if err != nil || len(cached) != 2 {
		t.Errorf("cache holds %d entries (%v), want the two public spellings only", len(cached), err)
	}
}
