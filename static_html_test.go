//go:build !cli

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// versionStaticAssets is the auto-versioning transform: an edited file
// gets a new URL, so a copy a browser or CDN holds as immutable for a
// year is not the one a page asks for. The behavior contract:
//
//   1. /static/*.css and /static/*.js refs in HTML get ?v=<content-hash>
//      appended, derived from the file's bytes on disk (the .js hash covers
//      every file under static/, since a bundle can import any of them)
//   2. URLs that already have a query string are NOT rewritten
//      (idempotent against re-rendering; respects explicit versions)
//   3. URLs whose files don't exist on disk are NOT rewritten
//      (a real 404 should still surface, not a fake versioned URL)
//   4. /_internal/* and other prefixes are NOT rewritten (framework
//      libraries are versioned by the binary, not per-app)
//
// Each test corresponds to one bullet above so a regression in any
// single property fails a specific test rather than the whole suite.

// vQueryRe extracts the emitted ?v=<hash> token for a given asset.
var vQueryRe = regexp.MustCompile(`\?v=([0-9a-zA-Z]+)`)

func TestVersionStaticAssetsRewritesCSSAndJS(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	if err := os.MkdirAll(staticDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"styles.css", "app.tsx"} {
		if err := os.WriteFile(filepath.Join(staticDir, name), []byte("/* v1 */"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	html := []byte(`<link rel="stylesheet" href="/static/styles.css"><script src="/static/app.js"></script>`)
	out := string(versionStaticAssets(html, app))

	// Both refs get a content-hash ?v= token (the .js version derives from the
	// app.tsx source it compiles from).
	if !regexp.MustCompile(`href="/static/styles\.css\?v=[0-9a-f]{12}"`).MatchString(out) {
		t.Errorf("CSS not content-versioned: %s", out)
	}
	if !regexp.MustCompile(`src="/static/app\.js\?v=[0-9a-f]{12}"`).MatchString(out) {
		t.Errorf("JS not content-versioned: %s", out)
	}

	// Determinism: same content → same version on a second call.
	out2 := string(versionStaticAssets(html, app))
	if out != out2 {
		t.Errorf("version not stable for unchanged content:\n%s\n%s", out, out2)
	}

	// Content change → version change (the whole point: a revert that restores
	// different bytes must bust the cache, regardless of mtime).
	before := vQueryRe.FindString(out)
	if err := os.WriteFile(filepath.Join(staticDir, "styles.css"), []byte("/* v2 - different */"), 0644); err != nil {
		t.Fatal(err)
	}
	after := vQueryRe.FindString(string(versionStaticAssets(html, app)))
	if before == after {
		t.Errorf("CSS version did not change after content changed (both %q)", before)
	}
}

func TestVersionStaticAssetsReversionsFrameworkOwnedURLs(t *testing.T) {
	t.Parallel()
	// The framework owns the `?v=<hash>` it emits and replaces a stale one with
	// the current hash. Non-`v` query strings are author intent and stay
	// untouched.
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(staticDir, 0755)
	os.WriteFile(filepath.Join(staticDir, "styles.css"), []byte("body{}"), 0644)

	html := []byte(`<link href="/static/styles.css?v=42"><link href="/static/styles.css?hash=abc">`)
	out := string(versionStaticAssets(html, app))

	// Stale framework-owned ?v=42 is re-owned with the content hash.
	if strings.Contains(out, `?v=42`) {
		t.Errorf("stale ?v=42 leaked through: %s", out)
	}
	if !regexp.MustCompile(`href="/static/styles\.css\?v=[0-9a-f]{12}"`).MatchString(out) {
		t.Errorf("stale ?v=42 should be re-versioned to the content hash: %s", out)
	}
	// Author-owned query strings stay untouched.
	if !strings.Contains(out, `href="/static/styles.css?hash=abc"`) {
		t.Errorf("explicit ?hash=abc should be preserved: %s", out)
	}
}

func TestVersionStaticAssetsSkipsMissingFiles(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	// No file written - /static/ghost.css does NOT exist on disk.

	html := []byte(`<link href="/static/ghost.css">`)
	out := string(versionStaticAssets(html, app))

	if out != string(html) {
		t.Errorf("missing file should be left untouched, got: %s", out)
	}
}

func TestVersionStaticAssetsLeavesInternalAndOtherPrefixesAlone(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	html := []byte(`<script src="/_internal/htmx.js"></script><img src="/uploads/foo.png"><link href="https://cdn.example.com/style.css">`)
	out := string(versionStaticAssets(html, app))

	if out != string(html) {
		t.Errorf("non-/static/ URLs should be untouched, got: %s", out)
	}
}

func TestVersionStaticAssetsHandlesSingleQuotes(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(staticDir, 0755)
	os.WriteFile(filepath.Join(staticDir, "main.css"), []byte("body{}"), 0644)

	html := []byte(`<link href='/static/main.css'>`)
	out := string(versionStaticAssets(html, app))

	if !regexp.MustCompile(`href='/static/main\.css\?v=[0-9a-f]{12}'`).MatchString(out) {
		t.Errorf("single-quoted attr not content-versioned: %s", out)
	}
}

func TestVersionStaticAssetsJSVersionTracksSourceTree(t *testing.T) {
	t.Parallel()
	// /static/app.js is JIT-compiled from app.tsx + its imports. Editing ANY
	// source file (entry OR a non-entry sibling) changes the compiled bundle,
	// so the .js ?v= must change too - the version is content-addressed over
	// the whole source tree, not just the entry file.
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(staticDir, 0755)
	os.WriteFile(filepath.Join(staticDir, "app.tsx"), []byte("import './huddle';"), 0644)
	os.WriteFile(filepath.Join(staticDir, "huddle.tsx"), []byte("export const v = 1"), 0644)

	html := []byte(`<script src="/static/app.js"></script>`)
	before := vQueryRe.FindString(string(versionStaticAssets(html, app)))
	if before == "" {
		t.Fatal("app.js got no ?v= token")
	}
	// Edit a NON-entry sibling import: the bundle changes, so must the version.
	// Different length so the (mtime,size,count) memo key changes regardless of
	// the filesystem's mtime resolution.
	os.WriteFile(filepath.Join(staticDir, "huddle.tsx"), []byte("export const v = 2 // edited longer"), 0644)
	after := vQueryRe.FindString(string(versionStaticAssets(html, app)))
	if before == after {
		t.Errorf("editing a sibling source did not bump the .js version (both %q)", before)
	}
}

func TestVersionStaticAssetsJSVersionTracksNonScriptImports(t *testing.T) {
	t.Parallel()
	// esbuild also bundles .json, .css and any file imported with
	// {type:'text'}. A CDN may keep /static/*.js?v= long after a push, so an
	// edit to one of those must change the version too.
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(filepath.Join(staticDir, "data"), 0755)
	os.WriteFile(filepath.Join(staticDir, "app.tsx"), []byte("import rows from './data/rows.json'; import note from './note.md' with {type:'text'};"), 0644)
	os.WriteFile(filepath.Join(staticDir, "data", "rows.json"), []byte(`[1]`), 0644)
	os.WriteFile(filepath.Join(staticDir, "note.md"), []byte("hello"), 0644)

	html := []byte(`<script src="/static/app.js"></script>`)
	version := func() string { return vQueryRe.FindString(string(versionStaticAssets(html, app))) }
	start := version()
	if start == "" {
		t.Fatal("app.js got no ?v= token")
	}
	os.WriteFile(filepath.Join(staticDir, "data", "rows.json"), []byte(`[1, 2, 3]`), 0644)
	afterJSON := version()
	if afterJSON == start {
		t.Errorf("editing an imported .json did not bump the .js version (%q)", start)
	}
	os.WriteFile(filepath.Join(staticDir, "note.md"), []byte("hello, edited"), 0644)
	if version() == afterJSON {
		t.Errorf("editing a text-imported .md did not bump the .js version (%q)", afterJSON)
	}
	// Desktop metadata sidecars are never served or bundled.
	before := version()
	os.WriteFile(filepath.Join(staticDir, "._app.tsx"), []byte("junk"), 0644)
	if got := version(); got != before {
		t.Errorf("a metadata sidecar changed the .js version (%q -> %q)", before, got)
	}
}

func TestVersionStaticAssetsJSNeedsAScriptSource(t *testing.T) {
	t.Parallel()
	// Other files alone don't make an unknown .js reference look real.
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(staticDir, 0755)
	os.WriteFile(filepath.Join(staticDir, "logo.png"), []byte("png"), 0644)
	html := []byte(`<script src="/static/ghost.js"></script>`)
	if out := string(versionStaticAssets(html, app)); out != string(html) {
		t.Errorf("a .js ref with no script source should be left untouched, got: %s", out)
	}
}

func TestVersionStaticAssetsJSVersionIgnoresStaleCompiledBundle(t *testing.T) {
	t.Parallel()
	// The framework's embedded esbuild writes the compiled bundle back to disk
	// as app.js for fast-path serves. Hashing the SOURCE tree means a freshly-
	// edited sibling busts the cache even though the on-disk app.js is
	// unchanged (its mtime would name the stale bundle).
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(staticDir, 0755)
	os.WriteFile(filepath.Join(staticDir, "app.js"), []byte("/* compiled */"), 0644)
	os.WriteFile(filepath.Join(staticDir, "app.tsx"), []byte("import './notes';"), 0644)
	os.WriteFile(filepath.Join(staticDir, "notes.tsx"), []byte("export const v = 1"), 0644)

	html := []byte(`<script src="/static/app.js"></script>`)
	before := vQueryRe.FindString(string(versionStaticAssets(html, app)))
	// Sibling edit only; on-disk app.js untouched.
	os.WriteFile(filepath.Join(staticDir, "notes.tsx"), []byte("export const v = 2 // changed"), 0644)
	after := vQueryRe.FindString(string(versionStaticAssets(html, app)))
	if before == "" || before == after {
		t.Errorf("sibling edit should bust the version despite a stale on-disk app.js (before=%q after=%q)", before, after)
	}
}

func TestVersionStaticAssetsIsIdempotentOnTwoPasses(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir()}
	staticDir := filepath.Join(app.Dir, "static")
	os.MkdirAll(staticDir, 0755)
	os.WriteFile(filepath.Join(staticDir, "x.css"), []byte(""), 0644)

	html := []byte(`<link href="/static/x.css">`)
	once := versionStaticAssets(html, app)
	twice := versionStaticAssets(once, app)

	if string(once) != string(twice) {
		t.Errorf("second pass changed output:\n  once : %s\n  twice: %s", once, twice)
	}
}

func TestTryServeHTMLFileInjectsDevReloadClientInDevMode(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir(), DevMode: true, Design: featuresForStaticHTMLTest(false, false)}
	staticDir := filepath.Join(app.Dir, "static")
	if err := os.MkdirAll(staticDir, 0755); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(staticDir, "index.html")
	if err := os.WriteFile(indexPath, []byte(`<!doctype html><html><body><h1>Dev</h1></body></html>`), 0644); err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	if !tryServeHTMLFile(rr, httptest.NewRequest("GET", "/", nil), app, indexPath) {
		t.Fatal("expected HTML file to be served")
	}
	body := rr.Body.String()
	if !strings.Contains(body, `id="bm-dev-reload-client"`) {
		t.Fatalf("dev reload script not injected: %s", body)
	}
	if !strings.Contains(body, `new EventSource('/sse/events')`) {
		t.Fatalf("dev reload script missing SSE client: %s", body)
	}
}

func TestTryServeHTMLFileSkipsDevReloadClientInProduction(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir(), Design: featuresForStaticHTMLTest(false, false)}
	staticDir := filepath.Join(app.Dir, "static")
	if err := os.MkdirAll(staticDir, 0755); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(staticDir, "index.html")
	if err := os.WriteFile(indexPath, []byte(`<!doctype html><html><body><h1>Prod</h1></body></html>`), 0644); err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	if !tryServeHTMLFile(rr, httptest.NewRequest("GET", "/", nil), app, indexPath) {
		t.Fatal("expected HTML file to be served")
	}
	if strings.Contains(rr.Body.String(), `bm-dev-reload-client`) {
		t.Fatalf("production page should not include dev reload client: %s", rr.Body.String())
	}
}

func TestTryServeHTMLFileInjectsDevReloadClientInTestingMode(t *testing.T) {
	t.Parallel()
	app := &App{Dir: t.TempDir(), Design: featuresForStaticHTMLTest(true, false)}
	staticDir := filepath.Join(app.Dir, "static")
	if err := os.MkdirAll(staticDir, 0755); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(staticDir, "index.html")
	if err := os.WriteFile(indexPath, []byte(`<!doctype html><html><body><h1>Testing</h1></body></html>`), 0644); err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	if !tryServeHTMLFile(rr, httptest.NewRequest("GET", "/", nil), app, indexPath) {
		t.Fatal("expected HTML file to be served")
	}
	if !strings.Contains(rr.Body.String(), `id="bm-dev-reload-client"`) {
		t.Fatalf("testing page should include dev reload client: %s", rr.Body.String())
	}
}

func TestWrapLayoutInjectsDevReloadClientForTemplatePages(t *testing.T) {
	t.Parallel()
	devApp := &App{Dir: t.TempDir(), DevMode: true, Design: featuresForStaticHTMLTest(false, false)}
	if body := WrapLayout("<main>Dev</main>", "Dev", devApp, nil); !strings.Contains(body, `__bmDevReloadClient`) {
		t.Fatalf("template dev page should include reload client: %s", body)
	}

	prodApp := &App{Dir: t.TempDir(), Design: featuresForStaticHTMLTest(false, false)}
	if body := WrapLayout("<main>Prod</main>", "Prod", prodApp, nil); strings.Contains(body, `__bmDevReloadClient`) {
		t.Fatalf("template production page should not include reload client: %s", body)
	}
}

func TestInjectDevReloadClientIsIdempotent(t *testing.T) {
	t.Parallel()
	html := []byte(`<!doctype html><html><body></body></html>`)
	once := injectDevReloadClient(html)
	twice := injectDevReloadClient(once)

	if string(once) != string(twice) {
		t.Fatalf("second injection changed output:\nonce: %s\ntwice: %s", once, twice)
	}
}

func featuresForStaticHTMLTest(testingEnabled, analyticsEnabled bool) *DesignConfig {
	return &DesignConfig{
		Features: &FeaturesConfig{
			Testing:   &testingEnabled,
			Analytics: &analyticsEnabled,
		},
	}
}

func TestAppleAppAssociation(t *testing.T) {
	const path = "/.well-known/apple-app-site-association"
	const body = `{"applinks":{"details":[]}}`
	files := map[string]string{"static" + path: body, "static" + path + "-other": "plain"}
	ordinary, _ := auditApp(t)
	for name, content := range files {
		writeTestFile(t, ordinary.Dir, name, content)
	}
	reviewed := reviewedStaticApp(t, files)
	writeTestFile(t, reviewed.Dir, "static"+path, "unreviewed")
	for name, app := range map[string]*App{"ordinary": ordinary, "reviewed": reviewed} {
		mux := buildAppMux(app, false, "https://fixture.example.com")
		got := staticGET(mux, path)
		if got.Code != 200 || got.Header().Get("Content-Type") != "application/json" || got.Body.String() != body {
			t.Errorf("%s association: %d %q %q", name, got.Code, got.Header().Get("Content-Type"), got.Body.String())
		}
		if other := staticGET(mux, path+"-other"); other.Body.String() != "plain" || other.Header().Get("Content-Type") == "application/json" {
			t.Errorf("%s adjacent file: %d %q %q", name, other.Code, other.Header().Get("Content-Type"), other.Body.String())
		}
	}
	empty, _ := auditApp(t)
	writeTestFile(t, empty.Dir, "static/index.html", "<p>home</p>")
	if got := staticGET(buildAppMux(empty, false, "https://fixture.example.com"), path, "Accept", "text/html"); got.Code != 404 {
		t.Errorf("missing association should return 404, got %d", got.Code)
	}
}

// A /.well-known name the app does not serve answers 404, whatever the
// request accepts: the index page is the fallback for client routes only. A
// document the app ships under static/.well-known/ and an ordinary client
// route serve as before.
func TestWellKnownMissIsNotAClientRoute(t *testing.T) {
	app, _ := auditApp(t)
	writeTestFile(t, app.Dir, "static/index.html", "<p>home</p>")
	writeTestFile(t, app.Dir, "static/.well-known/assetlinks.json", "[]")
	mux := buildAppMux(app, false, "https://fixture.example.com")
	for _, path := range []string{"/.well-known/traffic-advice", "/.well-known/nested/name", "/.well-known/"} {
		for _, accept := range []string{"text/html", "*/*", "application/trafficadvice+json"} {
			if got := staticGET(mux, path, "Accept", accept); got.Code != 404 || strings.Contains(got.Body.String(), "home") {
				t.Errorf("%s (Accept: %s) = %d %q, want 404 without the index page", path, accept, got.Code, got.Body.String())
			}
		}
	}
	if got := staticGET(mux, "/.well-known/assetlinks.json"); got.Code != 200 || got.Body.String() != "[]" {
		t.Errorf("shipped document = %d %q, want 200 []", got.Code, got.Body.String())
	}
	if got := staticGET(mux, "/dashboard", "Accept", "text/html"); got.Code != 200 || !strings.Contains(got.Body.String(), "home") {
		t.Errorf("client route = %d %q, want the index page", got.Code, got.Body.String())
	}
}
