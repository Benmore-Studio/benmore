//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const hashedStaticName = "icons.0123456789abcdef0123456789abcdef.ttf"

func loadedPageApp(t *testing.T, files map[string]string) *App {
	t.Helper()
	app, err := loadApp(writeApp(t, files))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

func pageDeliveryApp(t *testing.T, appYAML string) http.Handler {
	t.Helper()
	return buildAppMux(loadedPageApp(t, map[string]string{
		"app.yaml":          appYAML,
		"static/index.html": `<!doctype html><title>home</title>`,
		"static/404.html":   `<!doctype html><title>nothing here</title>`,
		"static/admin.html": `<!doctype html><title>own admin</title>`,
		"static/guide.pdf":  "a guide",
		"static/app.js":     "export {}",

		"static/" + hashedStaticName: "font",
	}), false, "https://orchard.example")
}

func getPage(h http.Handler, path string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Accept", "text/html,*/*")
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// An address no file serves answers index.html for client routers, or
// static/404.html with status 404 when the app asks for that.
func TestUnknownPageAnswersWhatStaticFallbackNames(t *testing.T) {
	for _, c := range []struct {
		yaml, path string
		status     int
		body       string
	}{
		{"site_name: Orchard\n", "/no/such/page", 200, "home"},
		{"static_fallback: index\n", "/no/such/page", 200, "home"},
		{"static_fallback: 404\n", "/no/such/page", 404, "nothing here"},
		{"static_fallback: \"404\"\n", "/no/such/page", 404, "nothing here"},
		{"static_fallback: \"404\"\n", "/", 200, "home"},
		{"static_fallback: \"404\"\n", "/admin", 200, "own admin"},
	} {
		if msg := validateAppYAML(c.yaml); msg != "" {
			t.Errorf("%q refused: %s", c.yaml, msg)
		}
		if w := getPage(pageDeliveryApp(t, c.yaml), c.path); w.Code != c.status || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%q GET %s: %d %q", c.yaml, c.path, w.Code, w.Body.String())
		}
	}
	for _, bad := range []string{"static_fallback: none\n", "static_fallback: true\n", "static_fallback: [404]\n"} {
		if validateAppYAML(bad) == "" {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A file served at the root carries the headers it has under /static/, so a
// CDN asks again after a push; a name that is a digest never changes.
func TestRootFilesAndHashedNamesCarryCacheHeaders(t *testing.T) {
	app := pageDeliveryApp(t, "site_name: Orchard\n")
	for path, want := range map[string]string{
		"/guide.pdf":                       "public, no-cache",
		"/static/guide.pdf":                "public, no-cache",
		"/sitemap.xml":                     "public, no-cache",
		"/robots.txt":                      "public, no-cache",
		"/" + hashedStaticName:             immutableCacheControl,
		"/static/" + hashedStaticName:      immutableCacheControl,
		"/static/guide.pdf?v=0123456789ab": "public, no-cache",
	} {
		w := getPage(app, path)
		etag := w.Header().Get("ETag")
		if w.Code != 200 || w.Header().Get("Cache-Control") != want || etag == "" {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
			continue
		}
		if again := getPage(app, path, "If-None-Match", etag); again.Code != http.StatusNotModified {
			t.Errorf("%s: unchanged file answered %d", path, again.Code)
		}
	}
	for name, hashed := range map[string]bool{
		"entry-0123456789abcdef0123456789abcdef.js": true,
		"_x/0123456789abcdef01234.css":              true,
		"app.0123456789.js":                         false,
		"0123456789abcdef0123456789abcdef":          false,
		"decade0123456789abcdef0123.map.js":         false,
	} {
		if contentHashedName(name) != hashed {
			t.Errorf("contentHashedName(%q) = %v", name, !hashed)
		}
	}
}

// bm.onNewVersion compares this answer with the version the page carries.
func TestVersionRouteAnswersTheVersionPagesCarry(t *testing.T) {
	app := pageDeliveryApp(t, "site_name: Orchard\n")
	w := getPage(app, "/_internal/version")
	version := servedStaticVersion(&App{Dir: t.TempDir()})
	if version != "" {
		t.Errorf("an app with no script has version %q", version)
	}
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), `"version":""`) {
		t.Errorf("%d %v %s", w.Code, w.Header(), w.Body.String())
	}
}

// What a page's module tags become. The browser fetches the SDK early, once,
// at the address the import map names, and the map precedes every module tag.
func TestModuleTagsOfAServedPage(t *testing.T) {
	const module = `<script type="module" src="/static/app.js"></script>`
	const ownMap = `<script type="importmap">{"imports":{"bm":"/_internal/bm.js"}}</script>`
	serve := func(head string) string {
		w := httptest.NewRecorder()
		serveHTMLBytes(w, httptest.NewRequest(http.MethodGet, "/", nil), &App{Dir: t.TempDir()}, []byte("<!doctype html><html><head>"+head+"</head><body></body></html>"))
		return w.Body.String()
	}
	for name, c := range map[string]struct {
		head           string
		maps, preloads int
	}{
		"module script":         {module, 1, 1},
		"unquoted":              {`<SCRIPT TYPE=module SRC=/static/app.js></SCRIPT>`, 1, 1},
		"attribute order":       {`<script src="/static/app.js" type="module"></script>`, 1, 1},
		"own map":               {ownMap + module, 1, 1},
		"own preload of bm":     {ownMap + `<link rel="modulepreload" href="/_internal/bm.js">` + module, 1, 1},
		"other preload first":   {`<link rel="modulepreload" href="/static/app.js">` + module, 1, 2},
		"no module":             {`<script src="/static/app.js"></script>`, 0, 0},
		"only a comment":        {`<!-- ` + module + ` -->`, 0, 0},
		"only text in a script": {`<script>var s='type="importmap" type="module"'</script>`, 0, 0},
		"bm mapped elsewhere":   {`<script type="importmap">{"imports":{"bm":"/static/my-bm.js"}}</script>` + module, 1, 0},
	} {
		page := serve(c.head)
		tags := scanModuleTags([]byte(page))
		if got := strings.Count(page, `<script type="importmap">`); got != c.maps {
			t.Errorf("%s: %d import maps\n%s", name, got, page)
		}
		if got := strings.Count(page, `<link rel="modulepreload"`); got != c.preloads {
			t.Errorf("%s: %d module preloads\n%s", name, got, page)
		}
		if tags.importMapEnd >= 0 && (tags.firstModule < tags.importMapEnd || tags.firstPreload >= 0 && tags.firstPreload < tags.importMapEnd) {
			t.Errorf("%s: the import map is not first\n%s", name, page)
		}
	}
}

// A stylesheet asks for a font without a version, so a preload of it must
// name the same address or the font is downloaded twice.
func TestFontPreloadKeepsItsAddress(t *testing.T) {
	dir := writeApp(t, map[string]string{"static/a.woff2": "font", "static/app.css": "x"})
	const font = `<link rel="preload" href="/static/a.woff2" as="font" type="font/woff2" crossorigin>`
	const attrs = `<link crossorigin as=font href='/static/a.woff2' rel=preload>`
	const sheet = `<link rel="stylesheet" href="/static/app.css">`
	const styled = `<link rel="preload" href="/static/app.css" as="style">`
	got := string(versionStaticAssets([]byte(font+sheet+attrs+styled), &App{Dir: dir}))
	if !strings.Contains(got, font) || !strings.Contains(got, attrs) {
		t.Errorf("a font preload was versioned: %s", got)
	}
	if strings.Count(got, "/static/app.css?v=") != 2 {
		t.Errorf("a stylesheet was not versioned: %s", got)
	}
}

func TestStaticPageWarnings(t *testing.T) {
	const signup = `<form data-testid="signup-form"></form>`
	for name, c := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"nothing to say":        {map[string]string{"app.yaml": "site_name: Orchard\n", "static/index.html": "x", "static/signup.html": signup}, nil},
		"unused 404 page":       {map[string]string{"app.yaml": "site_name: Orchard\n", "static/404.html": "x"}, []string{"static_fallback"}},
		"used 404 page":         {map[string]string{"app.yaml": "static_fallback: \"404\"\n", "static/404.html": "x"}, nil},
		"empty sitemap":         {map[string]string{"app.yaml": "seo: {url: https://orchard.example}\n", "static/index.html": "x"}, []string{"<loc>https://orchard.example/</loc>"}},
		"own sitemap":           {map[string]string{"app.yaml": "seo: {url: https://orchard.example}\n", "static/index.html": "x", "static/sitemap.xml": "x"}, nil},
		"listed page":           {map[string]string{"app.yaml": "seo: {url: https://orchard.example}\n", "static/index.html": "x", "about.html": "<page title=\"About\"><p>x</p></page>"}, nil},
		"closed sign-up":        {map[string]string{"app.yaml": "auth: {signup: false}\n", "static/signup.html": signup}, []string{"starter sign-up form"}},
		"closed, own page":      {map[string]string{"app.yaml": "auth: {signup: false}\n", "static/signup.html": "<p>By invitation</p>"}, nil},
		"page under /platform/": {map[string]string{"app.yaml": "site_name: Orchard\n", "static/platform/trees.html": "x"}, []string{"/platform/trees"}},
	} {
		findings := staticPageWarnings(writeApp(t, c.files))
		if len(findings) != len(c.want) {
			t.Errorf("%s: %+v", name, findings)
			continue
		}
		for i, want := range c.want {
			if findings[i].Severity != "warning" || findings[i].Source != "pages" || !strings.Contains(findings[i].Message, want) {
				t.Errorf("%s: %+v, want %q", name, findings[i], want)
			}
		}
	}
}
