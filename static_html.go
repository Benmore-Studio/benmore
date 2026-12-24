//go:build !cli

package main

// Static-HTML routing + CSRF meta injection for the vanilla HTML stack.
//
// When an HTML-stack app puts its frontend in `static/*.html`, the
// framework rewrites clean URLs to file paths and auto-injects the
// CSRF token into the served HTML. The goal is that an agent can
// write plain `<form action="/login" method="POST">` + plain `fetch()`
// calls and have CSRF "just work" without ever importing a helper
// library.
//
// Routing rules (GET only - POST/PATCH/DELETE still 404 here):
//   /                         → static/index.html
//   /contacts                 → static/contacts.html
//   /contacts/                → static/contacts/index.html  (or static/contacts.html)
//   /settings/profile         → static/settings/profile.html
//
// If none of those exist AND the request looks like a browser
// navigation (Accept: text/html), fall back to static/index.html so
// client-side routers can take over. Asset-like requests (anything
// with a recognizable extension we don't own) get a real 404.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// serveStaticHTML attempts to serve a request from the app's static/
// directory with clean-URL routing. Returns true if a response was
// written (success OR a fatal traversal block); false if no matching
// file was found and the caller should fall through to its own 404. dev is the
// mode the routes were built with, as for /static/.
func serveStaticHTML(w http.ResponseWriter, r *http.Request, app *App, dev bool) bool {
	if app == nil || app.Dir == "" {
		return false
	}
	staticRoot := filepath.Join(app.Dir, "static")
	reviewed := appMCPManifestSnapshot(app) != nil
	if !reviewed {
		if st, err := os.Stat(staticRoot); err != nil || !st.IsDir() {
			return false
		}
	}

	clean := filepath.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	// filepath.Clean preserves "/" - but on the wire "/" should resolve
	// to index.html, not "" or ".".
	if clean == "/" || clean == "." || clean == "" {
		return tryServeHTMLFile(w, r, app, filepath.Join(staticRoot, "index.html"))
	}

	// Strip the leading slash for joining.
	rel := strings.TrimPrefix(clean, "/")

	// /<rel> is another name for /static/<rel>, so it refuses what that form
	// refuses, with the same answer, before any candidate or fallback below
	// is tried: /app.tsx and /server/key.ts name the source /static/
	// withholds (static_server_sources.go).
	if refuseStaticServerSource(w, r, app, rel) {
		return true
	}

	// Reject any traversal attempts up front - filepath.Clean shouldn't
	// produce ".." for absolute paths, but defense-in-depth.
	if strings.Contains(rel, "..") {
		return false
	}
	// Desktop-metadata sidecars (`._index.html`) are never pages. A real
	// 404 here also keeps them out of the SPA index fallback below.
	if pathHasMetadataSidecar(rel) {
		return false
	}

	// The association document is an extensionless JSON asset. Use the
	// normal asset path for both captured and disk content so a missing
	// document cannot fall through to a successful HTML response.
	if r.URL.Path == "/.well-known/apple-app-site-association" {
		w.Header().Set("Content-Type", "application/json")
		serveStaticAsset(w, r, app, dev, rel)
		return true
	}

	// Candidate resolution order:
	//   1. static/<rel>.html              (clean URL → file)
	//   2. static/<rel>/index.html        (directory-style)
	//   3. static/<rel>                   (literal - useful for /login.html etc.)
	candidates := []string{
		filepath.Join(staticRoot, rel+".html"),
		filepath.Join(staticRoot, rel, "index.html"),
		filepath.Join(staticRoot, rel),
	}
	for _, candidate := range candidates {
		if reviewed {
			if strings.HasSuffix(strings.ToLower(candidate), ".html") {
				if tryServeHTMLFile(w, r, app, candidate) {
					return true
				}
				continue
			}
			// The file itself (/assets/app.js for static/assets/app.js), from
			// the captured generation: what /static/<rel> answers with.
			if serveCapturedRootFile(w, r, app, rel) {
				return true
			}
			continue
		}
		// Open the contained file once; reads must not reopen a pathname that
		// could be replaced after the containment check.
		file, refused, ok := openStaticAsset(app, candidate)
		if refused {
			// The candidate is source under another name (a link inside
			// static/): the answer /static/ gives it.
			writeStaticSourceRefusal(w, r)
			return true
		}
		if !ok {
			// A candidate that exists on disk (even as a symlink) but is
			// rejected by the resolver is a containment block, not a plain
			// miss: stop rather than fall through to the SPA index for an
			// escaping symlink. Mark no-store so the 404 isn't cached.
			if _, lerr := os.Lstat(candidate); lerr == nil {
				w.Header().Set("Cache-Control", "no-store")
				return false
			}
			continue
		}
		defer file.Close()
		// Only inject CSRF on actual .html files. Other extensions
		// (.js, .css, .png) fall through to the /static/ handler
		// when the agent uses absolute paths - but if someone serves
		// them via clean URL routing too, just stream them as-is.
		if strings.HasSuffix(strings.ToLower(file.path), ".html") {
			data, err := io.ReadAll(file)
			if err != nil {
				return false
			}
			return serveHTMLBytes(w, r, app, data)
		}
		// The same headers /static/<rel> carries: without them a CDN
		// applies its own lifetime to a file served at the root.
		setStaticCacheHeaders(w, r, dev, staticRoot, rel, file)
		file.serveHTTP(w, r)
		return true
	}

	// SPA-style fallback: any unmatched GET that looks like a browser
	// navigation gets `index.html` so a client-side router can pick it
	// up. Asset-looking paths (with extensions like .js, .css, .png)
	// don't fall through - those should return a real 404 so missing
	// assets are obvious.
	if looksLikeAssetPath(rel) {
		return false
	}
	// Never SPA-fall-back for obvious vulnerability-scanner probes - dotfiles
	// (.env/.git/.aws/.ssh/.netrc), CMS/scanner markers (wp-*, xmlrpc,
	// phpinfo, cgi-bin), and sensitive config extensions (.php/.sql/.ini/
	// .tfstate/.key/…). Serving index.html (200) for these doesn't leak the
	// file - the app has no such file - but a 200 misleads scanners and
	// floods the request log. A real 404 is the correct, quiet answer.
	if isScannerProbe(rel) {
		return false
	}
	// /.well-known/ holds machine-read documents (RFC 8615), never a client
	// route. A document the app ships under static/.well-known/ was served
	// above and the framework's own are registered routes; any other name
	// gets a real 404, since a 200 with the index page tells a crawler the
	// document exists.
	if isWellKnownPath(rel) {
		return false
	}
	if !acceptsHTML(r) {
		return false
	}
	if app.staticFallbackIs404() {
		// static_fallback: "404" - without static/404.html the caller's
		// ordinary not-found answer.
		return tryServeHTMLFileStatus(w, r, app, filepath.Join(staticRoot, "404.html"), http.StatusNotFound)
	}
	return tryServeHTMLFile(w, r, app, filepath.Join(staticRoot, "index.html"))
}

// tryServeHTMLFile reads `path`, injects the CSRF meta tag (and the
// analytics beacon when the app has analytics enabled), and writes it
// to `w`. Returns true if the file existed and was served; false if
// the read failed (in which case the caller falls through to 404 - no
// response has been written yet).
func tryServeHTMLFile(w http.ResponseWriter, r *http.Request, app *App, path string) bool {
	return tryServeHTMLFileStatus(w, r, app, path, http.StatusOK)
}

func tryServeHTMLFileStatus(w http.ResponseWriter, r *http.Request, app *App, path string, status int) bool {
	var data []byte
	var err error
	if app != nil && appMCPManifestSnapshot(app) != nil {
		rel, relErr := filepath.Rel(filepath.Join(app.Dir, "static"), path)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return false
		}
		data, err = app.readSourceFile(filepath.Join("static", rel))
	} else if app != nil {
		file, _, ok := openStaticAsset(app, path)
		if !ok {
			return false
		}
		defer file.Close()
		data, err = io.ReadAll(file)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return false
	}
	return serveHTMLBytesStatus(w, r, app, data, status)
}

func serveHTMLBytes(w http.ResponseWriter, r *http.Request, app *App, data []byte) bool {
	return serveHTMLBytesStatus(w, r, app, data, http.StatusOK)
}

func serveHTMLBytesStatus(w http.ResponseWriter, r *http.Request, app *App, data []byte, status int) bool {
	// Defensive: a static file may start with a YAML frontmatter block
	// (`engine: raw`). The frontmatter would otherwise render as literal
	// text in the browser. Strip anything between leading `---\n` ...
	// `\n---\n` (or `---\r\n`).
	data = stripLeadingFrontmatter(data)
	// Expand <include src="partials/head.html" /> for HTML-stack pages.
	// Expand includes before injecting the
	// CSRF-meta, asset-versioning, and SDUI-import injection below. Partials
	// resolve relative to static/ (so `partials/head.html` → static/partials/
	// head.html); ProcessIncludes' own path-containment keeps the include
	// inside static/. No-op when a page has no <include> tags, so existing
	// pages are unaffected.
	if app != nil {
		staticRoot := filepath.Join(app.Dir, "static")
		data = []byte(processIncludesWithReader(string(data), app.partialSources(), staticRoot, func(name string) ([]byte, error) {
			return app.readIncludeSource("static", name)
		}))
	}
	pageToken := authMintCSRFToken(authRawSessionID(r))
	injected := injectI18nBootstrap(injectCSRFMeta(data, pageToken), app)
	// Auto-fill hidden _csrf inputs on native POST forms. The token
	// reuses the same generator (HMAC + timestamp), so the form's
	// value passes the same validator as the meta tag's value.
	injected = injectCSRFFormFields(injected, pageToken)
	if app != nil {
		// Built-with-Benmore badge - always inject; the helper itself
		// decides whether to render (BuiltWithBadgeHTML). On the gotmpl
		// path the layout wrapper adds the badge; layout wrapping isn't
		// in this code path, so the badge needs explicit injection here.
		injected = injectBuiltWithBadge(injected, app)
		// Testing/QA feedback widget (element-select, screenshot, comment).
		// Like the badge above, the gotmpl layout wrapper (layout.go) adds
		// it on its own path, which never runs on the TSX-default serving
		// path. Inject it explicitly here, gated on FeedbackWidgetEnabled()
		// so it shows in testing mode AND on published apps running
		// features.feedback.
		if app.FeedbackWidgetEnabled() {
			injected = injectFeedbackWidget(injected, app.FeatureEnabled("testing"))
		}
		if app.FeatureEnabled("analytics") {
			// Cookie banner sits with the analytics beacon - the beacon
			// is what the consent gates, so they belong together. Banner
			// goes in first so it's visible before the beacon JS fires.
			injected = injectCookieBanner(injected, app)
			injected = injectAnalyticsBeacon(injected)
		}
		if devReloadClientEnabled(app) {
			injected = injectDevReloadClient(injected)
		}
		// Manifest link, theme color and worker registration for apps with
		// a pwa: section; before versioning so a /static/ icon gets its ?v=.
		injected = injectPWATags(injected, app)
	}
	injected = versionStaticAssets(injected, app)
	// Guarantee the bm import map exists BEFORE versioning/sdui run (they only
	// rewrite an existing map). Without this, any page that loads ES modules
	// but lacks the map throws "Failed to resolve module specifier bm" and the
	// whole module dies.
	injected = injectEarlyErrors(injectBmImportmap(injected))
	injected = versionBmInternal(injected)
	injected = injectSDUIImport(injected)
	injected = injectBmModulePreload(injected)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Don't long-cache HTML - the CSRF token rotates per request, and
	// stale HTML with a stale token would CSRF-fail on first mutation.
	w.Header().Set("Cache-Control", "no-store")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	w.Write(injected)
	return true
}

// injectDevReloadClient inserts the browser-side hot reload listener
// before </body>. It is gated by the caller to dev/testing surfaces.
func injectDevReloadClient(html []byte) []byte {
	// Guard on both the static-path element id and the runtime flag token
	// emitted by the template path (layout.go writes DevReloadClientScript
	// inline without the id). Either marker means a reload client is already
	// present, so injection stays idempotent across both surfaces.
	if bytes.Contains(html, []byte(`id="bm-dev-reload-client"`)) ||
		bytes.Contains(html, []byte("window.__bmDevReloadClient")) {
		return html
	}
	chunk := []byte("\n<script id=\"bm-dev-reload-client\">" + DevReloadClientScript + "</script>\n")
	lower := bytes.ToLower(html)
	if i := bytes.LastIndex(lower, []byte("</body>")); i >= 0 {
		out := make([]byte, 0, len(html)+len(chunk))
		out = append(out, html[:i]...)
		out = append(out, chunk...)
		out = append(out, html[i:]...)
		return out
	}
	return append(html, chunk...)
}

// injectAnalyticsBeacon adds the framework's per-page-view beacon
// before </body>. Picks up pageviews + custom events for the app's
// analytics; without it an HTML-stack app records none. The beacon is
// the same one gotmpl pages get via the SSR injection path, so both
// stacks are counted the same way.
//
// Idempotent: if the document already declares the beacon (`bm:analytics`
// marker class), no-op.
func injectAnalyticsBeacon(html []byte) []byte {
	// Idempotency marker: the beacon's POST target is unique enough.
	if bytes.Contains(html, []byte(`/api/_analytics`)) {
		return html
	}
	beacon := []byte("\n" + AnalyticsBeaconJS() + "\n")
	lower := bytes.ToLower(html)
	if i := bytes.LastIndex(lower, []byte("</body>")); i >= 0 {
		out := make([]byte, 0, len(html)+len(beacon))
		out = append(out, html[:i]...)
		out = append(out, beacon...)
		out = append(out, html[i:]...)
		return out
	}
	return append(html, beacon...)
}

// injectBuiltWithBadge inserts the Built-with-Benmore badge before
// </body>. The badge HTML is generated by BuiltWithBadgeHTML(app),
// which returns "" for an app that shouldn't show it - so this is a
// no-op there.
//
// Idempotency: bails when the bm-bb-badge marker class is already
// present in the document, so static HTML that already hand-rolls a
// Benmore badge isn't double-injected.
func injectBuiltWithBadge(html []byte, app *App) []byte {
	badge := BuiltWithBadgeHTML(app)
	if badge == "" {
		return html
	}
	if bytes.Contains(html, []byte(`bm-bb-badge`)) {
		return html
	}
	chunk := []byte("\n" + badge + "\n")
	lower := bytes.ToLower(html)
	if i := bytes.LastIndex(lower, []byte("</body>")); i >= 0 {
		out := make([]byte, 0, len(html)+len(chunk))
		out = append(out, html[:i]...)
		out = append(out, chunk...)
		out = append(out, html[i:]...)
		return out
	}
	return append(html, chunk...)
}

// injectFeedbackWidget inserts the testing/QA feedback widget (the
// floating "Feedback" tab + element-picker + screenshot + comment box)
// before </body>. FeedbackWidgetHTML() carries its own styles and JS;
// the backend tables + submit/list API are registered separately in
// buildAppMux when features.testing is enabled, so the widget has a
// place to write to. Caller gates on features.testing.
//
// Idempotency: bails when the widget's root id is already present, so a
// page that hand-rolls the widget isn't double-injected.
func injectFeedbackWidget(html []byte, testing bool) []byte {
	if bytes.Contains(html, []byte(`id="bm-feedback-btn"`)) {
		return html
	}
	chunk := []byte("\n" + FeedbackWidgetHTML(testing) + "\n")
	lower := bytes.ToLower(html)
	if i := bytes.LastIndex(lower, []byte("</body>")); i >= 0 {
		out := make([]byte, 0, len(html)+len(chunk))
		out = append(out, html[:i]...)
		out = append(out, chunk...)
		out = append(out, html[i:]...)
		return out
	}
	return append(html, chunk...)
}

// cookieBannerOptOutRe matches `<meta name="bm-cookie-banner" content="off">`
// (either attribute order, any quoting case).
var cookieBannerOptOutRe = regexp.MustCompile(`(?is)<meta\s[^>]*name\s*=\s*["']bm-cookie-banner["'][^>]*content\s*=\s*["']off["']|<meta\s[^>]*content\s*=\s*["']off["'][^>]*name\s*=\s*["']bm-cookie-banner["']`)

// pageOptsOutOfCookieBanner reports a page that declares
// `<meta name="bm-cookie-banner" content="off">`: an embed shown inside
// another product (a video player in a link preview) where the banner would
// cover the content. The switch is per page; analytics stays on for the app.
// Without the banner nobody can accept the visitor cookie there; the beacon
// still counts the view without one.
func pageOptsOutOfCookieBanner(html []byte) bool {
	return cookieBannerOptOutRe.Match(html)
}

// injectCookieBanner inserts the consent banner before </body>. The
// banner gates the analytics beacon's _bm_vid cookie - without an
// explicit "Accept" click, the server-side handler at
// /api/_analytics returns 204 without setting a tracking cookie. See
// AnalyticsCookieNotice and cookieConsentGiven for the runtime side.
//
// Idempotency: bails when the bm-cookie id is already in the document.
func injectCookieBanner(html []byte, app *App) []byte {
	if bytes.Contains(html, []byte(`id="bm-cookie"`)) || pageOptsOutOfCookieBanner(html) {
		return html
	}
	chunk := []byte("\n" + AnalyticsCookieNotice(app) + "\n")
	lower := bytes.ToLower(html)
	if i := bytes.LastIndex(lower, []byte("</body>")); i >= 0 {
		out := make([]byte, 0, len(html)+len(chunk))
		out = append(out, html[:i]...)
		out = append(out, chunk...)
		out = append(out, html[i:]...)
		return out
	}
	return append(html, chunk...)
}

// staticAssetRefRe matches `href="/static/foo.css"`, `src="/static/foo.js"`,
// `poster="/static/intro.jpg"` and `content="/static/og.png"` (an og:image or
// twitter:image meta tag), optionally followed by a `?v=<alnum>` the
// framework manages itself. We accept and discard the existing `?v=` so later
// passes re-version with the current content: a URL someone bumped by hand
// (or that we wrote ourselves on a prior render) is versioned again like an
// unversioned one. Other query strings (`?hash=abc`, `?ver=foo`) are author
// intent and left untouched.
//
// Capture groups (used by versionStaticAssets):
//
//	$1 = attribute name (href | src | poster | content)
//	$2 = opening quote
//	$3 = URL path without query string (e.g. /static/app.js)
//	$4 = optional framework-owned `?v=<alnum>` - discarded
//	$5 = closing quote
//
// The extensions are the asset shapes pages link to: stylesheets and scripts,
// images and icons, fonts, audio/video, PDFs and JSON/web manifests. Only a
// URL carrying the current `?v=` is cached for a year (staticAssetCacheHeaders);
// an unversioned one revalidates on every use, so versioning here is what lets
// browsers and CDNs keep a page's assets without asking again.
//
// URLs inside a CSS file (`url(...)`, `@import`) are not rewritten: they
// revalidate, and a changed stylesheet gets a new ?v= of its own.
// `srcset`/`imagesrcset` candidate lists are versioned by staticSrcsetRe.
var staticAssetRefRe = regexp.MustCompile(
	`(?i)(href|src|poster|content)=("|')(/static/[^"'?#]+?\.(?:` + staticVersionedExts + `))(\?v=[0-9a-zA-Z]+)?("|')`)

// staticVersionedExts are the /static/ file types served HTML references get
// a ?v= for.
const staticVersionedExts = `css|js|mjs|cjs|png|jpg|jpeg|gif|webp|svg|avif|ico|woff2|woff|ttf|otf|eot|mp4|webm|ogg|mp3|wav|m4a|pdf|json|webmanifest`

// staticSrcsetRe matches a srcset/imagesrcset attribute; each /static/
// candidate in its list is versioned like an href.
var staticSrcsetRe = regexp.MustCompile(`(?i)(srcset|imagesrcset)=("|')([^"']*)("|')`)

// staticSrcsetURLRe is one srcset candidate URL that versionStaticAssets
// rewrites: a /static/ path of a versioned type, with at most a framework ?v=.
var staticSrcsetURLRe = regexp.MustCompile(`(?i)^(/static/[^"'?#,\s]+?\.(?:` + staticVersionedExts + `))(\?v=[0-9a-zA-Z]+)?$`)

// versionStaticAssets rewrites /static/ references in served HTML (href,
// src, poster, an og:image `content`, and srcset candidates) to carry
// `?v=<content-hash>`. The static handler caches exactly that URL for a year
// and revalidates every other spelling, so a page picks up a changed file the
// moment its CONTENT changes - no agent has to remember to bump a version in
// their HTML. A content hash (not the bare mtime) means a `git revert` that
// restores older bytes serves the matching cached version instead of a stale
// one keyed on a reused mtime.
//
// Idempotent + framework-owned: a prior `?v=<hash>` we emitted is replaced
// with the current one (the regex matches `?v=<alnum>`); a non-`v` query
// string (author intent) is left untouched, as is a ref whose file doesn't
// exist on disk (so a real 404 surfaces normally).
//
// Only rewrites `/static/*` - `/_internal/*` libraries are tied to the
// framework binary version and don't need per-app busting.
func versionStaticAssets(html []byte, app *App) []byte {
	if app == nil || app.Dir == "" {
		return html
	}
	staticRoot := filepath.Join(app.Dir, "static")
	// Every .js reference shares one tree version: resolve it at most once
	// per render (and at most once per staticTreeVersionTTL across renders).
	var treeVer string
	var treeOK, treeDone bool
	versionOf := func(urlPath string) (string, bool) {
		rel := strings.TrimPrefix(urlPath, "/static/")
		if strings.HasSuffix(rel, ".js") {
			if !treeDone {
				treeVer, treeOK = cachedStaticTreeVersion(staticRoot)
				treeDone = true
			}
			return treeVer, treeOK
		}
		return assetContentVersion(staticRoot, rel)
	}
	if manifest, sources := capturedStaticSnapshot(app); manifest != nil {
		// A reviewed app serves its captured generation, so its pages name
		// that generation's bytes: a version taken from the directory would
		// name bytes the static handler is not serving.
		versionOf = func(urlPath string) (string, bool) {
			return capturedStaticVersion(manifest, sources, strings.TrimPrefix(urlPath, "/static/"))
		}
	}
	html = replaceOutsideFontPreloads(html, staticAssetRefRe, func(match []byte) []byte {
		groups := staticAssetRefRe.FindSubmatch(match)
		if len(groups) < 6 {
			return match
		}
		// groups[4] is the optional existing `?v=<alnum>` - discarded.
		attr, quote, urlPath, closeQuote := groups[1], groups[2], groups[3], groups[5]
		ver, ok := versionOf(string(urlPath))
		if !ok {
			return match
		}
		out := make([]byte, 0, len(match)+16)
		out = append(out, attr...)
		out = append(out, '=')
		out = append(out, quote...)
		out = append(out, urlPath...)
		out = append(out, '?', 'v', '=')
		out = append(out, ver...)
		out = append(out, closeQuote...)
		return out
	})
	return staticSrcsetRe.ReplaceAllFunc(html, func(match []byte) []byte {
		groups := staticSrcsetRe.FindSubmatch(match)
		if len(groups) < 5 || !bytes.Equal(groups[2], groups[4]) {
			return match
		}
		candidates := strings.Split(string(groups[3]), ",")
		changed := false
		for i, candidate := range candidates {
			fields := strings.Fields(candidate)
			if len(fields) == 0 {
				continue
			}
			m := staticSrcsetURLRe.FindStringSubmatch(fields[0])
			if m == nil {
				continue
			}
			ver, ok := versionOf(m[1])
			if !ok {
				continue
			}
			lead := candidate[:strings.Index(candidate, fields[0])]
			rest := candidate[strings.Index(candidate, fields[0])+len(fields[0]):]
			candidates[i] = lead + m[1] + "?v=" + ver + rest
			changed = true
		}
		if !changed {
			return match
		}
		out := make([]byte, 0, len(match)+32)
		out = append(out, groups[1]...)
		out = append(out, '=')
		out = append(out, groups[2]...)
		out = append(out, strings.Join(candidates, ",")...)
		out = append(out, groups[4]...)
		return out
	})
}

var (
	linkTagRe     = regexp.MustCompile(`(?is)<link\s(?:"[^"]*"|'[^']*'|[^'">])*>`)
	linkPreloadRe = regexp.MustCompile(`(?i)\srel\s*=\s*["']?preload\b`)
	linkAsFontRe  = regexp.MustCompile(`(?i)\sas\s*=\s*["']?font\b`)
)

// fontPreloadSpans locates the `<link rel="preload" as="font">` tags of html.
func fontPreloadSpans(html []byte) [][]int {
	var spans [][]int
	for _, span := range linkTagRe.FindAllIndex(html, -1) {
		tag := html[span[0]:span[1]]
		if linkPreloadRe.Match(tag) && linkAsFontRe.Match(tag) {
			spans = append(spans, span)
		}
	}
	return spans
}

// replaceOutsideFontPreloads is re.ReplaceAllFunc over html without its
// `<link rel="preload" as="font">` tags. A font is requested by a stylesheet's
// url(), which carries no version; a versioned preload names another URL and
// the browser downloads the font twice.
func replaceOutsideFontPreloads(html []byte, re *regexp.Regexp, replace func([]byte) []byte) []byte {
	spans := fontPreloadSpans(html)
	if len(spans) == 0 {
		return re.ReplaceAllFunc(html, replace)
	}
	out := make([]byte, 0, len(html)+64)
	from := 0
	for _, span := range spans {
		out = append(out, re.ReplaceAllFunc(html[from:span[0]], replace)...)
		out = append(out, html[span[0]:span[1]]...)
		from = span[1]
	}
	return append(out, re.ReplaceAllFunc(html[from:], replace)...)
}

// versionBmInternal rewrites every "/_internal/bm.js" reference in the
// served HTML (whether in a <script src=> attribute or inside an
// importmap JSON body) to include a `?v=<bm-content-hash>` query
// suffix. Two callers:
//
//   - <script type="importmap">{"imports":{"bm":"/_internal/bm.js"}}</script>
//     The framework's own TSX scaffold + every app served by the framework.
//
//   - <script src="/_internal/bm.js"></script>
//     Plain-script usage when an agent doesn't go through the import map.
//
// Without this rewrite a CDN or browser cache can keep answering the
// bare /_internal/bm.js URL after a framework upgrade, so new app code
// runs against an old SDK. The version hash changes whenever the
// binary's embedded bm.js changes, so the cached URL becomes a
// different URL with the upgrade.
// Idempotent: if "?v=" is already present we skip - preserves explicit
// versions an app author wrote by hand.
func versionBmInternal(html []byte) []byte {
	const target = "/_internal/bm.js"
	if !bytes.Contains(html, []byte(target)) {
		return html
	}
	ver := bmJSETag()
	// Strip the quotes from the ETag - we want just the hex digest as
	// the version. ETag includes quotes per RFC 7232 ("X"); the query
	// suffix should be raw hex.
	ver = strings.Trim(ver, `"`)
	versioned := target + "?v=" + ver
	// Use bytes.ReplaceAll but skip occurrences that already carry a ?v=
	// suffix. The simplest predicate: any occurrence followed by `?` or
	// has `?v=` immediately after is left alone.
	out := make([]byte, 0, len(html)+64)
	cursor := 0
	for {
		idx := bytes.Index(html[cursor:], []byte(target))
		if idx < 0 {
			out = append(out, html[cursor:]...)
			break
		}
		abs := cursor + idx
		out = append(out, html[cursor:abs]...)
		out = append(out, []byte(target)...)
		next := abs + len(target)
		// Already carries a query string? Leave it.
		if next < len(html) && html[next] == '?' {
			cursor = next
			continue
		}
		out = append(out, []byte("?v="+ver)...)
		cursor = next
	}
	_ = versioned // referenced in comment for grep-ability
	return out
}

// earlyErrorScript keeps what fails before bm.js runs: script errors,
// unhandled rejections, and scripts of the app's own origin that do not load.
// bm.js takes the list over when it runs. On a page where it has not run five
// seconds after the load, the list itself is what is broken, so the script
// posts the first three entries. A fixed text: strict_scripts admits it by its
// hash (csp_strict_scripts.go).
const earlyErrorScript = `<script>(function(){var q=window.__bmEarly=[];` +
	`function add(kind,message,err,source,line,col){if(window.__bmEarly===q&&q.length<10)q.push({kind:kind,level:'error',message:String(message).slice(0,2000),name:String(err&&err.name||''),stack:String(err&&err.stack||'').slice(0,8000),source:source||'',line:line||0,col:col||0})}` +
	`addEventListener('error',function(e){var t=e.target,o=location.origin;if(t&&t.tagName==='SCRIPT'){if(String(t.src).indexOf(o+'/')===0)add('load','script did not load: '+t.src.slice(o.length).split(/[?#]/)[0])}else if(e.message)add('error',e.message,e.error,e.filename,e.lineno,e.colno)},true);` +
	`addEventListener('unhandledrejection',function(e){var r=e.reason;add('unhandledrejection',r&&r.message||(typeof r==='string'?r:'Unknown error'),r)});` +
	`addEventListener('load',function(){setTimeout(function(){if(window.__bmEarly!==q)return;window.__bmEarly=null;` +
	`q.filter(function(b){return b.name!=='AbortError'&&!/^ResizeObserver loop/.test(b.message)&&!/-extension:\/\//.test(b.stack+b.source)}).slice(0,3).forEach(function(b){b.kind='load';b.url=location.pathname;` +
	`fetch('/api/_errors',{method:'POST',headers:{'Content-Type':'application/json','X-Benmore-Background':'1'},body:JSON.stringify(b),keepalive:true,credentials:'same-origin'}).catch(function(){})})},5000)})})()</script>`

// injectEarlyErrors puts earlyErrorScript in front of the page's import map, so
// it runs before the modules the map serves.
func injectEarlyErrors(html []byte) []byte {
	at := importMapTag.FindIndex(html)
	if at == nil || !bytes.Contains(html, []byte("/_internal/bm.js")) || bytes.Contains(html, []byte("__bmEarly")) {
		return html
	}
	return slices.Concat(html[:at[0]], []byte(earlyErrorScript+"\n"), html[at[0]:])
}

var importMapTag = regexp.MustCompile(`(?i)<script[^>]*\stype=["']importmap["']`)

const bmDefaultImportMap = `{"imports":{"bm":"/_internal/bm.js"}}`

// injectBmImportmap guarantees the bm import map is present on any served HTML
// that uses ES modules. The bm SDK is imported as the bare specifier
// `import bm from 'bm'`, which ONLY resolves if the document carries
//
//	<script type="importmap">{"imports":{"bm":"/_internal/bm.js"}}</script>
//
// The scaffold ships it, but a page that is rewritten or added later
// (login/signup, extra pages) can lack it. The browser then throws "Failed to
// resolve module specifier bm" and the entire module fails to evaluate, so
// auth forms / app bootstraps silently do nothing. Injecting it in the
// framework's serve path makes `import bm from 'bm'` work no matter what any
// author wrote.
//
// An import map MUST appear before the first module script that uses it, so we
// insert it immediately before the first module script or modulepreload link.
// Runs before
// versionBmInternal + injectSDUIImport so they version the bm.js URL and add
// the sdui entry to the freshly-injected map. No-op when the page declares no
// module scripts or already has an import map.
func injectBmImportmap(html []byte) []byte {
	tags := scanModuleTags(html)
	if tags.importMapEnd >= 0 || tags.firstModule < 0 {
		// The author/scaffold provided one, or no ES module needs one.
		return html
	}
	idx := tags.firstModule
	if tags.firstPreload >= 0 && tags.firstPreload < idx {
		idx = tags.firstPreload // a map after a module preload is refused
	}
	tag := []byte(`<script type="importmap">` + bmDefaultImportMap + `</script>` + "\n")
	out := make([]byte, 0, len(html)+len(tag))
	out = append(out, html[:idx]...)
	out = append(out, tag...)
	out = append(out, html[idx:]...)
	return out
}

// injectSDUIImport ensures the import map maps `sdui` →
// /_internal/sdui.js (versioned by content hash, like bm.js) so apps
// can `import { DataTable } from 'sdui'` without declaring it. Only acts
// when an import map with an "imports" object is present and sdui isn't
// already mapped - idempotent, and a no-op for gotmpl apps with no map.
func injectSDUIImport(html []byte) []byte {
	marker := []byte(`"imports":{`)
	if !bytes.Contains(html, marker) || bytes.Contains(html, []byte(`"sdui"`)) {
		return html
	}
	ver := strings.Trim(sduiJSETag(), `"`)
	entry := []byte(`"imports":{"sdui":"/_internal/sdui.js?v=` + ver + `",`)
	return bytes.Replace(html, marker, entry, 1)
}

// assetVerCache memoizes the content-hash version of a /static/ asset keyed on
// (rel, mtime, size) so the hot serve path only re-hashes a file when it
// actually changes. The cache value is a CONTENT hash, so correctness never
// depends on the mtime - the key is just a cheap "did this change" probe.
var (
	assetVerMu    sync.Mutex
	assetVerCache = map[string]assetVerEntry{}
)

// assetVerEntry caches an asset's content hash (ver) for its current change-
// probe (mtime+size, or the source-tree fingerprint). Keyed on the STABLE asset
// id (the rel path / staticRoot) so a new probe OVERWRITES the old entry rather
// than appending - bounding the cache to one entry per asset/tree on a
// long-lived process (a key that held the probe would add one entry per
// edit, without bound).
type assetVerEntry struct{ probe, ver string }

// assetContentVersion returns a short content-hash cache-buster for a
// /static/<rel> reference. A content hash, not the bare mtime: a `git revert`
// can restore older bytes under a reused mtime, and an mtime-keyed `?v=`
// would then name the STALE cached copy; a content hash changes iff the
// bytes change, and identical bytes reuse the correct cached version.
// Memoized per asset: keyed on its path, with (mtime, size) as the change
// probe.
//
// For .js - whether plain on-disk or JIT-compiled from a sibling .tsx/.ts/.jsx
// - there's no stable compiled artifact to hash, so we hash the SOURCE tree
// (every .tsx/.ts/.jsx plus any on-disk .js). Editing any imported module
// changes the hash.
func assetContentVersion(staticRoot, rel string) (string, bool) {
	if strings.HasSuffix(rel, ".js") {
		return staticSourceTreeVersion(staticRoot)
	}
	// Read through the same contained handle the static handler serves
	// from: a link out of static/ is not served, so it gets no version
	// (and its target's hash never reaches a page).
	file, ok := openServableFile(staticRoot, filepath.Join(staticRoot, rel))
	if !ok {
		return "", false
	}
	defer file.Close()
	return staticFileContentVersion(staticRoot, rel, file)
}

// staticFileContentVersion is the ?v= of one opened static file: the first
// 12 hex digits of its SHA-256, memoized per file by (mtime, size). Pages and
// the static handler share it, so the handler can tell whether a request's
// ?v= names the bytes it is about to send (staticAssetCacheHeaders).
func staticFileContentVersion(staticRoot, rel string, file *servableFile) (string, bool) {
	stable := filepath.Join(staticRoot, filepath.FromSlash(rel))
	probe := strconv.FormatInt(file.info.ModTime().UnixNano(), 10) + "|" + strconv.FormatInt(file.info.Size(), 10)
	if v, ok := cachedAssetVer(stable, probe); ok {
		return v, true
	}
	h := sha256.New()
	if file.info.Size() > staticFileContentHashMax {
		// A large file (a video) counts by size and mtime, so a page render
		// or a range request never reads it whole; any write changes both
		// or the mtime.
		h.Write([]byte("size-mtime|" + probe))
	} else if _, err := io.Copy(h, io.NewSectionReader(file.File, 0, file.info.Size())); err != nil {
		return "", false
	}
	v := hex.EncodeToString(h.Sum(nil))[:12]
	storeAssetVer(stable, probe, v)
	return v, true
}

// staticFileContentHashMax is the largest static/ file versioned by its
// content; larger ones are versioned by size and mtime.
const staticFileContentHashMax = 16 << 20

// staticAssetVersionFor is the version the framework writes for /static/<rel>
// into pages (versionStaticAssets): the file's content hash, or for a .js
// file the hash of the whole static/ tree it may bundle. file is the handle
// being served; nil means open it.
func staticAssetVersionFor(staticRoot, rel string, file *servableFile) (string, bool) {
	if strings.HasSuffix(rel, ".js") {
		return staticSourceTreeVersion(staticRoot)
	}
	if file == nil {
		return assetContentVersion(staticRoot, rel)
	}
	return staticFileContentVersion(staticRoot, rel, file)
}

// staticAssetCacheHeaders returns the Cache-Control and ETag for a static/
// file. Only a URL whose query is exactly the framework's current version of
// the bytes being served (`?v=<hash>`, what served HTML carries) is cached
// for a year. Anything else - no query, a stale or hand-written `?v=`,
// another query - revalidates against the ETag (a 304 while unchanged), so a
// direct link, a CSS url() or an <img> in a .tsx view shows a replaced file on
// the next use. A one-year response is what a CDN that honours origin headers
// would otherwise keep serving after a push or promote.
func staticAssetCacheHeaders(r *http.Request, staticRoot, rel string, file *servableFile) (cacheControl, etag string) {
	cacheControl = "public, no-cache"
	if own, ok := staticFileContentVersion(staticRoot, rel, file); ok {
		etag = `"` + own + `"`
	}
	if contentHashedName(rel) {
		return immutableCacheControl, etag
	}
	if want, ok := strings.CutPrefix(r.URL.RawQuery, "v="); ok && want != "" {
		// A .js reference carries the version of the whole tree it may
		// bundle; anything else its own content hash. The tree version is
		// first compared with the one served pages emit (cachedStaticTreeVersion):
		// only a request naming that version pays for the uncached walk that
		// confirms it, so a stale or invented ?v= on an anonymous request does
		// not walk all of static/ every time.
		if strings.HasSuffix(rel, ".js") {
			if current, ok := cachedStaticTreeVersion(staticRoot); !ok || current != want {
				return cacheControl, etag
			}
		}
		if ver, ok := staticAssetVersionFor(staticRoot, rel, file); ok && want == ver {
			cacheControl = immutableCacheControl
		}
	}
	return cacheControl, etag
}

const immutableCacheControl = "public, max-age=31536000, immutable"

// contentHashedNameRe matches a file name that ends in a long hex digest
// before its extension (entry-<32 hex>.js, Icons.<32 hex>.ttf), as a build
// tool names its output. A shorter run is not enough: a hand-edited file could
// look the same.
var contentHashedNameRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z])[0-9a-f]{20,}\.[0-9a-z]+$`)

// contentHashedName reports whether the name of static/<rel> is a digest of
// its content, so the bytes at that URL never change.
func contentHashedName(rel string) bool {
	return contentHashedNameRe.MatchString(filepath.Base(rel))
}

// setStaticCacheHeaders sets the caching headers of static/<rel>, at
// /static/<rel> and at /<rel> alike. Development mode sends none.
func setStaticCacheHeaders(w http.ResponseWriter, r *http.Request, dev bool, staticRoot, rel string, file *servableFile) {
	if dev {
		return
	}
	cacheControl, etag := staticAssetCacheHeaders(r, staticRoot, rel, file)
	w.Header().Set("Cache-Control", cacheControl)
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
}

// versionedStaticURL adds the framework's ?v= to an app-relative /static/
// URL that has no query and names an existing file, for references the
// framework writes outside served HTML (the PWA manifest's icons). Any other
// value is returned unchanged.
func versionedStaticURL(app *App, u string) string {
	if app == nil || app.Dir == "" || !strings.HasPrefix(u, "/static/") || strings.ContainsAny(u, "?#") {
		return u
	}
	rel := strings.TrimPrefix(u, "/static/")
	var ver string
	var ok bool
	if manifest, sources := capturedStaticSnapshot(app); manifest != nil {
		ver, ok = capturedStaticVersion(manifest, sources, rel)
	} else {
		ver, ok = staticAssetVersionFor(filepath.Join(app.Dir, "static"), rel, nil)
	}
	if !ok {
		return u
	}
	return u + "?v=" + ver
}

// staticSourceTreeVersion is the ?v= of every /static/*.js reference: one
// hash over the whole static/ tree, memoized by the tree's (max-mtime,
// total-size, file-count). A bundle can pull in more than script sources
// (.json, .css, any file imported with {type:'text'}), and a CDN may keep
// /static/*.js?v= long after a push, so every file counts: a small file by
// content (a revert to older bytes gets its old version back), a large one by
// size and mtime so media isn't read. Metadata sidecars are never bundled and
// don't count. Reports false when the tree has no script source, so a
// reference to a .js that can't exist is left alone.
func staticSourceTreeVersion(staticRoot string) (string, bool) {
	type treeFile struct {
		rel, path   string
		size, mtime int64
	}
	staticTreeWalks.Add(1)
	var files []treeFile
	var maxMtime, totalSize int64
	hasScript := false
	_ = filepath.Walk(staticRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() || isMetadataSidecar(info.Name()) {
			return nil
		}
		rel, _ := filepath.Rel(staticRoot, path)
		if pathHasMetadataSidecar(rel) {
			return nil
		}
		switch strings.ToLower(filepath.Ext(info.Name())) {
		case ".tsx", ".ts", ".jsx", ".js", ".mts", ".cts", ".mjs", ".cjs":
			hasScript = true
		}
		m := info.ModTime().UnixNano()
		files = append(files, treeFile{rel: rel, path: path, size: info.Size(), mtime: m})
		if m > maxMtime {
			maxMtime = m
		}
		totalSize += info.Size()
		return nil
	})
	if !hasScript {
		return "", false
	}
	stable := "__tree__|" + staticRoot
	probe := version + "|" + strconv.FormatInt(maxMtime, 10) + "|" +
		strconv.FormatInt(totalSize, 10) + "|" +
		strconv.Itoa(len(files))
	if v, ok := cachedAssetVer(stable, probe); ok {
		return v, true
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	h := sha256.New()
	// The framework release is part of the version: /static/app.js?v= is
	// served immutable for a year (serveTSXIfPresent), and the bytes behind it
	// are this release's esbuild output, so a framework upgrade that changes
	// compiled output must not reuse a URL browsers and CDNs already hold.
	h.Write([]byte(version))
	h.Write([]byte{0})
	for _, f := range files {
		h.Write([]byte(f.rel))
		h.Write([]byte{0})
		if f.size <= staticTreeContentHashMax {
			b, _ := os.ReadFile(f.path)
			h.Write(b)
		} else {
			h.Write([]byte(strconv.FormatInt(f.size, 10) + "|" + strconv.FormatInt(f.mtime, 10)))
		}
		h.Write([]byte{0})
	}
	v := hex.EncodeToString(h.Sum(nil))[:12]
	storeAssetVer(stable, probe, v)
	return v, true
}

// servedStaticVersion is the ?v= the app's pages carry for their scripts now:
// the reviewed generation's version while one is served, else the static/
// tree's. "" when the app has no script.
func servedStaticVersion(app *App) string {
	if manifest, _ := capturedStaticSnapshot(app); manifest != nil {
		return manifest.sourceVersion
	}
	ver, _ := cachedStaticTreeVersion(filepath.Join(app.Dir, "static"))
	return ver
}

// staticTreeVersionTTL bounds how often a page view re-walks static/ to
// version its script references. An edit shows up in emitted ?v= values
// within this window; a hot reload clears it at once
// (invalidateStaticTreeVersion). The /static/*.js handler never trusts this
// cached value for its immutable response (serveTSXIfPresent).
var staticTreeVersionTTL = time.Second

// staticTreeWalks counts full walks of a static/ tree (observability for
// tests).
var staticTreeWalks atomic.Uint64

var staticTreeVersions = struct {
	sync.Mutex
	m map[string]staticTreeVersionEntry
}{m: map[string]staticTreeVersionEntry{}}

type staticTreeVersionEntry struct {
	ver string
	ok  bool
	at  time.Time
}

// cachedStaticTreeVersion is staticSourceTreeVersion memoized for
// staticTreeVersionTTL per static root.
func cachedStaticTreeVersion(staticRoot string) (string, bool) {
	staticTreeVersions.Lock()
	e, hit := staticTreeVersions.m[staticRoot]
	staticTreeVersions.Unlock()
	if hit && time.Since(e.at) < staticTreeVersionTTL {
		return e.ver, e.ok
	}
	ver, ok := staticSourceTreeVersion(staticRoot)
	staticTreeVersions.Lock()
	if len(staticTreeVersions.m) >= 4096 {
		// One entry per app; a bound keeps a long-lived host process from
		// accumulating removed apps.
		clear(staticTreeVersions.m)
	}
	staticTreeVersions.m[staticRoot] = staticTreeVersionEntry{ver: ver, ok: ok, at: time.Now()}
	staticTreeVersions.Unlock()
	return ver, ok
}

// invalidateStaticTreeVersion drops the memoized tree version of an app, so
// the next page view versions its scripts from the files on disk.
func invalidateStaticTreeVersion(appDir string) {
	if appDir == "" {
		return
	}
	staticTreeVersions.Lock()
	delete(staticTreeVersions.m, filepath.Join(appDir, "static"))
	staticTreeVersions.Unlock()
}

// staticTreeContentHashMax is the largest static/ file staticSourceTreeVersion
// hashes by content; larger files count by size and mtime.
const staticTreeContentHashMax = 1 << 20

// cachedAssetVer returns the cached version for stable id `stable` IFF its
// stored probe still matches `probe` (i.e. the asset hasn't changed).
func cachedAssetVer(stable, probe string) (string, bool) {
	assetVerMu.Lock()
	defer assetVerMu.Unlock()
	if e, ok := assetVerCache[stable]; ok && e.probe == probe {
		return e.ver, true
	}
	return "", false
}

func storeAssetVer(stable, probe, ver string) {
	assetVerMu.Lock()
	assetVerCache[stable] = assetVerEntry{probe: probe, ver: ver}
	assetVerMu.Unlock()
}

// injectCSRFMeta inserts a `<meta name="csrf-token" content="...">` tag
// into the served HTML so JS code can read it without a separate fetch.
//
// Idempotent: if the document already declares a REAL csrf-token meta
// tag, the bytes are returned untouched. The marker is anchored on
// `<meta name="csrf-token"` (with the opening `<meta` tag) so it
// doesn't false-match HTML comments or stringified docs that mention
// the meta tag's name without actually declaring it.
//
// Insertion points, in order of preference:
//  1. Immediately before `</head>`
//  2. Immediately after `<head>` (or `<head ...>`) when no closing tag
//  3. At the very top of the document
func injectCSRFMeta(html []byte, tokens ...string) []byte {
	if indexFoldBytes(html, []byte(`<meta name="csrf-token"`)) >= 0 ||
		indexFoldBytes(html, []byte(`<meta name='csrf-token'`)) >= 0 {
		return html
	}
	token := renderCSRFToken(tokens)
	return insertInHead(html, []byte("<meta name=\"csrf-token\" content=\""+token+"\">\n"))
}

// insertInHead inserts chunk at the end of the document's head: before
// `</head>`, else after the `<head ...>` tag, else at the top.
func insertInHead(html, chunk []byte) []byte {
	// Try </head> (case-insensitive).
	if idx := indexFoldBytes(html, []byte("</head>")); idx >= 0 {
		out := make([]byte, 0, len(html)+len(chunk))
		out = append(out, html[:idx]...)
		out = append(out, chunk...)
		out = append(out, html[idx:]...)
		return out
	}

	// Try <head ...>.
	if idx := indexFoldBytes(html, []byte("<head")); idx >= 0 {
		// Find the closing '>' that ends the <head> tag.
		closeIdx := bytes.IndexByte(html[idx:], '>')
		if closeIdx >= 0 {
			insertAt := idx + closeIdx + 1
			out := make([]byte, 0, len(html)+len(chunk)+1)
			out = append(out, html[:insertAt]...)
			out = append(out, '\n')
			out = append(out, chunk...)
			out = append(out, html[insertAt:]...)
			return out
		}
	}

	// No head section at all - prepend.
	out := make([]byte, 0, len(html)+len(chunk))
	out = append(out, chunk...)
	out = append(out, html...)
	return out
}

// injectCSRFFormFields walks every `<form>` in `html` and, when the form
// uses method="POST" (case-insensitive) AND doesn't already include an
// `<input name="_csrf">`, inserts a hidden CSRF input right after the
// opening form tag. Mirrors the agent-friendly behavior of
// injectCSRFMeta - vanilla-HTML developers who write a native form-POST
// (no JS) get CSRF protection automatically, same as JS callers who
// already read the meta tag.
//
// The framework's CSRF validator requires either the X-CSRF-Token
// header (JS-driven) OR a `_csrf` form field (native submit). A chat /
// signup / login / contact form written in pure HTML sends no header,
// so without the field its submit would fail the check.
//
// Idempotent: forms that already declare `name="_csrf"` are skipped.
// Forms that don't send a body (GET, no method, hx-get) are skipped
// (formSubmitsBody). The token re-used per page-render so the
// meta tag and form field carry the same value.
func injectCSRFFormFields(html []byte, token string) []byte {
	if len(html) == 0 {
		return html
	}
	if token == "" {
		token = generateCSRFToken()
	}
	inputTag := []byte(`<input type="hidden" name="_csrf" value="` + token + `">`)

	out := make([]byte, 0, len(html)+128)
	cursor := 0
	for cursor < len(html) {
		// Find the next opening <form ... > tag (case-insensitive).
		formStart := indexFoldBytes(html[cursor:], []byte("<form"))
		if formStart < 0 {
			out = append(out, html[cursor:]...)
			break
		}
		formStart += cursor
		// Find the end of THIS opening tag.
		tagEnd := bytes.IndexByte(html[formStart:], '>')
		if tagEnd < 0 {
			// Malformed (unclosed <form). Stop touching the document.
			out = append(out, html[cursor:]...)
			break
		}
		tagEnd += formStart // absolute index of the '>'

		openingTag := html[formStart : tagEnd+1]
		// Find the </form> for THIS form so we can scan its body for an
		// existing _csrf input. Nesting isn't valid HTML; first match wins.
		bodyEnd := indexFoldBytes(html[tagEnd+1:], []byte("</form>"))
		var bodyAbsEnd int
		if bodyEnd < 0 {
			bodyAbsEnd = len(html) // no closer; scan to EOF
		} else {
			bodyAbsEnd = tagEnd + 1 + bodyEnd
		}

		// Copy everything up to and including the opening tag.
		out = append(out, html[cursor:tagEnd+1]...)

		// Only inject when the form sends a body (POST or HTMX
		// post/put/patch/delete, the rule InjectCSRF uses) and doesn't
		// already have _csrf. A GET form never gets the token.
		isPost := formSubmitsBody(string(openingTag[len("<form") : len(openingTag)-1]))
		alreadyHas := indexFoldBytes(html[tagEnd+1:bodyAbsEnd], []byte(`name="_csrf"`)) >= 0 ||
			indexFoldBytes(html[tagEnd+1:bodyAbsEnd], []byte(`name='_csrf'`)) >= 0
		if isPost && !alreadyHas {
			out = append(out, inputTag...)
		}
		cursor = tagEnd + 1
	}
	return out
}

// indexFoldBytes does a case-insensitive substring search. Tiny helper
// - `bytes` doesn't ship one, and the inputs here are short enough
// that the naive scan is fine.
func indexFoldBytes(haystack, needle []byte) int {
	if len(needle) == 0 {
		return 0
	}
	if len(needle) > len(haystack) {
		return -1
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			a := haystack[i+j]
			b := needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// looksLikeAssetPath returns true for paths whose last segment has a
// non-HTML file extension we recognize as an asset. Used to decide
// whether to fall back to index.html (SPA) vs return a real 404.
//
// Why explicit allowlist? An agent might define a clean URL like
// `/notes/2026-04` that contains a dot but isn't an asset. The
// allowlist below is the set of extensions where "user is asking
// for a literal file" is the obvious intent.
func looksLikeAssetPath(rel string) bool {
	base := filepath.Base(rel)
	dot := strings.LastIndexByte(base, '.')
	if dot < 0 || dot == len(base)-1 {
		return false
	}
	ext := strings.ToLower(base[dot:])
	switch ext {
	case ".js", ".mjs", ".cjs", ".css", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".avif",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".pdf", ".zip", ".tar", ".gz",
		".mp3", ".mp4", ".webm", ".ogg", ".wav",
		".json", ".xml", ".txt", ".csv", ".rss":
		return true
	}
	return false
}

// sensitiveProbeExts are file extensions that are never a Benmore app's
// client-side route - requests for them are credential/secret/config
// harvesting by scanners. Matched on the last path segment.
var sensitiveProbeExts = map[string]bool{
	"env": true, "php": true, "sql": true, "ini": true, "yaml": true, "yml": true,
	"toml": true, "tfstate": true, "tfvars": true, "key": true, "secret": true,
	"pem": true, "bak": true, "log": true, "cgi": true, "properties": true,
	"netrc": true, "cfg": true, "conf": true, "config": true, "sh": true,
	"py": true, "asp": true, "aspx": true, "jsp": true, "htaccess": true,
	"htpasswd": true, "dockercfg": true, "npmrc": true, "ts": true, "tsx": true,
	"jsx": true, "rb": true, "phar": true,
}

// scannerProbeMarkers are substrings that mark a request as automated
// CMS/exploit scanning (WordPress, PHP, CGI), not a real visitor.
var scannerProbeMarkers = []string{
	"wp-includes", "wp-content", "wp-admin", "wp-json", "xmlrpc",
	"wlwmanifest", "phpinfo", "cgi-bin", "/.git/", "/.svn/", "/.hg/",
}

// isWellKnownPath reports whether rel (no leading slash) is /.well-known or
// a path under it.
func isWellKnownPath(rel string) bool {
	return rel == ".well-known" || strings.HasPrefix(rel, ".well-known/")
}

// isScannerProbe reports whether an unmatched GET is an obvious scanner
// probe that must hard-404 rather than fall through to the SPA index.html.
// Three signals: a dot-prefixed path SEGMENT (.env/.aws/.git/.ssh - never a
// legit client route, dot-prefixed never appears in app routing), a known
// CMS/exploit marker, or a sensitive config extension on the last segment.
// /.well-known/ is exempt (legit: security.txt, ACME, etc.).
func isScannerProbe(rel string) bool {
	if isWellKnownPath(rel) {
		return false
	}
	lower := strings.ToLower(rel)
	for _, seg := range strings.Split(rel, "/") {
		if len(seg) > 1 && seg[0] == '.' { // .env, .aws, .git, .ssh, .netrc …
			return true
		}
	}
	for _, m := range scannerProbeMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	base := lower
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot < len(base)-1 {
		if sensitiveProbeExts[base[dot+1:]] {
			return true
		}
	}
	return false
}

// stripLeadingFrontmatter removes a YAML frontmatter block from the
// start of an HTML file - `---\n…\n---\n` (or CRLF). Returns the rest
// untouched. Files that don't start with `---` are returned as-is.
//
// A static file can carry such a block (`engine: raw`) at the top of
// `static/index.html` etc. The framework's static serve path otherwise
// delivers the file verbatim, but verbatim would mean rendering the
// YAML as on-page text, so it is stripped on the way out.
func stripLeadingFrontmatter(data []byte) []byte {
	if len(data) < 7 || !bytes.HasPrefix(data, []byte("---")) {
		return data
	}
	// Find the closing `---` on its own line.
	rest := data[3:]
	// Allow a newline immediately after the opening `---`.
	if len(rest) > 0 && (rest[0] == '\n' || rest[0] == '\r') {
		if rest[0] == '\r' && len(rest) > 1 && rest[1] == '\n' {
			rest = rest[2:]
		} else {
			rest = rest[1:]
		}
	}
	for _, marker := range [][]byte{[]byte("\n---\n"), []byte("\n---\r\n"), []byte("\r\n---\r\n"), []byte("\r\n---\n")} {
		if idx := bytes.Index(rest, marker); idx >= 0 {
			return rest[idx+len(marker):]
		}
	}
	// Closer not found; assume the file isn't really frontmatter-prefixed.
	return data
}

// acceptsHTML returns true if the client signals it'll render HTML -
// used to gate the SPA-style index.html fallback. Treats requests with
// no Accept header (curl, fetch with default headers) as "yes" so they
// get the same surface as a browser would.
func acceptsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	if accept == "" {
		return true
	}
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
}
