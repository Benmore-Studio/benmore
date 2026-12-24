package main

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/benmore-studio/benmark"
)

// markdown_service.go wires the benmark renderer (github.com/benmore-studio/benmark)
// into the framework as the server-side Markdown engine. The client SDK
// (bm.markdown) and the gotmpl `markdown` pipe both render through here, so
// there is ONE renderer across every surface instead of a client-only
// regex subset.

const (
	// markdownMaxBytes caps a single render input. Large enough for long docs,
	// small enough that the endpoint can't be used to burn CPU on huge payloads.
	markdownMaxBytes = 512 << 10 // 512 KiB

	// markdownCacheableBytes: only inputs at or below this size participate in
	// the render cache. Larger (up to markdownMaxBytes) inputs still render,
	// they just never get memoized - without this, a flood of distinct
	// near-512KiB payloads could each land a cache entry and dominate the
	// byte budget below almost immediately.
	markdownCacheableBytes = 32 << 10 // 32 KiB

	// markdownCacheMaxBytes bounds the render cache by total bytes held
	// (key+value), not entry count. A count cap would let each entry hold
	// up to ~512 KiB of input plus a larger rendered-HTML value, so a few
	// thousand distinct POSTs could pin multi-GiB of heap for the process
	// lifetime. A byte budget bounds worst-case memory regardless of how
	// large individual entries are.
	markdownCacheMaxBytes = 64 << 20 // 64 MiB

	// mdMarkdownRateLimit / mdMarkdownBatchRateLimit: see mdSingleLimiter /
	// mdBatchLimiter below for why these exist.
	mdMarkdownRateLimit      = 40 // requests/minute/IP for POST /_internal/markdown
	mdMarkdownBatchRateLimit = 20 // requests/minute/IP for POST /_internal/markdown/batch (heavier: up to 500 items/call)
)

var (
	// Two reusable renderers (benmark.Renderer is concurrency-safe): full
	// document mode, and the inline "chat" subset that strips the wrapping
	// <p> and hard-wraps newlines.
	mdDocRenderer    = benmark.New()
	mdInlineRenderer = benmark.New(benmark.WithInline(true))

	mdCache = newMarkdownCache(markdownCacheMaxBytes)

	mdCSS     = benmark.CSS()
	mdHydrate = benmark.HydrateJS()
	mdCSSETag = weakETag([]byte(mdCSS))
	mdHydETag = weakETag([]byte(mdHydrate))

	// mdSingleLimiter / mdBatchLimiter: POST /_internal/markdown[/batch] is
	// unauthenticated by design (the client SDK renders Markdown before
	// login) and lives under /_internal/, a prefix RateLimitMiddleware
	// treats as static assets (isStaticPath, a path-only, method-agnostic
	// check that also gates request-log skip-logging). These two handlers
	// therefore carry their own explicit, self-contained rate limit. GET
	// /_internal/markdown.css and /_internal/markdown-hydrate.js are
	// static assets, like the other GET assets under /_internal/.
	//
	// Built via newMarkdownLimiters() rather than inline NewRateLimiter
	// calls so they're swappable/resettable: a process-lifetime singleton
	// with no reset point would make every test share one never-reset
	// budget. See resetMarkdownRateLimiters in markdown_service_test.go.
	mdSingleLimiter, mdBatchLimiter = newMarkdownLimiters()
)

// newMarkdownLimiters constructs the pair of rate limiters backing
// POST /_internal/markdown[/batch], at the same rate/window as production
// (mdMarkdownRateLimit / mdMarkdownBatchRateLimit per minute). Factored out
// of the var block above so both the package-level vars and
// resetMarkdownRateLimiters (test helper) build them identically.
func newMarkdownLimiters() (single, batch *RateLimiter) {
	return NewRateLimiter(mdMarkdownRateLimit, time.Minute), NewRateLimiter(mdMarkdownBatchRateLimit, time.Minute)
}

// renderMarkdownSafe renders text to sanitized HTML, memoized. On any render
// error it falls back to HTML-escaped plaintext so the caller never receives
// unsanitized markup and the XSS-safe guarantee is preserved.
func renderMarkdownSafe(text string, inline bool) string {
	if text == "" {
		return ""
	}
	key := markdownCacheKey(text, inline)
	if out, ok := mdCache.get(key); ok {
		return out
	}
	r := mdDocRenderer
	if inline {
		r = mdInlineRenderer
	}
	out, err := r.RenderString(text)
	if err != nil {
		out = html.EscapeString(text)
	}
	if len(text) <= markdownCacheableBytes {
		mdCache.put(key, out)
	}
	return out
}

func markdownCacheKey(text string, inline bool) string {
	h := sha256.New()
	if inline {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

// registerMarkdownRoutes adds the Markdown render endpoints + static assets to
// a mux. Called from RegisterLibRoutes.
func registerMarkdownRoutes(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("POST /_internal/markdown", func(w http.ResponseWriter, r *http.Request) { handleMarkdownRender(w, r, app) })
	mux.HandleFunc("POST /_internal/markdown/batch", func(w http.ResponseWriter, r *http.Request) { handleMarkdownBatch(w, r, app) })

	mux.HandleFunc("GET /_internal/markdown.css", func(w http.ResponseWriter, r *http.Request) {
		serveMarkdownAsset(w, r, "text/css; charset=utf-8", mdCSS, mdCSSETag)
	})
	mux.HandleFunc("GET /_internal/markdown-hydrate.js", func(w http.ResponseWriter, r *http.Request) {
		serveMarkdownAsset(w, r, "application/javascript; charset=utf-8", mdHydrate, mdHydETag)
	})
}

type markdownReq struct {
	Text   string `json:"text"`
	Inline bool   `json:"inline"`
}

// handleMarkdownRender renders one Markdown string to sanitized HTML.
// Body: {"text": "...", "inline": false}. Response: text/html.
func handleMarkdownRender(w http.ResponseWriter, r *http.Request, app *App) {
	if !markdownJSONRequest(w, r) {
		return
	}
	if markdownRateLimited(w, r, mdSingleLimiter, "single") {
		return
	}
	var req markdownReq
	if err := decodeMarkdownBody(w, r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", "attachment")
	io.WriteString(w, linkBlockedFrames(renderMarkdownSafe(req.Text, req.Inline), pageCSPDirectives(app)["frame_src"], r.Host))
}

// markdownFrameRe matches a frame as the renderer's sanitizer writes it.
var markdownFrameRe = regexp.MustCompile(`<iframe[^>]*? src="(https?://[^"]*)"[^>]*>\s*</iframe>`)

// linkBlockedFrames replaces each frame the app's own frame-src would not
// load (a YouTube or Vimeo player, a PDF on another host) with a link to it:
// the browser would draw an empty box.
func linkBlockedFrames(out, frameSrc, appHost string) string {
	if !strings.Contains(out, "<iframe") {
		return out
	}
	return markdownFrameRe.ReplaceAllStringFunc(out, func(frame string) string {
		u, err := url.Parse(html.UnescapeString(markdownFrameRe.FindStringSubmatch(frame)[1]))
		if err != nil {
			return ""
		}
		if strings.EqualFold(u.Host, appHost) || cspAllowsFrame(frameSrc, u) {
			return frame
		}
		// A player address is made for a frame; link the video's own page.
		id := path.Base(u.Path)
		switch dir := path.Dir(u.Path); {
		case dir == "/embed" && strings.Contains(u.Host, "youtube"):
			u = &url.URL{Scheme: "https", Host: "www.youtube.com", Path: "/watch", RawQuery: "v=" + url.QueryEscape(id)}
		case dir == "/video" && u.Host == "player.vimeo.com":
			u = &url.URL{Scheme: "https", Host: "vimeo.com", Path: "/" + id}
		}
		link := html.EscapeString(u.String())
		return `<a href="` + link + `" rel="nofollow noopener" target="_blank">` + link + `</a>`
	})
}

// cspAllowsFrame reports whether a frame-src source list lets a page load u.
func cspAllowsFrame(sources string, u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	for _, src := range strings.Fields(strings.ToLower(sources)) {
		if src == "*" || src == u.Scheme+":" {
			return true
		}
		if scheme, rest, ok := strings.Cut(src, "://"); ok {
			if scheme != u.Scheme && !(scheme == "http" && u.Scheme == "https") {
				continue
			}
			src = rest
		}
		if i := strings.IndexAny(src, "/:"); i >= 0 {
			src = src[:i]
		}
		if src == host || strings.HasPrefix(src, "*.") && strings.HasSuffix(host, src[1:]) {
			return true
		}
	}
	return false
}

// markdownBatchMaxItems bounds a single batch call. The response is
// {"html":[...]} aligned by index with the request's items, so silently
// dropping the tail would desync that alignment for any caller trusting
// `items[i]` <-> `html[i]` - a caller sending 600 chat messages would
// get back 500 rendered strings with NO indication which 100 were
// dropped. Reject the whole request instead so the
// response-length-equals-request-length invariant always holds.
const markdownBatchMaxItems = 500

// handleMarkdownBatch renders many strings in one round-trip so a message list
// renders without N requests. Body: {"items":[{"text","inline"},...]}.
// Response: {"html":["...",...]} aligned by index. Rejects with 400 if
// more than markdownBatchMaxItems are sent - see its doc comment.
func handleMarkdownBatch(w http.ResponseWriter, r *http.Request, app *App) {
	if !markdownJSONRequest(w, r) {
		return
	}
	if markdownRateLimited(w, r, mdBatchLimiter, "batch") {
		return
	}
	var body struct {
		Items []markdownReq `json:"items"`
	}
	if err := decodeMarkdownBody(w, r, &body); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if len(body.Items) > markdownBatchMaxItems {
		http.Error(w, fmt.Sprintf("too many items: got %d, max %d", len(body.Items), markdownBatchMaxItems), http.StatusBadRequest)
		return
	}
	frameSrc := pageCSPDirectives(app)["frame_src"]
	out := make([]string, len(body.Items))
	for i, it := range body.Items {
		out[i] = linkBlockedFrames(renderMarkdownSafe(it.Text, it.Inline), frameSrc, r.Host)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(map[string][]string{"html": out})
}

// markdownRateLimited enforces the given limiter, keyed by the client
// address from clientIP (client_ip.go) in its rate bucket (an IPv6 /64), the
// same resolution RateLimitMiddleware uses. Behind a proxy every request
// arrives from one peer, so keying on RemoteAddr would put every visitor in
// one shared bucket. Writes a 429 + Retry-After and returns true when the
// caller is over budget; the handler must return immediately in that case.
func markdownRateLimited(w http.ResponseWriter, r *http.Request, rl *RateLimiter, scope string) bool {
	if rl.Allow("md:" + scope + ":" + clientRateBucket(clientIP(r))) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	return true
}

func decodeMarkdownBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, markdownMaxBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

// serveMarkdownAsset serves framework-own CSS/JS with ETag revalidation. Like
// bm.js, this is framework code that changes on deploy, so it must revalidate
// rather than sit in a 24h CDN cache and go stale.
func serveMarkdownAsset(w http.ResponseWriter, r *http.Request, contentType, body, etag string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
	w.Header().Set("CDN-Cache-Control", "no-store")
	if match := r.Header.Get("If-None-Match"); match == etag || match == "W/"+etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	io.WriteString(w, body)
}

func weakETag(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:8]) + `"`
}

// ---- byte-bounded LRU cache of rendered HTML ----
//
// Bounded by total bytes held (key+value across all entries), not entry
// count. An entry-count cap says nothing about how large each entry is -
// each can hold up to markdownCacheableBytes of input plus a potentially
// much larger rendered-HTML value, so a flood of distinct near-cap-size
// inputs could pin multi-GiB of heap for the process lifetime whatever the
// count ceiling. A byte budget bounds worst-case memory directly.

type markdownCache struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	ll       *list.List
	items    map[string]*list.Element
}

type mdEntry struct{ key, val string }

// entrySize accounts for both key and value bytes - the key is a fixed
// 64-byte hex string (see markdownCacheKey) so this is dominated by the
// rendered HTML value.
func markdownEntrySize(key, val string) int64 {
	return int64(len(key) + len(val))
}

func newMarkdownCache(maxBytes int64) *markdownCache {
	return &markdownCache{maxBytes: maxBytes, ll: list.New(), items: make(map[string]*list.Element)}
}

func (c *markdownCache) get(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*mdEntry).val, true
	}
	return "", false
}

// put inserts/updates an entry and evicts from the back (oldest) until the
// cache is back under its byte budget. A single entry that can never fit
// under the budget on its own is skipped outright rather than accepted and
// immediately evicting every other entry to make room for it.
func (c *markdownCache) put(key, val string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	size := markdownEntrySize(key, val)
	if size > c.maxBytes {
		return
	}

	if el, ok := c.items[key]; ok {
		old := el.Value.(*mdEntry)
		c.curBytes += size - markdownEntrySize(old.key, old.val)
		old.val = val
		c.ll.MoveToFront(el)
	} else {
		c.items[key] = c.ll.PushFront(&mdEntry{key: key, val: val})
		c.curBytes += size
	}

	for c.curBytes > c.maxBytes {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.ll.Remove(oldest)
		e := oldest.Value.(*mdEntry)
		delete(c.items, e.key)
		c.curBytes -= markdownEntrySize(e.key, e.val)
	}
}

func markdownJSONRequest(w http.ResponseWriter, r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") || strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "navigate") {
		http.Error(w, "Cross-site and navigation requests are not allowed", http.StatusForbidden)
		return false
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		http.Error(w, "Expected application/json", http.StatusUnsupportedMediaType)
		return false
	}
	return true
}
