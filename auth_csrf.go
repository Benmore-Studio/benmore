//go:build !cli

package main

// CSRF token generation, validation, and browser-origin checks.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const csrfTokenName = "_csrf"

// csrfPeerSecret, when set, names one more secret whose CSRF tokens this
// process accepts for r ("" adds none). It is a hook for a process that
// answers requests from pages another process rendered and signed with its
// own secret. An app process leaves it nil and accepts only its own.
var csrfPeerSecret func(r *http.Request) string

// generateCSRFToken is only for sessionless callers.
func generateCSRFToken() string { return authMintCSRFToken("") }

// Render helpers without a request also render offline documents.
func renderCSRFToken(tokens []string) string {
	if len(tokens) > 0 && tokens[0] != "" {
		return tokens[0]
	}
	return generateCSRFToken()
}

// authMintCSRFToken mints a CSRF token, optionally bound to a session id.
// When sid != "" the session id is folded into the HMAC input (but NOT
// into the visible payload, so the wire format stays the 3-part
// "nonce|ts|sig" that every parser and length check expects). A
// session-bound token only validates for requests carrying that same
// session (validateCSRF re-derives with the live session id), so a token
// minted for one user cannot be replayed by another: the /api/_csrf
// endpoint is unauthenticated, so an unbound token would authenticate
// every user's mutations.
func authMintCSRFToken(sid string) string {
	return authMintCSRFTokenWithSecret(sid, serverSecret)
}

func authMintCSRFTokenWithSecret(sid, secret string) string {
	nonce := generateToken(16)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	payload := nonce + "|" + ts
	sig := authCSRFSignWithSecret(payload, sid, secret)
	return payload + "|" + sig
}

// authCSRFSign computes the HMAC over the token payload, binding it to a
// session when present. An anonymous token is valid only without a session.
func authCSRFSign(payload, sid string) string {
	return authCSRFSignWithSecret(payload, sid, serverSecret)
}

func authCSRFSignWithSecret(payload, sid, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	if sid != "" {
		// Domain-separate the session component so a "|"-bearing payload
		// can't be confused with the binding boundary.
		mac.Write([]byte("\x00sid\x00"))
		mac.Write([]byte(sid))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// authRawSessionID returns the raw session id the request is authenticating
// with (cookie first, then a non-prefixed Bearer session token), or "" when
// the request carries no session. Used to bind/validate CSRF tokens against
// the originating session. Persistent API tokens (bmr_ prefix) are exempt -
// those callers go through the isBearerAuth CSRF exemption anyway.
func authRawSessionID(r *http.Request) string {
	if r == nil {
		return ""
	}
	if c, err := requestSessionCookie(r); err == nil && c.Value != "" {
		return c.Value
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimPrefix(auth, "Bearer ")
		if !isPersistentAPIToken(tok) {
			return tok
		}
	}
	return ""
}

// isBearerAuth returns true if the request is authenticated by a Bearer
// token ONLY. Bearer-authenticated requests don't need CSRF protection
// since there's no cookie to ride on cross-site.
//
// A request that carries a session cookie does NOT qualify even when an
// Authorization header is also present: getSession prefers the cookie, so
// such a request is cookie-authenticated, and a check of the header prefix
// alone would let a page that makes the browser add `Authorization: Bearer
// junk` (e.g. via fetch on an app with a CORS allowlist) skip CSRF while
// still riding the victim's cookie. CLI / MCP / SDK clients never hold the
// session cookie, so they keep the exemption. The rare client that holds a
// stale cookie alongside a valid Bearer token must clear the cookie (or
// pass CSRF) - failing closed is the right default for an auth gate.
func isBearerAuth(r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return false
	}
	if c, err := requestSessionCookie(r); err == nil && c.Value != "" {
		return false
	}
	return true
}

// isSameOriginRequest returns true if the request's Origin header is
// absent OR matches r.Host. Used to gate cookie-credentialed long-lived
// channels (WebSocket / SSE) - browsers DO send Origin on those, but
// don't preflight, so without a server-side check an attacker page can
// open a WS/EventSource to our origin, the browser attaches our session
// cookie, and the attacker tab receives whatever we broadcast.
//
// Same-origin requests in the wild either omit Origin or send the
// page's origin. Cross-origin browser requests always send Origin set
// to the *attacker* page. Bearer-auth (CLI / native) sends no Origin
// and no cookies, so the no-Origin path stays open for those clients.
func isSameOriginRequest(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	// Compare host (incl. port) against the request's Host header.
	return strings.EqualFold(u.Host, r.Host)
}

// requireCSRF gates a mutation handler that accepts session-cookie auth.
// Bearer-authenticated requests (CLI / MCP / SDK) are exempt - there's no
// cookie to ride on for cross-origin abuse. Returns true when the handler
// should proceed; on false the caller must return immediately (response
// has already been written).
func requireCSRF(w http.ResponseWriter, r *http.Request) bool {
	if isBearerAuth(r) {
		return true
	}
	if validateCSRF(r) {
		return true
	}
	// Log enough to debug the two common causes without leaking the
	// token: header-presence, length, and the request shape. A page
	// served before BENMORE_SERVER_SECRET was set will fail here
	// because its HMAC was signed with a since-replaced ephemeral
	// secret - that case looks like "header present, valid length".
	hdr := r.Header.Get("X-CSRF-Token")
	formHas := r.FormValue(csrfTokenName) != ""
	log.Printf("requireCSRF: REJECT method=%s path=%s header_present=%t header_len=%d form_present=%t referer=%q",
		r.Method, r.URL.EscapedPath(), hdr != "", len(hdr), formHas, r.Header.Get("Referer"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	w.Write([]byte(`{"error":"invalid csrf token"}`))
	return false
}

// validateCSRF verifies a CSRF token's HMAC and checks it's not expired (24h).
func validateCSRF(r *http.Request) bool {
	reason, ok := validateCSRFReason(r)
	if !ok {
		log.Printf("validateCSRF: REJECT path=%s reason=%s ua=%q", r.URL.EscapedPath(), reason, r.UserAgent())
	}
	return ok
}

// csrfOriginReason is validateCSRF's browser-origin gate on its own, for a
// mutation that has no ambient credential to protect but must still not be
// driven by another site through a visitor's browser.
//
// The session cookie is SameSite=Lax so a cross-site POST/fetch won't even
// carry it; this is the second layer and is what actually stops a forged
// request - the HMAC token is defense-in-depth. A cross-site request must
// NOT be able to reach the HMAC check (which would otherwise accept a
// session-less/unbound token lifted from /api/_csrf or the page meta tag).
//   - Origin present -> must match our Host.
//   - Origin absent  -> consult Sec-Fetch-Site (sent by all modern
//     browsers): reject cross-site / same-site. A missing Origin alone is
//     not taken as same-origin. A request with neither header (a native or
//     other non-browser client) passes.
//   - Origin `null`  -> an opaque origin. A browser also sends this literal
//     on a form POST to the page's OWN origin when the page's referrer
//     policy is no-referrer (Fetch, "append a request Origin header"), so it
//     can't be refused outright: the framework's confirmation pages set that
//     policy. The literal says nothing about where the request came from; only
//     Sec-Fetch-Site does, and only `same-origin` passes. A sandboxed frame,
//     a data: page or a cross-origin redirect is `cross-site` there, and a
//     browser that sends no fetch metadata is refused.
func csrfOriginReason(r *http.Request) (string, bool) {
	if origin := r.Header.Get("Origin"); origin == "null" {
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			return "origin_null", false
		}
	} else if origin != "" {
		if u, err := url.Parse(origin); err != nil || !strings.EqualFold(u.Host, r.Host) {
			return "origin_mismatch", false
		}
	} else if sfs := r.Header.Get("Sec-Fetch-Site"); sfs == "cross-site" || sfs == "same-site" {
		return "sec_fetch_" + sfs, false
	}
	return "", true
}

// validateCSRFReason is the implementation; surfaces WHY the token was
// rejected so operators can debug stale-token-after-redeploy issues
// (the most common false-positive on this code path).
func validateCSRFReason(r *http.Request) (string, bool) {
	token := r.FormValue(csrfTokenName)
	if token == "" {
		token = r.Header.Get("X-CSRF-Token")
	}
	return csrfTokenReason(r, token)
}

// validateCSRFToken is validateCSRF for a token the handler read from the
// request itself, for the one carrier validateCSRF cannot see: a JSON body.
// navigator.sendBeacon cannot set X-CSRF-Token, so a beacon's token travels
// as `_csrf` inside its JSON payload. The token gets exactly the checks a
// header or form token gets (origin gate, session-bound HMAC, expiry).
func validateCSRFToken(r *http.Request, token string) bool {
	reason, ok := csrfTokenReason(r, token)
	if !ok {
		log.Printf("validateCSRF: REJECT path=%s reason=%s ua=%q", r.URL.EscapedPath(), reason, r.UserAgent())
	}
	return ok
}

// csrfTokenReason validates one presented token against the request.
func csrfTokenReason(r *http.Request, token string) (string, bool) {
	if token == "" {
		return "missing", false
	}

	parts := strings.SplitN(token, "|", 3)
	if len(parts) != 3 {
		return "malformed", false
	}

	nonce, tsStr, providedSig := parts[0], parts[1], parts[2]

	if reason, ok := csrfOriginReason(r); !ok {
		return reason, false
	}

	// Anonymous forms and signed-in forms are separate credentials.
	payload := nonce + "|" + tsStr
	sid := authRawSessionID(r)
	if !csrfSignatureMatches(providedSig, payload, sid, serverSecret) {
		peer := ""
		if csrfPeerSecret != nil {
			peer = csrfPeerSecret(r)
		}
		if peer == "" || peer == serverSecret || !csrfSignatureMatches(providedSig, payload, sid, peer) {
			return "hmac_mismatch", false
		}
	}

	// Check expiry (24 hours)
	var ts int64
	if _, err := fmt.Sscanf(tsStr, "%d", &ts); err != nil || ts == 0 {
		return "ts_unparseable", false
	}
	age := time.Now().Unix() - ts
	if age > 86400 {
		return fmt.Sprintf("expired_age=%ds", age), false
	}

	return "", true
}

// Match only the current session. An anonymous token cannot authorize
// a request after sign-in, even under the peer secret.
func csrfSignatureMatches(providedSig, payload, sid, secret string) bool {
	return hmac.Equal([]byte(providedSig), []byte(authCSRFSignWithSecret(payload, sid, secret)))
}

// formTagMethodRe reads the method attribute of a <form> opening tag (or of
// its attribute text). The attribute must start the tag text or follow a
// separator, so data-method= or formmethod= on the tag are not read.
var formTagMethodRe = regexp.MustCompile(`(?i)(?:^|[\s"'/])method\s*=\s*["']?\s*([a-z]+)`)

// formTagBodyAttrRe matches the attributes that make a form send its fields
// in a request body without method="post": HTMX hx-post/put/patch/delete
// (data- prefixed too) and the mustache :create / :patch directives, which
// compile to hx-post / hx-patch.
var formTagBodyAttrRe = regexp.MustCompile(`(?i)(?:^|[\s"'/])(?:(?:data-)?hx-(?:post|put|patch|delete)|:create|:patch)\s*=`)

// formSubmitsBody reports whether a <form> opening tag (or its attribute text)
// sends its fields in a request body: method="post", or an attribute from
// formTagBodyAttrRe. Every other form puts its fields in the URL (method="get",
// hx-get, or no method at all, which the browser submits as GET) or sends
// nothing (method="dialog"), so it must never carry the CSRF token: a token
// in a URL reaches browser history, server and CDN logs and Referer headers,
// and a token must never appear in a URL.
func formSubmitsBody(tag string) bool {
	if formTagBodyAttrRe.MatchString(tag) {
		return true
	}
	m := formTagMethodRe.FindStringSubmatch(tag)
	return m != nil && strings.EqualFold(m[1], "post")
}

// InjectCSRF adds a hidden CSRF field to every form in server-rendered HTML
// that submits a request body (formSubmitsBody). GET forms - search and
// filter forms whose fields become the next page's query values - get none,
// so the token never lands in a URL. A form that already declares a _csrf
// field still gets the injected one first: the first value is the one read,
// and a hand-written `value="{{csrf}}"` renders empty.
func InjectCSRF(content string, tokens ...string) string {
	token := renderCSRFToken(tokens)
	csrfField := fmt.Sprintf(`<input type="hidden" name="%s" value="%s">`, csrfTokenName, token)

	result := strings.Builder{}
	i := 0
	lower := strings.ToLower(content)
	for {
		idx := strings.Index(lower[i:], "<form")
		if idx < 0 {
			result.WriteString(content[i:])
			break
		}
		pos := i + idx
		closeIdx := strings.Index(content[pos:], ">")
		if closeIdx < 0 {
			result.WriteString(content[i:])
			break
		}
		endOfTag := pos + closeIdx + 1
		result.WriteString(content[i:endOfTag])
		if formSubmitsBody(content[pos+len("<form") : endOfTag-1]) {
			result.WriteString(csrfField)
		}
		i = endOfTag
	}
	return result.String()
}
