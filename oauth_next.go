//go:build !cli

package main

// ?next= on GET /auth/<provider>: the page a social sign-in returns to. It
// stays in this browser, in an HttpOnly cookie that names the attempt it
// belongs to, and never travels through the provider or the platform's broker,
// so nothing in a callback address can choose it.

import (
	"net/http"
	"net/url"
	"strings"
)

// maxOAuthNext keeps the cookie well under the 4 KB a browser stores.
const maxOAuthNext = 2000

// rememberOAuthNext stores the start request's ?next= for the attempt binding
// names (its state, or the hash of its nonce). There is one slot: with two
// attempts open, the one that started last keeps its page and the other ends
// on the default.
func rememberOAuthNext(w http.ResponseWriter, r *http.Request, binding string, secure bool) {
	next := r.URL.Query().Get("next")
	if !isSafeNext(next) {
		return
	}
	if value := hashToken(binding) + "." + url.QueryEscape(next); len(value) <= maxOAuthNext {
		setFlowCookie(w, flowCookieOAuthNext, value, secure, 600)
	}
}

// adoptOAuthNext takes that page back once the callback has proved the same
// attempt, and makes it the request's `next` for every later step: the code
// pages, MFA enrollment and the landing page read it from there. A `next` in
// the callback address itself is dropped.
func adoptOAuthNext(w http.ResponseWriter, r *http.Request, binding string) {
	r.ParseForm()
	r.Form.Del("next")
	c, err := requestFlowCookie(r, flowCookieOAuthNext)
	if err != nil || c.Value == "" {
		return
	}
	owner, escaped, _ := strings.Cut(c.Value, ".")
	if binding == "" || !SecureCompare(owner, hashToken(binding)) {
		return // another tab's attempt still needs it
	}
	clearFlowCookie(w, flowCookieOAuthNext)
	if next, err := url.QueryUnescape(escaped); err == nil && isSafeNext(next) {
		r.Form.Set("next", next)
	}
}
