//go:build !cli

package main

import (
	"net/http"
	"net/url"
	"strings"
)

// The tenant a page was loaded for.
//
// The current tenant lives on the session row, which every tab of a browser
// shares: POST /api/_switch_group in one tab, or an admin removing the person
// from the organization a tab shows, moves the next write of every open tab.
// A client that wants such a write refused instead of made in another tenant
// names the tenant it was loaded for in the X-Benmore-Tenant request header.
//
//	request                         session resolves to    answer
//	mutation, no header             any                    as without this file
//	mutation, header = tenant       that tenant            the route runs
//	mutation, header = tenant       another tenant, none   409 tenant_changed
//	read (GET, HEAD, OPTIONS)       any                    the header is ignored
//
// The comparison is part of session resolution (resolveRequestSession), so no
// mutation path can miss it: a session whose tenant is not the one the
// request names authenticates nothing on that request (getSession answers
// nil), and it is decided before a moved tenant is written back to the row, so
// a refused request never moves the session. tenantExpectationMiddleware turns
// the refusal into the 409 ahead of every route.

const tenantHeader = "X-Benmore-Tenant"

const tenantChangedMessage = "Your current organization has changed since this page was loaded, so nothing was saved. Reload the page and try again."

// requestExpectedTenant is the tenant a mutating request was built for, "" for
// a read and for a request that names none. A tenant key is any text and a
// header value is not, so the client percent-encodes it.
func requestExpectedTenant(r *http.Request) string {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return ""
	}
	sent := strings.TrimSpace(r.Header.Get(tenantHeader))
	if key, err := url.PathUnescape(sent); err == nil {
		return key
	}
	return sent
}

// requestTenantMoved reports whether r names a tenant other than the one s
// acts in. An app without groups: has no tenant to compare.
func requestTenantMoved(app *App, r *http.Request, s *Session) bool {
	if app.Group == nil || app.Group.Key == "" {
		return false
	}
	expected := requestExpectedTenant(r)
	return expected != "" && expected != s.EffectiveGroupID()
}

// tenantExpectationMiddleware answers a mutation built for another tenant with
// 409 tenant_changed and the tenant the session is in (null for none), before
// any route reads the request.
func tenantExpectationMiddleware(next http.Handler, app *App) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requestExpectedTenant(r) == "" {
			next.ServeHTTP(w, r)
			return
		}
		moved := requestCredentialSession(app, r)
		if moved == nil || !moved.tenantMoved {
			next.ServeHTTP(w, r)
			return
		}
		var current any
		if moved.EffectiveHasGroup() {
			current = moved.EffectiveGroupID()
		}
		w.Header().Set("Cache-Control", "no-store")
		httpJSON(w, http.StatusConflict, withRefusalDocs(map[string]any{
			"error": "tenant_changed", "code": "tenant_changed", "message": tenantChangedMessage, "group_id": current,
		}, "tenant_changed"))
	})
}
