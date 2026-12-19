//go:build !cli

package main

import (
	"strings"
	"testing"
)

// The offline service worker cache outlives the login session, so nothing
// rendered for a signed-in visitor may enter it: the next person on the
// device would see it after logout. The worker stores no page at all
// (TestOfflineServiceWorkerServesPrecachedOfflinePage runs it) and precaches
// without cookies; navigations fall back to the anonymous offline page.
func TestOfflineServiceWorkerOnlyCachesAnonymousResponses(t *testing.T) {
	t.Parallel()
	app := &App{Design: &DesignConfig{PWA: map[string]string{"offline": "true"}}, Pages: map[string]*Page{
		"/pricing":   {},
		"/dashboard": {Auth: "required"},
	}}
	sw := GenerateServiceWorker(app)
	for _, want := range []string{
		"credentials: 'omit'", "no-store", "private", "redirected", "Set-Cookie", "has('sig')", "OFFLINE_URL",
	} {
		if !strings.Contains(sw, want) {
			t.Fatalf("service worker lacks %q guard:\n%s", want, sw)
		}
	}
	if strings.Contains(sw, "if (response.ok) {") {
		t.Fatalf("service worker caches every ok response")
	}
	// The activate handler only deletes caches whose name differs, so the
	// generated worker's cache must not carry a name an earlier worker
	// used ("benmore-v1", "benmore-v2"): a browser drops what such a
	// worker stored only when the name changes.
	if strings.Contains(sw, "'benmore-v1'") || strings.Contains(sw, "'benmore-v2'") {
		t.Fatalf("cache name is one an earlier worker used: its cache would not be purged")
	}
	// A runtime response is stored only for static assets: a page route,
	// even a public one, may have been rendered for the signed-in visitor,
	// and /_internal/ also serves admin-only developer artifacts. No page
	// route is precached either.
	if strings.Contains(sw, "p.indexOf('/_internal/') === 0") || strings.Contains(sw, `"/pricing"`) || strings.Contains(sw, `"/dashboard"`) {
		t.Fatalf("worker caches page routes or every /_internal/ path:\n%s", sw)
	}
}
