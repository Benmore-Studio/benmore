//go:build !cli

package main

import (
	"net/http"
	"testing"
)

// restoreRouteIntersectsByMux is restoreRouteIntersects without the segment
// shortcut: the answer the shortcut must reproduce.
func restoreRouteIntersectsByMux(path, targetPath string) (intersects bool) {
	defer func() { _ = recover() }()
	custom, target := http.NewServeMux(), http.NewServeMux()
	custom.HandleFunc("POST "+path, http.NotFound)
	target.HandleFunc("POST "+targetPath, http.NotFound)
	for _, probe := range []string{appMCPRouteProbe(path, targetPath), appMCPRouteProbe(targetPath, path), appMCPRouteProbe(targetPath, targetPath)} {
		escaped, err := appMCPProbeURL(probe)
		if err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, escaped, nil)
		if err != nil {
			continue
		}
		_, a := custom.Handler(req)
		_, b := target.Handler(req)
		if a != "" && b != "" {
			return true
		}
	}
	return false
}

// The segment shortcut in restoreRouteIntersects decides only what the mux
// comparison would decide the same way.
func TestRestoreRouteShortcutMatchesMux(t *testing.T) {
	patterns := []string{
		"/api/contacts/{id}/restore",
		"/api/contacts/{id}/archive",
		"/api/{table}/{id}/restore",
		"/api/contacts/restore",
		"/api/contacts/{id}",
		"/api/contacts/{id}/restore/now",
		"/api/{a}/{b}/{c}",
		"/api/{a}/{b}",
		"/api/contacts/",
		"/api/contacts/{rest...}",
		"/api/contacts/{id}/{$}",
		"/api/contacts//restore",
		"/api/contacts/./restore",
		"/api/contacts/%7Bid%7D/restore",
		"/api/con{x}/{id}/restore",
		"/api/contacts/{id/restore",
		"/",
		"/{x}",
		"api/contacts/{id}/restore",
	}
	for _, a := range patterns {
		for _, b := range patterns {
			if got, want := restoreRouteIntersects(a, b), restoreRouteIntersectsByMux(a, b); got != want {
				t.Errorf("restoreRouteIntersects(%q, %q) = %v, mux says %v", a, b, got, want)
			}
		}
	}
}
