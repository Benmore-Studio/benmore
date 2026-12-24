//go:build !cli

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// A page may fetch() an upload or a signed link, so the media CDN is in
// connect-src as well as img-src and media-src:
// `fetch(await bm.signedUrl(...))` works without a csp.connect_src entry.
// connect-src lists that one origin, never a wildcard.
func TestPageCSPConnectSrcAllowsMediaCDN(t *testing.T) {
	cfg := testMediaConfig(t)
	cfg.CDNDomain = "media.example.test"
	withPlatformMedia(t, cfg)

	rec := httptest.NewRecorder()
	applySecurityHeaders(rec, nil, false, &App{Dir: t.TempDir()})
	csp := rec.Header().Get("Content-Security-Policy")
	connect := ""
	for _, d := range strings.Split(csp, ";") {
		if d = strings.TrimSpace(d); strings.HasPrefix(d, "connect-src ") {
			connect = d
		}
	}
	if !strings.Contains(" "+connect+" ", " https://media.example.test ") {
		t.Fatalf("connect-src %q lacks the media CDN origin", connect)
	}
	for _, tok := range strings.Fields(connect) {
		if strings.Contains(tok, "*") || tok == "https:" {
			t.Fatalf("connect-src %q opened more than the media origin", connect)
		}
	}

	// A row keeps the URL it was stored with, so an earlier domain still
	// listed for this deployment loads too.
	cfg.LegacyCDNDomains = []string{"old-media.example.test"}
	for _, directive := range []string{"img_src", "media_src", "connect_src"} {
		got := " " + pageCSPDirectives(&App{Dir: t.TempDir()})[directive] + " "
		if !strings.Contains(got, " https://media.example.test ") || !strings.Contains(got, " https://old-media.example.test ") {
			t.Errorf("%s %q lacks a media domain", directive, got)
		}
	}

	// Without a media CDN (local-disk uploads are same-origin) nothing changes.
	withPlatformMedia(t, nil)
	if got := pageCSPDirectives(&App{Dir: t.TempDir()})["connect_src"]; strings.Contains(got, "media.example.test") {
		t.Fatalf("connect-src %q kept the media origin with no CDN configured", got)
	}
}
