//go:build !cli

package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// testLegacyMediaHost is an earlier CDN domain of the test deployment, fed
// through the operator's key (platformMediaLegacyCDNDomainsEnv) as a
// deployment would feed its own.
const testLegacyMediaHost = "legacy-media.example.test"

// Apps that stored URLs before the media CDN domain moved hold the legacy host
// (PlatformMediaConfig.LegacyCDNDomains). It resolves to the same key under
// the current domain, still tenant-clamped, so /api/_signed_url signs it
// instead of answering 400 "invalid upload path" from the local-disk branch.
func TestSignedURLAcceptsLegacyMediaHost(t *testing.T) {
	t.Setenv("BENMORE_BIND_LOOPBACK", "1")
	app, mux, cleanup := signedURLApp(t)
	defer cleanup()
	cfg := testMediaConfig(t)
	cfg.CDNDomain = "media.example-usercontent.test"
	cfg.LegacyCDNDomains = parseLegacyMediaHosts(testLegacyMediaHost, cfg.CDNDomain)
	withPlatformMedia(t, cfg)
	tok := createCrudScopeSession(t, app, "owner-a@example.com", "user", "", "")
	prefix := appMediaPrefix(app)
	legacy := "https://" + testLegacyMediaHost + "/private/" + prefix + "/uploads/private/talk.pdf"
	current := "https://" + cfg.CDNDomain + "/private/" + prefix + "/uploads/private/talk.pdf"
	mustExec(t, app.DB, "UPDATE docs SET file_url = '"+legacy+"' WHERE id = 1")

	if got, private, ok := cdnURLForServe(app, legacy+"?stale=1", cfg); !ok || !private || got != current {
		t.Fatalf("legacy URL resolves to %q private=%v ok=%v, want %q", got, private, ok, current)
	}
	if privateUploadKey(app, legacy) != "private/talk.pdf" {
		t.Fatalf("ownership key = %q", privateUploadKey(app, legacy))
	}

	// The row stores one spelling; either spelling of the same file is vouched.
	for _, ask := range []string{legacy, current} {
		broker := startFakeMediaBroker(t, map[string]any{"url": current + "?Signature=x", "key": "k"})
		rec := crudScopeRequest(t, mux, http.MethodGet, "/api/_signed_url?path="+url.QueryEscape(ask)+"&record_table=docs&record_id=1", tok, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), current) {
			t.Fatalf("ask %s: status %d body %s", ask, rec.Code, rec.Body.String())
		}
		reqs := broker.requests()
		if len(reqs) != 1 || reqs[0]["path"] != "private/"+prefix+"/uploads/private/talk.pdf" {
			t.Fatalf("ask %s: signer asked %v", ask, reqs)
		}
	}

	// Tenant clamp and the record check still hold on the alias.
	other := "https://" + testLegacyMediaHost + "/private/other-app/uploads/private/talk.pdf"
	otherRow := "https://" + testLegacyMediaHost + "/private/" + prefix + "/uploads/private/other.pdf"
	for name, ask := range map[string]string{"another app's key": other, "a file the row does not hold": otherRow} {
		rec := crudScopeRequest(t, mux, http.MethodGet, "/api/_signed_url?path="+url.QueryEscape(ask)+"&record_table=docs&record_id=1", tok, nil)
		if rec.Code == http.StatusOK {
			t.Errorf("%s was signed: %s", name, rec.Body.String())
		}
	}
}

// The legacy hosts are the operator's configuration, read beside the CDN
// domain. The framework has none of its own: with the key unset no host is
// an alias, and an entry that is more than a host name aliases nothing.
func TestLegacyMediaHostsComeFromTheEnvironment(t *testing.T) {
	t.Setenv("BENMORE_BIND_LOOPBACK", "1")
	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	t.Setenv("BENMORE_PLATFORM_MEDIA_BUCKET", "media-bucket")
	t.Setenv("BENMORE_PLATFORM_MEDIA_CDN_DOMAIN", "media.example-usercontent.test")
	prefix := appMediaPrefix(app)
	tail := "/private/" + prefix + "/uploads/private/talk.pdf"
	current := "https://media.example-usercontent.test" + tail

	t.Setenv(platformMediaLegacyCDNDomainsEnv, "")
	cfg := loadPlatformMediaConfig()
	if cfg == nil {
		t.Fatal("fixture: media not configured")
	}
	if len(cfg.LegacyCDNDomains) != 0 {
		t.Fatalf("with the key unset the legacy hosts are %v", cfg.LegacyCDNDomains)
	}
	for _, host := range []string{testLegacyMediaHost, "old-media.example.test"} {
		if got, _, ok := cdnURLForServe(app, "https://"+host+tail, cfg); ok {
			t.Errorf("with the key unset, a URL on %s resolved to %q", host, got)
		}
	}
	if got, _, ok := cdnURLForServe(app, current, cfg); !ok || got != current {
		t.Fatalf("the current host: %q ok=%v", got, ok)
	}

	// Two hosts, in the spellings an operator may write them; the current
	// domain is never its own alias.
	t.Setenv(platformMediaLegacyCDNDomainsEnv, testLegacyMediaHost+", https://old-media.example.test/ media.example-usercontent.test")
	cfg = loadPlatformMediaConfig()
	if len(cfg.LegacyCDNDomains) != 2 || cfg.LegacyCDNDomains[0] != testLegacyMediaHost || cfg.LegacyCDNDomains[1] != "old-media.example.test" {
		t.Fatalf("legacy hosts = %v", cfg.LegacyCDNDomains)
	}
	for _, host := range cfg.LegacyCDNDomains {
		if got, private, ok := cdnURLForServe(app, "https://"+host+tail, cfg); !ok || !private || got != current {
			t.Errorf("a URL on the configured host %s resolved to %q private=%v ok=%v, want %q", host, got, private, ok, current)
		}
	}
	if got, _, ok := cdnURLForServe(app, "https://other.example.test"+tail, cfg); ok {
		t.Errorf("a host that is not configured resolved to %q", got)
	}

	// Entries that are not a bare host name alias nothing.
	for _, bad := range []string{
		"legacy.example.test:8443", "legacy.example.test/private", "user@legacy.example.test", "*.example.test",
		"http://legacy.example.test", "legacy.example.test?x=1", "legacy..example.test", ".example.test", "legacy.example.test.", "-legacy.example.test",
	} {
		if hosts := parseLegacyMediaHosts(bad, "media.example-usercontent.test"); len(hosts) != 0 {
			t.Errorf("entry %q was accepted as %v", bad, hosts)
		}
	}
}

// Only the exact prefix https://<legacy host>/ is an alias, and the tenant
// clamp runs on the rewritten key: every other spelling of the host, another
// app's prefix and every traversal are refused, and whatever is accepted
// names the current host and this app's prefix.
func TestLegacyMediaHostAliasIsExact(t *testing.T) {
	t.Setenv("BENMORE_BIND_LOOPBACK", "1")
	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	cfg := testMediaConfig(t)
	cfg.CDNDomain = "media.example-usercontent.test"
	cfg.LegacyCDNDomains = parseLegacyMediaHosts(testLegacyMediaHost, cfg.CDNDomain)
	withPlatformMedia(t, cfg)
	prefix := appMediaPrefix(app)
	legacy := testLegacyMediaHost
	cur := "https://" + cfg.CDNDomain + "/"
	tail := "/uploads/private/talk.pdf"

	accepted := map[string]string{
		"https://" + legacy + "/private/" + prefix + tail:              cur + "private/" + prefix + tail,
		"https://" + legacy + "/public/" + prefix + "/uploads/a.png":   cur + "public/" + prefix + "/uploads/a.png",
		"https://" + legacy + "/private/" + prefix + tail + "?x=1&y#z": cur + "private/" + prefix + tail,
	}
	for raw, want := range accepted {
		got, _, ok := cdnURLForServe(app, raw, cfg)
		if !ok || got != want {
			t.Errorf("%s -> %q ok=%v, want %q", raw, got, ok, want)
		}
	}
	refused := []string{
		"HTTPS://" + legacy + "/private/" + prefix + tail,
		"https://" + strings.ToUpper(legacy) + "/private/" + prefix + tail,
		"https://" + legacy + "./private/" + prefix + tail,
		"https://" + legacy + ":443/private/" + prefix + tail,
		"https://user@" + legacy + "/private/" + prefix + tail,
		"https://" + legacy + "@evil.example/private/" + prefix + tail,
		"https://" + legacy + ".evil.example/private/" + prefix + tail,
		"https://evil-" + legacy + "/private/" + prefix + tail,
		"http://" + legacy + "/private/" + prefix + tail,
		"//" + legacy + "/private/" + prefix + tail,
		"https://" + legacy + "/private/other-app" + tail,
		"https://" + legacy + "/private/" + prefix + "/../other-app" + tail,
		"https://" + legacy + "/private/" + prefix + "/%2e%2e/other-app" + tail,
		"https://" + legacy + "/private/" + prefix + "/..%2fother-app" + tail,
		"https://" + legacy + "//private/" + prefix + tail,
		"https://" + legacy + "/" + cur + "private/other-app" + tail,
		"https://" + legacy + "/private/" + prefix + "\\..\\other-app" + tail,
		"https://" + legacy + "/internal/" + prefix + tail,
		"https://" + legacy + "/private/" + prefix + "/",
		"https://" + legacy + "/",
	}
	for _, raw := range refused {
		if got, _, ok := cdnURLForServe(app, raw, cfg); ok {
			t.Errorf("%s was accepted as %q", raw, got)
		}
	}
	for _, raw := range append(refused, "https://"+legacy+"/private/"+prefix+tail) {
		if got, _, ok := cdnURLForServe(app, raw, cfg); ok {
			if !strings.HasPrefix(got, cur+"private/"+prefix+"/") && !strings.HasPrefix(got, cur+"public/"+prefix+"/") {
				t.Errorf("accepted URL %q leaves the app's prefix on the current host", got)
			}
		}
	}
}
