//go:build !cli

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestStrictScriptsOnlyAuthorizesPublishedCode(t *testing.T) {
	const inline = "document.body.dataset.loaded='yes'"
	const other = "document.body.dataset.unlisted='yes'"
	hash := func(body string) string {
		h := sha256.Sum256([]byte(body))
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	doc := "csp:\n  strict_scripts: true\n  script_src: \"" + hash(inline) + "\"\n  connect_src: https://api.example.org\n"
	if msg := validateAppYAML(doc); msg != "" {
		t.Fatal(msg)
	}
	raw, _, err := parseAppConfigDocument([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	app := &App{Dir: t.TempDir(), Design: designFromAppYAML(raw), DevMode: true, I18n: &I18n{DefaultLang: "en", Translations: map[string]map[string]string{"en": {"example": "translated"}}}}
	t.Setenv("BENMORE_CF_ANALYTICS", "1")
	r := httptest.NewRequest("GET", "https://app.example.org/", nil)
	w := httptest.NewRecorder()
	applySecurityHeaders(w, r, true, app)
	csp := w.Header().Get("Content-Security-Policy")
	_, tail, found := strings.Cut(csp, "script-src ")
	scripts, _, _ := strings.Cut(tail, ";")
	if !found || !strings.HasPrefix(scripts, "'self' ") || !strings.Contains(csp, "https://api.example.org") || !strings.Contains(scripts, hash(inline)) {
		t.Fatal(csp)
	}
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "https:", hash(other), hash(inline + " ")} {
		if strings.Contains(scripts, bad) {
			t.Errorf("unexpected source %q", bad)
		}
	}
	page := []byte(`<!DOCTYPE html><html><head><script type="module" src="/static/app.js"></script></head><body><script>` + inline + `</script><script>` + other + `</script></body></html>`)
	serveHTMLBytes(w, r, app, page)
	if got := w.Header().Get("Content-Security-Policy"); got != csp {
		t.Fatal("render changed script allowlist")
	}
	re := regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)
	importMap := false
	for _, html := range []string{w.Body.String(), WrapLayout("<p>ok</p>", "Title", app, nil)} {
		for _, match := range re.FindAllStringSubmatch(html, -1) {
			body := match[2]
			if body == "" || body == other || strings.Contains(match[1], "application/ld+json") {
				continue
			}
			if strings.Contains(match[1], "importmap") {
				importMap = true
			}
			if !strings.Contains(scripts, hash(body)) {
				t.Errorf("missing hash for %.62q", body)
			}
		}
	}
	if !importMap {
		t.Fatal("expected a versioned module import map")
	}
	// A new dictionary cannot inherit the old generation's authorization.
	old := app.I18n.bootstrapHash("")
	app.I18n = &I18n{DefaultLang: "en", Translations: map[string]map[string]string{"en": {"example": "updated"}}}
	got := pageCSPDirectives(app)["script_src"]
	if old == "" || strings.Contains(got, old) || !strings.Contains(got, app.I18n.bootstrapHash("")) {
		t.Fatal("stale dictionary hash")
	}
}
func TestStrictScriptsValidation(t *testing.T) {
	for _, fragment := range []string{"strict_scripts: 'true'", "strict_scripts: 1", "strict_scripts: true, script_src: \"'unsafe-inline'\"", "strict_scripts: true, script_src: \"'sha256-nope'\"", "strict_scripts: true, script_src: 'https://cdn.example.org'", "strict_scripts: true, frame_src: 'https://cdn.example.org; script-src-elem *'"} {
		doc := fmt.Sprintf("csp: {%s}\n", fragment)
		if msg := validateAppYAML(doc); msg == "" {
			t.Errorf("accepted %s", fragment)
		}
		if _, _, err := parseAppConfigDocument([]byte(doc)); err == nil {
			t.Errorf("loaded %s", fragment)
		}
	}
	for _, doc := range []string{"csp: {strict_scripts: false}\n", "csp: {script_src: 'https://cdn.example.org'}\n"} {
		raw, _, err := parseAppConfigDocument([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		app := &App{Dir: t.TempDir(), Design: designFromAppYAML(raw)}
		if !strings.Contains(pageCSPDirectives(app)["script_src"], "'unsafe-inline'") {
			t.Fatal("changed default policy")
		}
	}
}
