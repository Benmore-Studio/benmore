//go:build !cli

package main

// `benmore check` findings about pages that exist and that nobody reaches, or
// that lead a visitor to a refused form.

import (
	"path/filepath"
	"strings"
)

// staticPageWarnings reports, each once:
//   - a static/404.html that is not used;
//   - a generated sitemap with nothing in it;
//   - the starter sign-up form in an app that takes no password sign-up;
//   - a page below /platform/, an address the hosting platform answers.
func staticPageWarnings(dir string) []CheckFinding {
	design := LoadAppConfigYAML(dir)
	app := &App{Dir: dir, Design: design}
	exists := func(rel string) bool {
		_, err := readFileInRoot(dir, rel)
		return err == nil
	}
	var findings []CheckFinding
	warn := func(file, message string) {
		findings = append(findings, CheckFinding{Severity: "warning", Source: "pages", File: file, Message: message})
	}

	if exists("static/404.html") && !app.staticFallbackIs404() {
		warn("static/404.html", "static/404.html is not used: an address with no page answers static/index.html with status 200, for client routers. Set `static_fallback: \"404\"` in app.yaml to answer it with this page and status 404.")
	}

	pages, _, err := LoadPages(dir)
	if err == nil {
		listed := false
		for _, page := range pages {
			listed = listed || pagePubliclyListable(page)
			if strings.HasPrefix(page.Route, "/platform/") {
				warn(page.File, platformPathWarning(page.File, page.Route))
			}
		}
		if design != nil && design.SEO["url"] != "" && !listed && exists("static/index.html") && !exists("static/sitemap.xml") {
			site := strings.TrimRight(design.SEO["url"], "/")
			warn("static/index.html", "/sitemap.xml is empty: it lists server-rendered root pages only, and this app has none that is public. Add static/sitemap.xml with the addresses crawlers should find:\n"+
				`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`+"\n"+
				"  <url><loc>"+site+"/</loc></url>\n"+
				"</urlset>")
		}
	}

	if authFeatureDisabled(app, "signup") || oauthOnly(app) {
		if page, err := readFileInRoot(dir, "static/signup.html"); err == nil && strings.Contains(string(page), `data-testid="signup-form"`) {
			warn("static/signup.html", "static/signup.html still shows the starter sign-up form, and app.yaml closes password sign-up (`auth.signup: false` or `auth.oauth_only: true`), so the form is always refused. Delete the page or replace it with your own; do the same for links to it.")
		}
	}

	eachStaticHTMLPage(dir, func(rel string, _ []byte) {
		if page, ok := strings.CutPrefix(rel, "static/platform/"); ok {
			warn(rel, platformPathWarning(rel, "/platform/"+strings.TrimSuffix(page, filepath.Ext(page))))
		}
	})
	return findings
}

func platformPathWarning(file, route string) string {
	return file + " is not reachable at " + route + ": on a hosted app every address below /platform/ belongs to the hosting platform. Give the page another address."
}
