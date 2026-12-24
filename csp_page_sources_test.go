//go:build !cli

package main

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// cspPolicies returns the page policy and the report-only policy of an app
// with this app.yaml, as directive -> sources.
func cspPolicies(t *testing.T, dir, appYAML string) (policy, report map[string][]string) {
	t.Helper()
	raw, _, err := parseAppConfigDocument([]byte(appYAML))
	if err != nil {
		t.Fatalf("%s: %v", appYAML, err)
	}
	if msg := validateAppYAML(appYAML); msg != "" {
		t.Fatalf("%s: %s", appYAML, msg)
	}
	w := httptest.NewRecorder()
	applySecurityHeaders(w, nil, false, &App{Dir: dir, Design: designFromAppYAML(raw)})
	split := func(header string) map[string][]string {
		out := map[string][]string{}
		for _, directive := range strings.Split(header, ";") {
			if f := strings.Fields(directive); len(f) > 0 {
				out[f[0]] = f[1:]
			}
		}
		return out
	}
	return split(w.Header().Get("Content-Security-Policy")), split(w.Header().Get("Content-Security-Policy-Report-Only"))
}

func TestPagePolicySources(t *testing.T) {
	t.Setenv("BENMORE_CF_ANALYTICS", "")
	withPlatformMedia(t, nil)
	dir := t.TempDir()

	policy, report := cspPolicies(t, dir, "site_name: Orchard\n")
	if !slices.Equal(policy["img-src"][:3], []string{"'self'", "data:", "blob:"}) {
		t.Errorf("img-src %v", policy["img-src"])
	}
	if _, sent := policy["worker-src"]; sent || len(report) != 0 {
		t.Errorf("worker-src or a report-only policy sent unasked: %v %v", policy, report)
	}
	if pdf, _ := pdfPolicy(&App{Dir: dir}); strings.Contains(pdf, "blob:") {
		t.Errorf("the PDF policy admits blob: %s", pdf)
	}

	policy, _ = cspPolicies(t, dir, "csp: {media_src: \"https://video.example\", worker_src: \"blob:\"}\n")
	if !slices.Contains(policy["media-src"], "https://video.example") || !slices.Equal(policy["worker-src"], []string{"'self'", "blob:"}) {
		t.Errorf("declared media and worker sources: %v", policy)
	}
	app := &App{Dir: dir, Design: &DesignConfig{CSP: map[string]string{"media_src": "https://video.example", "worker_src": "https://worker.example"}}}
	if pdf, hosts := pdfPolicy(app); strings.Contains(pdf, "video.example") || strings.Contains(pdf, "worker.example") || len(hosts) != 0 && slices.ContainsFunc(hosts, func(h string) bool { return strings.HasSuffix(h, ".example") }) {
		t.Errorf("the PDF renderer may load a media or worker host: %s %v", pdf, hosts)
	}

	for _, bad := range []string{"https://worker.example", "*", "https:"} {
		if validateAppYAML("csp: {strict_scripts: true, worker_src: \""+bad+"\"}\n") == "" {
			t.Errorf("strict scripts accept workers from %s", bad)
		}
	}
	cspPolicies(t, dir, "csp: {strict_scripts: true, worker_src: \"blob:\"}\n")
}

// Report mode leaves the enforced policy alone and names what strict mode
// would change, no more.
func TestStrictScriptsReportMode(t *testing.T) {
	t.Setenv("BENMORE_CF_ANALYTICS", "")
	dir := t.TempDir()
	refreshCDNSources(dir) // else the background scan may finish between the two reads
	plain, _ := cspPolicies(t, dir, "csp: {strict_scripts: false}\n")
	policy, report := cspPolicies(t, dir, "csp: {strict_scripts: report}\n")
	if !slices.Equal(policy["script-src"], plain["script-src"]) || !slices.Contains(policy["script-src"], "'unsafe-inline'") {
		t.Errorf("report mode changed the enforced policy: %v", policy["script-src"])
	}
	if len(report) != 1 || slices.Contains(report["script-src"], "'unsafe-inline'") || !slices.Contains(report["script-src"], "'self'") {
		t.Errorf("report-only policy: %v", report)
	}
}

// A package host the app's source names serves the package's stylesheet and
// fonts too, but strict scripts take nothing from it.
func TestReferencedCDNServesStylesAndFonts(t *testing.T) {
	const cdn = "https://cdn.jsdelivr.net"
	dir := t.TempDir()
	writeCDNTestFile(t, dir, "static/index.html", `<link rel="stylesheet" href="`+cdn+`/npm/x/x.css">`)
	refreshCDNSources(dir)
	policy, _ := cspPolicies(t, dir, "site_name: Orchard\n")
	strict, _ := cspPolicies(t, dir, "csp: {strict_scripts: true}\n")
	for _, directive := range []string{"style-src", "font-src"} {
		if !slices.Contains(policy[directive], cdn) {
			t.Errorf("%s %v lacks the host the page names", directive, policy[directive])
		}
		if slices.Contains(strict[directive], cdn) {
			t.Errorf("strict %s %v admits a package host", directive, strict[directive])
		}
	}
}

func TestCSPSeparatorWarnings(t *testing.T) {
	for yaml, want := range map[string]int{
		"csp: {img_src: \"https://a.example https://b.example\"}\n":          0,
		"csp: {connect_src: \"https://a.example; worker-src blob:\"}\n":      1,
		"csp: {connect_src: \"https://a.example, https://b.example\"}\n":     1,
		"csp:\n  img_src: |\n    https://a.example\n    https://b.example\n": 1,
		"csp:\n  img_src: |\n    https://a.example\n":                        0,
	} {
		if msg := validateAppYAML(yaml); msg != "" {
			t.Errorf("%q refused: %s", yaml, msg)
		}
		got := 0
		for _, warning := range appYAMLUnreadWarnings(yaml) {
			if strings.Contains(warning, "semicolon") {
				got++
			}
		}
		if got != want {
			t.Errorf("%q: %d warnings, want %d", yaml, got, want)
		}
	}
}

func TestInlineScriptHashWarnings(t *testing.T) {
	const body = "document.title = 'Orchard'"
	page := `<!doctype html><head><script type="importmap">{"imports":{"bm":"/_internal/bm.js"}}</script><script type="application/ld+json">{}</script></head>` +
		`<script>` + body + `</script><script src="/static/a.js"></script><script type="module">import 'bm'</script>`
	check := func(csp string) []CheckFinding {
		return inlineScriptHashWarnings(writeApp(t, map[string]string{"app.yaml": csp, "static/index.html": page, "static/two.html": page}))
	}
	if got := check("site_name: Orchard\n"); len(got) != 0 {
		t.Errorf("warned without strict scripts: %+v", got)
	}
	for _, mode := range []string{"true", "report"} {
		got := check("csp: {strict_scripts: " + mode + "}\n")
		if len(got) != 2 || !strings.Contains(got[0].Message, scriptHash(body)) || got[0].File != "static/index.html" {
			t.Errorf("%s: %+v", mode, got)
		}
	}
	both := scriptHash(body) + " " + scriptHash("import 'bm'")
	if got := check("csp: {strict_scripts: true, script_src: \"" + both + "\"}\n"); len(got) != 0 {
		t.Errorf("warned about authorized scripts: %+v", got)
	}
}
