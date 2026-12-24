//go:build !cli

package main

// `benmore check` findings about the csp: block.

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// cspSeparatorWarnings flags a source list that holds a directive or policy
// separator. The value is written into the header as it is, so what follows
// the separator is read as another directive. Strict scripts refuse it
// (strictScriptsProblem).
func cspSeparatorWarnings(doc map[string]any) []string {
	var out []string
	csp, _ := doc["csp"].(map[string]any)
	for _, key := range slices.Sorted(maps.Keys(csp)) {
		value := strings.TrimSpace(anyToString(csp[key]))
		if !knownCSPKeys[key] || !strings.ContainsAny(value, ";,\r\n") {
			continue
		}
		out = append(out, fmt.Sprintf("app.yaml: `csp.%s` holds a semicolon, a comma or a line break. It is one list of sources separated by spaces; a separator ends the directive and the rest is read as another one. Write each directive under its own key (workers go under `csp.worker_src`). This spelling is going to be refused.", key))
	}
	return out
}

// inlineScriptHashWarnings lists, for an app with csp.strict_scripts on or in
// report mode, each inline script of its static/ pages that the strict policy
// does not authorize, with the hash that would.
func inlineScriptHashWarnings(dir string) []CheckFinding {
	design := LoadAppConfigYAML(dir)
	if strictScriptsModeOf(design) == strictScriptsOff {
		return nil
	}
	app := &App{Dir: dir, Design: design}
	configured := design.CSP["script_src"]
	if configured == "" {
		configured = design.SEO["script_src"]
	}
	allowed := map[string]bool{}
	for _, source := range strings.Fields(strictScriptSources(app, configured)) {
		allowed[source] = true
	}
	var findings []CheckFinding
	eachStaticHTMLPage(dir, func(rel string, content []byte) {
		// The browser hashes what is served, so the URLs the runtime
		// versions are versioned here too.
		page := versionStaticAssets(stripLeadingFrontmatter(content), app)
		page = injectSDUIImport(versionBmInternal(injectBmImportmap(page)))
		for _, body := range inlineScripts(page) {
			hash := scriptHash(body)
			if allowed[hash] {
				continue
			}
			allowed[hash] = true // one finding per distinct script
			findings = append(findings, CheckFinding{Severity: "warning", Source: "security", File: rel,
				Message: fmt.Sprintf("%s: the inline script starting %q has no hash in csp.script_src, so csp.strict_scripts blocks it (in report mode the browser console names it). Move it to a file under static/, or add to csp.script_src: %q", rel, scriptStart(body), hash)})
		}
	})
	return findings
}

// scriptStart is the first code of a script body, short enough for a message.
func scriptStart(body string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(body), "\n")
	return shortText(strings.TrimSpace(line), 60)
}

func shortText(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "..."
	}
	return s
}

// inlineScripts returns the body of every script tag without src that a
// script policy applies to (a data block such as application/ld+json is not
// run, so it is left out).
func inlineScripts(page []byte) []string {
	var out []string
	z := html.NewTokenizer(bytes.NewReader(page))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken:
			tag := scanScriptTag(z)
			if !tag.script || tag.src || !tag.runs() || z.Next() != html.TextToken {
				continue
			}
			if body := string(z.Raw()); strings.TrimSpace(body) != "" {
				out = append(out, body)
			}
		}
	}
}

// eachStaticHTMLPage calls visit for every .html file under static/, by its
// path from the app directory. Links are not followed and a file over 2 MiB is
// skipped.
func eachStaticHTMLPage(dir string, visit func(rel string, content []byte)) {
	root := filepath.Join(dir, "static")
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && (d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.EqualFold(filepath.Ext(path), ".html") || isMetadataSidecar(d.Name()) {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 2<<20 {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		if content, err := readFileInRoot(dir, filepath.ToSlash(rel)); err == nil {
			visit(filepath.ToSlash(rel), content)
		}
		return nil
	})
}
