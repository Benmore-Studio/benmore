//go:build !cli

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// checkWorkspaceSource runs on the disposable workspace used by check --local,
// first deploy and test. Never read upload fixtures, credentials or test paths
// from verify.yaml here. Browser execution belongs to the linked dev app.
func checkWorkspaceSource(dir string) CheckReport {
	r := RunSourceCheck(dir, "")
	add := func(file string, err error) {
		f := CheckFinding{File: file, Source: "journey", Severity: "error", Message: err.Error()}
		f.Docs = checkFindingDocs(f)
		r.Findings = append(r.Findings, f)
		r.Errors++
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		add(".", err)
		return r
	}
	defer root.Close()
	if line := outdatedAgentGuideLine(root); line != "" {
		f := CheckFinding{File: "CLAUDE.md", Source: "agent_guide", Severity: "warning",
			Message: fmt.Sprintf("holds generated instructions that name commands and tools this version does not have (%q). Replace the generated text with a line `@AGENTS.md` and keep app instructions in AGENTS.md", line)}
		f.Docs = checkFindingDocs(f)
		r.Findings = append(r.Findings, f)
		r.Warnings++
	}
	var c VerifyContract
	data, err := readRegularInRoot(root, "verify.yaml", checkSourceMaxFileBytes)
	if err == nil {
		err = decodeVerifyYAML(data, &c)
	}
	if err != nil && !os.IsNotExist(err) {
		add("verify.yaml", err)
		return r
	}
	entries, err := fs.ReadDir(root.FS(), "tests/journeys")
	if err != nil && !os.IsNotExist(err) {
		add("tests/journeys", err)
		return r
	}
	seen := map[string]string{}
	for _, e := range entries {
		ext := path.Ext(e.Name())
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		file := path.Join("tests/journeys", e.Name())
		data, err := readRegularInRoot(root, filepath.FromSlash(file), checkSourceMaxFileBytes)
		var j VerifyJourney
		if err == nil {
			err = decodeVerifyYAML(data, &j)
		}
		if err != nil {
			add(file, err)
			continue
		}
		j.defaultName(e.Name())
		if prev := seen[j.Name]; prev != "" {
			add(file, fmt.Errorf("journey %q is also defined in %s", j.Name, prev))
		}
		seen[j.Name] = file
		if err := j.checkContract(c); err != nil {
			add(file, err)
		}
	}
	return r
}

// outdatedAgentGuideLines are lines the starters wrote into CLAUDE.md before it
// imported AGENTS.md. Each belongs to a generated guide that names commands and
// tools which are gone.
var outdatedAgentGuideLines = []string{
	"## Styling + componentization (READ FIRST - non-negotiable)",
	"## What the framework adds at serve time",
	"1. **Understand the backend.** Call the `api` MCP tool",
	"- benmore dev ",
	"- `benmore dev ",
}

// outdatedAgentGuideLine is the first such line in the app's CLAUDE.md, or "".
func outdatedAgentGuideLine(root *os.Root) string {
	data, err := readRegularInRoot(root, "CLAUDE.md", checkSourceMaxFileBytes)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		for _, old := range outdatedAgentGuideLines {
			if strings.HasPrefix(line, old) {
				return strings.TrimSpace(old)
			}
		}
	}
	return ""
}
