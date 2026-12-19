//go:build !cli

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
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
