//go:build !cli

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// runLocalSourceCheck is called only after flag preflight, before CLI startup.
// Parse the local form strictly so an environment selector can never route it
// to the hosted command or be mistaken for a directory.
func runLocalSourceCheck(args []string, out, errOut io.Writer) int {
	dir := ""
	asJSON := false
	for _, arg := range args {
		switch arg {
		case "--local":
		case "--json":
			asJSON = true
		default:
			if dir != "" || arg == "" || arg[0] == '-' {
				fmt.Fprintln(errOut, "Usage: benmore check --local [dir] [--json]")
				return 2
			}
			dir = arg
		}
	}
	if dir == "" {
		dir = "."
	}
	report, err := checkLocalSource(dir)
	if err != nil {
		fmt.Fprintln(errOut, "check --local:", err)
		return 1
	}
	if asJSON {
		if report.Findings == nil {
			report.Findings = []CheckFinding{}
		}
		err = json.NewEncoder(out).Encode(report)
	} else {
		_, err = fmt.Fprint(out, "Local source only. Deployment, runtime and database checks are excluded.\n"+checkTypesNote+"\n", FormatReport(report))
	}
	if err != nil {
		fmt.Fprintln(errOut, "check --local:", err)
		return 1
	}
	if !report.Clean() {
		return 1
	}
	return 0
}

func checkLocalSource(dir string) (CheckReport, error) {
	return checkLocalSourceExcept(dir, nil)
}

// Check what can ship. Local-only editor files, secrets and scratch directories
// must not enter the temporary copy or hold up the first deploy.
func firstDeploySourceError(dir string) error {
	rpt, err := checkLocalSourceExcept(dir, workspaceUploadExcluded)
	if err != nil {
		return err
	}
	if !rpt.Clean() {
		return fmt.Errorf("%s", strings.TrimSpace(FormatReport(rpt)))
	}
	return nil
}

func checkLocalSourceExcept(dir string, exclude func(string, bool) bool) (CheckReport, error) {
	var empty CheckReport
	root, err := filepath.Abs(dir)
	if err != nil {
		return empty, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return empty, err
	}
	if hostedAppInstanceDir(root) {
		return empty, fmt.Errorf("use a local source workspace instead of a hosted instance")
	}
	if !hasLocalAppSource(root) {
		return empty, errNoLocalAppSource
	}
	tmp, err := os.MkdirTemp("", "benmore-check-*")
	if err != nil {
		return empty, err
	}
	defer os.RemoveAll(tmp)
	resolved, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		return empty, err
	}
	if pathWithinDir(root, resolved) {
		return empty, fmt.Errorf("the temporary directory must be outside the app folder")
	}
	// env.yaml validation can resolve provider hostnames. Keep credentials,
	// local state and databases out of the check, even for a linked folder.
	if err := copyTestSourceExcept(root, resolved, false, exclude); err != nil {
		return empty, err
	}
	return checkWorkspaceSource(resolved), nil
}

// errNoLocalAppSource: a command that reads an app folder was given another.
var errNoLocalAppSource = errors.New("expected an app folder containing app.yaml, schema.prisma or schema.sql")

func hasLocalAppSource(dir string) bool {
	for _, name := range []string{"app.yaml", "schema.prisma", "schema.sql"} {
		if info, err := os.Lstat(filepath.Join(dir, name)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}
