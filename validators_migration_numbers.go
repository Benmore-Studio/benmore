//go:build !cli

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// migrationNumberWarnings reports migrations/ files that share a number, when
// the app wrote at least one of them: both run, in name order, which is
// seldom the order the author of the second file had in mind. After a write
// only the written file's number is judged. A warning: both are applied, and
// a file that has run must keep its name.
func migrationNumberWarnings(dir, writtenPath string) []CheckFinding {
	written := ""
	if writtenPath != "" {
		sub, base := filepath.Split(filepath.ToSlash(appRelativeFile(dir, writtenPath)))
		if sub != "migrations/" {
			return nil
		}
		written = base
	}
	entries, err := os.ReadDir(filepath.Join(dir, "migrations"))
	if err != nil {
		return nil
	}
	byNumber := map[int][]string{}
	for _, e := range entries {
		name := e.Name()
		m := migrationNumberRe.FindStringSubmatch(name)
		if m == nil || e.IsDir() || !strings.HasSuffix(name, ".sql") || strings.HasSuffix(name, ".failed.sql") {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil {
			byNumber[n] = append(byNumber[n], name)
		}
	}
	var findings []CheckFinding
	for _, names := range byNumber {
		if len(names) < 2 || written != "" && !slices.Contains(names, written) {
			continue
		}
		last := written // the file to blame: the one written, else the app's last
		for _, name := range names {
			if written == "" && !generatedPrismaMigration(name, string(readAppFileOrNil(dir, "migrations/"+name))) {
				last = name
			}
		}
		if last == "" {
			continue
		}
		others := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return name == last })
		findings = append(findings, CheckFinding{Severity: "warning", Source: "migrations", File: "migrations/" + last, Message: fmt.Sprintf(
			"migrations/%s has the same number as %s. Both run, in name order: %s. The next free number is %04d. Rename the file only if no database has run it yet: a migration is recorded by its file name, and a renamed one runs again.",
			last, strings.Join(others, ", "), strings.Join(names, ", "), nextMigrationNumber(filepath.Join(dir, "migrations")))})
	}
	slices.SortFunc(findings, func(a, b CheckFinding) int { return strings.Compare(a.File, b.File) })
	return findings
}
