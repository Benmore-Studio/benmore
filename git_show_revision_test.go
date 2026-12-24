//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gitShow takes a caller-supplied revision, which a read-only tool may pass
// through unchanged. It must be treated only as a revision, never as a git
// option.
func TestGitShowTreatsInputOnlyAsRevision(t *testing.T) {
	t.Parallel()
	requireGit(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.yaml"), []byte("name: show\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := gitEnsureRepo(dir, "Show App"); err != nil {
		t.Fatal(err)
	}

	out, err := gitShow(dir, "HEAD")
	if err != nil {
		t.Fatalf("gitShow(HEAD): %v", err)
	}
	if !strings.Contains(out, "app.yaml") {
		t.Fatalf("gitShow(HEAD) should include the committed file, got:\n%s", out)
	}
	commits, err := gitLog(dir, 1)
	if err != nil || len(commits) != 1 {
		t.Fatalf("gitLog: %v (%d commits)", err, len(commits))
	}
	if _, err := gitShow(dir, commits[0].SHA[:7]); err != nil {
		t.Fatalf("short sha must still resolve: %v", err)
	}

	for _, rev := range []string{"--stat", "-p", "--format=%H"} {
		if out, err := gitShow(dir, rev); err == nil {
			t.Fatalf("gitShow(%q) must be refused as a non-revision, got output:\n%s", rev, out)
		}
		if commits, err := gitLogFiltered(dir, 5, rev, ""); err == nil {
			t.Fatalf("gitLogFiltered must refuse %q as a non-revision, got %v", rev, commits)
		}
	}

	// A page of the log continues after the commit it names.
	if older, err := gitLogFiltered(dir, 5, commits[0].SHA, ""); err != nil || len(older) != 0 {
		t.Fatalf("before the first commit: %v, %v", older, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.yaml"), []byte("name: shown\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := gitAutoCommit(dir, "second"); err != nil {
		t.Fatal(err)
	}
	if older, err := gitLogFiltered(dir, 5, "HEAD", ""); err != nil || len(older) != 1 || older[0].SHA != commits[0].SHA {
		t.Fatalf("before HEAD: %v, %v", older, err)
	}
}
