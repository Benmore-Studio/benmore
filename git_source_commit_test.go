//go:build !cli

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A commit holds the whole source tree, so its text names the files the
// write was not about, and the author's own line leads when there is one.
func TestSourceCommitText(t *testing.T) {
	many := make([]string, 25)
	for i := range many {
		many[i] = fmt.Sprintf("flows/f%02d.yaml", i)
	}
	write := sourceCommit{Action: "write_file: app.yaml", Paths: []string{"app.yaml"}}
	withMessage := write
	withMessage.Message = "Rename the site"
	batch := write
	batch.Batch = true
	batchWithMessage := withMessage
	batchWithMessage.Batch = true
	for name, c := range map[string]struct {
		commit sourceCommit
		staged []string
		want   string
	}{
		"only its own file":     {write, []string{"app.yaml"}, "write_file: app.yaml"},
		"one more file":         {write, []string{"app.yaml", "hooks.yaml"}, "write_file: app.yaml (+1 other file)\n\nAlso changed: hooks.yaml"},
		"more than are listed":  {write, append([]string{"app.yaml"}, many...), "write_file: app.yaml (+25 other files)\n\nAlso changed: " + strings.Join(many[:20], ", ") + " (+5)"},
		"whole tree":            {sourceCommit{Action: "promote: dev → prod"}, many, "promote: dev → prod"},
		"a message":             {withMessage, []string{"app.yaml"}, "Rename the site\n\nwrite_file: app.yaml"},
		"a message, more files": {withMessage, []string{"app.yaml", "hooks.yaml"}, "Rename the site\n\nwrite_file: app.yaml\nAlso changed: hooks.yaml"},
		"a batch":               {batch, []string{"app.yaml", "b.html", "c.html", "d.html"}, "4 files: app.yaml, b.html, c.html +1\n\nChanged: app.yaml, b.html, c.html, d.html"},
		"a batch, a message":    {batchWithMessage, []string{"app.yaml", "b.html"}, "Rename the site\n\n2 files: app.yaml, b.html\nChanged: app.yaml, b.html"},
		"a batch of one":        {batch, []string{"app.yaml"}, "write_file: app.yaml"},
		"a name with a newline": {write, []string{"app.yaml", "a\nb.html"}, "write_file: app.yaml (+1 other file)\n\nAlso changed: \"a\\nb.html\""},
	} {
		if got := c.commit.text(c.staged); got != c.want {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, c.want)
		}
	}
}

func TestSourceCommitMessageIsOneShortLine(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                    "",
		"  Fix the total \r\n\n on invoices ": "Fix the total on invoices",
		"bell\a and \x1b[31mcolour":           "bell and [31mcolour",
		"hidden\u202etxt\u2028line":           "hidden txt line",
		strings.Repeat("é", 300):              strings.Repeat("é", sourceCommitMessageMax),
	} {
		if got, refusal := sourceCommitMessage(map[string]any{"message": raw}); got != want || refusal != "" {
			t.Errorf("message %q: got %q, refusal %q", raw, got, refusal)
		}
	}
	key := "sk_" + "live_" + strings.Repeat("a1B2", 8)
	if got, refusal := sourceCommitMessage(map[string]any{"message": "use " + key}); got != "" || refusal == "" || strings.Contains(refusal, key) {
		t.Errorf("a message holding a credential: got %q, refusal %q", got, refusal)
	}
}

// Every write of a push but the last leaves its commit to the last one; a
// push that never gets there is still recorded.
func TestDeferredSourceCommitIsRecordedOnce(t *testing.T) {
	requireGit(t)
	wait := deferredCommitWait
	t.Cleanup(func() { deferredCommitWait = wait })
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	subjects := func() []string {
		t.Helper()
		commits, err := gitLog(dir, 20)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range commits {
			out = append(out, c.Message)
		}
		return out
	}
	write("app.yaml", "name: test")
	if err := gitEnsureRepo(dir, "Batch"); err != nil {
		t.Fatal(err)
	}

	write("a.html", "a")
	gitDeferCommit(dir, "Add the pages")
	write("b.html", "b")
	sha, err := gitCommitSource(dir, sourceCommit{Action: "write_file: b.html", Paths: []string{"b.html"}})
	if err != nil || sha == "" {
		t.Fatalf("commit %q, %v", sha, err)
	}
	if got := subjects(); len(got) != 2 || got[0] != "Add the pages" {
		t.Fatalf("history after a batch of two: %q", got)
	}
	if owedCommit(dir) != nil {
		t.Fatal("the batch is recorded and its commit is still owed")
	}
	// Nothing new: no commit and no SHA.
	if sha, err := gitCommitSource(dir, sourceCommit{Action: "write_file: b.html", Paths: []string{"b.html"}}); err != nil || sha != "" {
		t.Fatalf("a write that changed nothing: commit %q, %v", sha, err)
	}

	// The batch stops before its last write.
	deferredCommitWait = 20 * time.Millisecond
	write("c.html", "c")
	write("d.html", "d")
	gitDeferCommit(dir, "")
	for deadline := time.Now().Add(20 * time.Second); len(subjects()) < 3; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a batch without its last write was never recorded")
		}
	}
	if got := subjects(); got[0] != "2 files: c.html, d.html" {
		t.Fatalf("history after an unfinished batch: %q", got)
	}

	// A snapshot before a promote records what is owed under its own words.
	deferredCommitWait = time.Hour
	write("e.html", "e")
	gitDeferCommit(dir, "")
	if _, err := gitSnapshotHeadChecked(dir, "snapshot"); err != nil {
		t.Fatal(err)
	}
	if got := subjects(); got[0] != "snapshot" || owedCommit(dir) != nil {
		t.Fatalf("after a snapshot: %q, owed %v", got[0], owedCommit(dir))
	}
}
