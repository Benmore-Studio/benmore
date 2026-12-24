//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The CLI sends a root .gitignore in the form the platform keeps
// (protectedGitignore), so both must produce the same bytes for every shape
// of file, and a file in that form must be left alone by both.
func TestProtectedGitignoreIsTheFormHistoryProtectionKeeps(t *testing.T) {
	for name, content := range map[string]string{
		"no file content":         "",
		"own rules only":          "notes/\n*.draft.md\n",
		"no trailing newline":     "notes/",
		"rules after the block":   "notes/\n" + gitignoreContents + "tmp/\n!env.yaml\n",
		"the block and nothing":   gitignoreContents,
		"own rules then block":    "notes/\n\n" + gitignoreContents,
		"block twice, rule after": gitignoreContents + "a/\n" + gitignoreContents + "b/\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, changed := protectedGitignore([]byte(content))
			if changed == strings.HasSuffix(content, gitignoreContents) {
				t.Fatalf("changed = %v for a file whose last block is the mandatory rules: %v", changed, !changed)
			}
			if !strings.HasSuffix(string(got), gitignoreContents) {
				t.Fatalf("the mandatory rules are not the last block:\n%s", got)
			}
			if !changed && string(got) != content {
				t.Fatalf("a file already in the kept form was rewritten:\n%s", got)
			}
			if changed && strings.Count(string(got), gitignoreContents) != 1 {
				t.Fatalf("want the block once, at the end:\n%s", got)
			}
			for _, own := range []string{"notes/", "*.draft.md", "tmp/", "!env.yaml", "a/", "b/"} {
				if strings.Contains(content, own) && !strings.Contains(strings.TrimSuffix(string(got), gitignoreContents), own) {
					t.Fatalf("own rule %q was lost or moved below the mandatory rules:\n%s", own, got)
				}
			}
			if again, changedAgain := protectedGitignore(got); changedAgain || string(again) != string(got) {
				t.Fatalf("the kept form is not stable:\n%s", again)
			}

			// What the platform leaves on disk after a write is the same bytes.
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := gitProtectHistory(dir); err != nil {
				t.Fatal(err)
			}
			onServer, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
			if err != nil {
				t.Fatal(err)
			}
			if string(onServer) != string(got) {
				t.Fatalf("the server keeps other bytes than the CLI sends:\nserver:\n%s\nCLI:\n%s", onServer, got)
			}
		})
	}
}

// A file without the block gets the block appended after one blank line.
// That form is fixed, so a workspace and a server of different versions
// agree.
func TestProtectedGitignoreAppendsAsBefore(t *testing.T) {
	got, changed := protectedGitignore([]byte("notes/\n"))
	if want := "notes/\n\n" + gitignoreContents; !changed || string(got) != want {
		t.Fatalf("got (changed %v):\n%s\nwant:\n%s", changed, got, want)
	}
}

// The block is known by its rules: a copy whose comments read differently
// (another release worded them so) is left alone when it is last, and removed
// like any other copy when rules follow it.
func TestProtectedGitignoreKnowsTheBlockByItsRules(t *testing.T) {
	reworded := strings.Replace(gitignoreContents, "# Secrets - never commit\n", "# Secrets: keep these out\n\n", 1)
	reworded = strings.Replace(reworded, gitignoreBlockOpen, gitignoreBlockOpening+" when it set up git.", 1)
	reworded = strings.TrimSuffix(reworded, gitignoreBlockClose+"\n")
	if strings.Contains(reworded, gitignoreBlockOpen) || strings.Contains(reworded, gitignoreBlockClose) {
		t.Fatal("the fixture does not differ from the block")
	}
	last := "notes/\n\n" + reworded + "# trailing remark\n"
	if got, changed := protectedGitignore([]byte(last)); changed || string(got) != last {
		t.Fatalf("a file whose last rules are the block's was rewritten:\n%s", got)
	}
	for name, content := range map[string]string{
		"rules after it":     "notes/\n\n" + reworded + "tmp/\n",
		"two copies, a rule": "notes/\n\n" + reworded + gitignoreContents + "tmp/\n",
		"two copies":         "notes/\n\ntmp/\n\n" + reworded + "\n" + gitignoreContents,
	} {
		got, changed := protectedGitignore([]byte(content))
		if want := "notes/\n\ntmp/\n\n" + gitignoreContents; !changed || string(got) != want {
			t.Errorf("%s: got (changed %v)\n%s\nwant\n%s", name, changed, got, want)
		}
	}
	// One rule short is not the block: every rule must hold.
	short := strings.Replace(gitignoreContents, "env.yaml\n", "", 1)
	if got, changed := protectedGitignore([]byte(short)); !changed || !strings.HasSuffix(string(got), gitignoreContents) {
		t.Fatalf("a block without env.yaml was taken for the mandatory rules:\n%s", got)
	}
}

// Between its first and last line the block is the framework's whatever its
// rules and comments are, except for a rule the author wrote there.
func TestProtectedGitignoreKnowsAMarkedBlockByItsEnds(t *testing.T) {
	marked := func(body string) string { return gitignoreBlockOpen + "\n" + body + gitignoreBlockClose + "\n" }
	for name, tc := range map[string]struct{ content, want string }{
		"fewer rules":          {"a/\n\n" + marked("data.db\n") + "b/\n", "a/\n\nb/\n\n" + gitignoreContents},
		"other comments":       {"a/\n\n" + marked("# worded otherwise\n\ndata.db\nenv.yaml\n"), "a/\n\n" + gitignoreContents},
		"the author's rule":    {"a/\n\n" + marked("data.db\n\n# my drafts\ndrafts/\nenv.yaml\n"), "a/\n\n# my drafts\ndrafts/\n\n" + gitignoreContents},
		"no last line":         {"a/\n" + gitignoreBlockOpen + "\nb/\n", "a/\n" + gitignoreBlockOpen + "\nb/\n\n" + gitignoreContents},
		"only a former marked": {marked("data.db\n"), "\n" + gitignoreContents},
	} {
		if got, changed := protectedGitignore([]byte(tc.content)); !changed || string(got) != tc.want {
			t.Errorf("%s (changed %v): got\n%s\nwant\n%s", name, changed, got, tc.want)
		}
	}
}
