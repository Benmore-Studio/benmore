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
