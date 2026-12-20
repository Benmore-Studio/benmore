//go:build !cli

package main

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewStarterCatalogue(t *testing.T) {
	list := starterList()
	for _, s := range taskRecipes {
		t.Run(s.key, func(t *testing.T) {
			if strings.Count(list, "  "+s.key+" ") != 1 {
				t.Fatalf("missing or duplicate starter %s", s.key)
			}
			target := filepath.Join(t.TempDir(), "example")
			out, err := createStarter(target, s.key)
			if err != nil {
				t.Fatal(err)
			}
			for _, hint := range []string{"benmore check --local .", "benmore test . --app", "benmore docs tasks." + s.key, s.setup} {
				if !strings.Contains(out, hint) {
					t.Errorf("missing %q in %s", hint, out)
				}
			}
			if strings.Contains(out, "benmore serve") != (editionName == "framework") || strings.Contains(out, "benmore deploy . --env dev") != (editionName != "framework") {
				t.Error(out)
			}
			for _, rel := range []string{"AGENTS.md", "CLAUDE.md", ".gitignore", "src/bm.d.ts", "tsconfig.json"} {
				if data, err := os.ReadFile(filepath.Join(target, rel)); err != nil || len(data) == 0 {
					t.Errorf("missing %s", rel)
				}
			}
			for _, rel := range []string{"static", "mcp.yaml", ".benmore", "env.yaml", "data.db"} {
				if _, err := os.Stat(filepath.Join(target, rel)); !os.IsNotExist(err) {
					t.Errorf("unexpected %s", rel)
				}
			}
			// Compare the result against the checked-out source, not the embedded subset.
			fixture := os.DirFS(filepath.Join("testdata", s.fixture()))
			tests := 0
			err = fs.WalkDir(fixture, ".", func(name string, e fs.DirEntry, err error) error {
				if err != nil || e.IsDir() {
					return err
				}
				want, err := fs.ReadFile(fixture, name)
				if err != nil {
					return err
				}
				got, err := os.ReadFile(filepath.Join(target, name))
				if err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s missing or changed: %v", name, err)
				}
				if strings.HasPrefix(name, "tests/") {
					tests++
				}
				return nil
			})
			if err != nil || tests == 0 {
				t.Fatalf("starter has %d tests: %v", tests, err)
			}
		})
	}
}

func TestNewStarterUsageAndRefusals(t *testing.T) {
	for _, args := range [][]string{{"demo", "--starter=private_contacts"}, {"--starter", "private_contacts", "demo"}} {
		normalized, _, stop := cliPreflight("new", args, io.Discard, io.Discard)
		dir, key, err := newAppArgs(normalized)
		if stop || err != nil || dir != "demo" || key != "private_contacts" {
			t.Fatalf("%v: %q %q %v", args, dir, key, err)
		}
	}
	for _, args := range [][]string{{}, {"a", "b"}, {"demo", "--list"}, {"--starter", "notes"}, {"demo", "--starter"}, {"demo", "--starter", "notes", "--starter", "private_contacts"}} {
		if _, _, err := newAppArgs(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	root := t.TempDir()
	target := filepath.Join(root, "app")
	if _, err := createStarter(target, "../private_contacts"); err == nil || !strings.Contains(err.Error(), "--list") {
		t.Fatalf("bad key: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("bad starter created files")
	}
	if err := os.WriteFile(filepath.Join(root, "app.yaml"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := createStarter(root, "private_contacts"); err == nil {
		t.Error("overwrote an existing app")
	}
	if _, err := createStarter(root+"/missing/..", "notes"); err == nil {
		t.Error("unclean path skipped the nonempty directory check")
	}
	if data, err := os.ReadFile(filepath.Join(root, "app.yaml")); err != nil || string(data) != "keep" {
		t.Fatal("changed the existing file")
	}
}

func TestNewStarterLiteralShellPath(t *testing.T) {
	if got := scaffoldPath("/srv/a's $project"); got != "'/srv/a'\\''s $project'" {
		t.Error(got)
	}
}
