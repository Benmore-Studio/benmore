package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestFSFoldNameWritesFoldedSpellingsAsASCII(t *testing.T) {
	t.Parallel()
	for spelled, want := range map[string]string{
		"env.yaml":                     "env.yaml",
		"ENV.YAML":                     "env.yaml",
		"\u017fecrets.yaml":            "secrets.yaml", // U+017F long s
		"\u017fECRETS.YAML":            "secrets.yaml",
		"upload\u017f/private/a.pdf":   "uploads/private/a.pdf",
		"other.\u017fqlite":            "other.sqlite",
		"tls/server.\u212aey":          "tls/server.key", // Kelvin sign
		".g\u0131t/config":             ".git/config",    // dotless i: upper case I
		".G\u0130T/config":             ".git/config",    // dotted capital I: lower case i
		".re\ufb06ore-123/x":           ".restore-123/x", // st ligature
		".re\ufb05ore-123/x":           ".restore-123/x", // long s t ligature
		"cla\u00df":                    "class",          // sharp s
		"CLA\u1e9e":                    "class",          // capital sharp s
		"\ufb00\ufb01\ufb02":           "fffifl",
		"\ufb03\ufb04":                 "ffiffl",
		"a\u037eb\u1fefc":              "a;b`c", // canonical forms of ; and `
		".mcp.j\u200cson":              ".mcp.json",
		"env\ufeff.yaml":               "env.yaml",
		"Stra\u00dfe/r\u00e9sum\u00e9": "strasse/r\u00e9sum\u00e9",
		"R\u00c9SUM\u00c9":             "r\u00e9sum\u00e9",
		`a\B/C`:                        `a\b/c`, // separators are the caller's business
		"":                             "",
	} {
		if got := fsFoldName(spelled); got != want {
			t.Errorf("fsFoldName(%q) = %q, want %q", spelled, got, want)
		}
	}
	// A decomposed or otherwise marked spelling is not the ASCII name: the
	// combining mark stays, so it compares as a different name.
	for _, spelled := range []string{"env.yaml\u0301", "e\u0301nv.yaml", "secrets\u0327.yaml", "\uff45\uff4e\uff56.yaml"} {
		if got := fsFoldName(spelled); got == "env.yaml" || got == "secrets.yaml" {
			t.Errorf("fsFoldName(%q) = %q: a marked or full-width spelling became the ASCII name", spelled, got)
		}
	}
}

// Every code point whose case mapping reaches an ASCII letter in any
// direction folds to that letter, whatever Unicode version the toolchain
// carries.
func TestFSFoldNameCoversEveryCaseMappingToASCII(t *testing.T) {
	t.Parallel()
	found := map[rune]rune{}
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		var reach rune
		f := r
		for range 8 {
			if f = unicode.SimpleFold(f); f == r || f < utf8.RuneSelf {
				break
			}
		}
		if f < utf8.RuneSelf {
			reach = f
		}
		if u := unicode.ToUpper(r); u < utf8.RuneSelf {
			reach = u
		}
		if l := unicode.ToLower(r); l < utf8.RuneSelf {
			reach = l
		}
		// Folding any code point ends (a path is a caller's text).
		_ = fsFoldName(string(r))
		if reach == 0 {
			continue
		}
		found[r] = unicode.ToLower(reach)
		if got := fsFoldName(string(r)); got != string(unicode.ToLower(reach)) {
			t.Errorf("U+%04X maps to %q by case but fsFoldName gives %q", r, reach, got)
		}
	}
	for r, want := range map[rune]rune{0x017f: 's', 0x212a: 'k', 0x0131: 'i', 0x0130: 'i'} {
		if found[r] != want {
			t.Errorf("U+%04X: the toolchain's case tables give %q, want %q", r, found[r], want)
		}
	}
	t.Logf("%d code points case-map to an ASCII letter: %v", len(found), found)
}

// fsFoldSpellings returns name and every way to write it with the code
// points fsFoldName knows, one substitution at a time and all at once.
func fsFoldSpellings(name string) []string {
	substitutes := []struct{ ascii, other string }{
		{"s", "\u017f"}, {"k", "\u212a"}, {"i", "\u0131"}, {"i", "\u0130"},
		{"ss", "\u00df"}, {"ss", "\u1e9e"}, {"st", "\ufb06"}, {"st", "\ufb05"},
		{"ff", "\ufb00"}, {"fi", "\ufb01"}, {"fl", "\ufb02"}, {"ffi", "\ufb03"}, {"ffl", "\ufb04"},
		{";", "\u037e"}, {"`", "\u1fef"},
	}
	out := []string{name, strings.ToUpper(name)}
	all := name
	for _, s := range substitutes {
		if !strings.Contains(name, s.ascii) {
			continue
		}
		out = append(out, strings.Replace(name, s.ascii, s.other, 1), strings.ReplaceAll(name, s.ascii, s.other),
			strings.ToUpper(strings.Replace(name, s.ascii, s.other, 1)))
		all = strings.ReplaceAll(all, s.ascii, s.other)
	}
	return append(out, all)
}

// The invariant the protected-name checks rest on: whatever spelling this
// file system resolves to an ASCII-named file, fsFoldName writes as that
// name. On a file system that compares names exactly only the names
// themselves resolve, and the test still proves those.
func TestFSFoldNameMatchesTheFileSystem(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{
		"env.yaml", "secrets.yaml", ".env", ".env.local", "data.db", "data.db-wal", "other.sqlite", "server.key", "server.pem",
		".git", ".gitmodules", ".benmore", "uploads", ".restore-123", ".pitr-123", ".refresh-1a",
		".mcp.json", ".vscode", ".claude", ".devcontainer.json", "mise.toml", ".aider.conf.yml", "crush.json",
		"ss", "st", "fi", "fl", "ff", "ffi", "ffl", "k", "s", "i", "a;b", "a`b",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	resolves := func(spelled, name string) bool {
		a, errA := os.Lstat(filepath.Join(dir, spelled))
		b, errB := os.Lstat(filepath.Join(dir, name))
		return errA == nil && errB == nil && os.SameFile(a, b)
	}
	folding := resolves("ENV.YAML", "env.yaml")
	aliases := 0
	check := func(spelled string) {
		for _, name := range names {
			if spelled == name || !resolves(spelled, name) {
				continue
			}
			aliases++
			if got := fsFoldName(spelled); got != name {
				t.Errorf("this file system opens %q for %q (%U), but fsFoldName gives %q", name, spelled, []rune(spelled), got)
			}
		}
	}
	for _, name := range names {
		for _, spelled := range fsFoldSpellings(name) {
			check(spelled)
		}
		// Spellings Unicode normalisation or an ignored code point could
		// make equal: none may resolve to the ASCII name unless it folds to it.
		for _, spelled := range []string{
			name + "\u0301", "\u0301" + name, strings.Replace(name, ".", ".\u0301", 1), strings.Replace(name, "e", "e\u0301", 1),
			strings.Replace(name, "e", "\u00e9", 1), strings.Replace(name, "a", "\uff41", 1), strings.Replace(name, ".", "\uff0e", 1),
			strings.Replace(name, "a", "a\u200c", 1), strings.Replace(name, "a", "a\u200d", 1), strings.Replace(name, "a", "a\ufeff", 1),
			strings.Replace(name, "a", "a\u00ad", 1), strings.Replace(name, "a", "a\u034f", 1), strings.Replace(name, "a", "a\ufe0f", 1),
			strings.Replace(name, "s", "s\u0307", 1), strings.Replace(name, "i", "i\u0307", 1), strings.Replace(name, "k", "\u1e33", 1),
		} {
			check(spelled)
		}
	}
	// Every code point as a one-letter name: the only ones that open an
	// ASCII-named file are ones fsFoldName folds. About a million lookups.
	if folding && !testing.Short() {
		for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
			if r >= 0xd800 && r <= 0xdfff {
				continue
			}
			if _, err := os.Lstat(filepath.Join(dir, string(r))); err == nil {
				check(string(r))
			}
		}
	}
	t.Logf("this file system folds case: %v; %d other spellings resolved to a listed name, each folded to it", folding, aliases)
	if folding && aliases == 0 {
		t.Error("the file system folds case but no spelling resolved: the test checked nothing")
	}
}

func TestAppPathProtectedFoldsNamesLikeTheFileSystem(t *testing.T) {
	t.Parallel()
	for _, p := range []string{
		"\u017fecrets.yaml", "sub/\u017fECRETS.yaml", "certs/site.\u212aey", "CERTS/SITE.\u212aEY",
		".g\u0131t/config", ".G\u0130T/hooks/pre-commit", ".g\u0131tmodules",
		".re\ufb06ore-20261128/data.db", ".benmore/.refre\u017fh-1a/data.db", "env\u200c.yaml", ".benmore\ufeff/env",
	} {
		if !appPathProtected(p) {
			t.Errorf("%q (%U) must be protected: a file system that ignores case opens the protected file for it", p, []rune(p))
		}
	}
	for _, p := range []string{"static/\u017fecrets.txt", "docs/stra\u00dfe.md", "static/r\u00e9sum\u00e9.html", "static/\u212aelvin.ts"} {
		if appPathProtected(p) {
			t.Errorf("%q must not be protected", p)
		}
	}
}
