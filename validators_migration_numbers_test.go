//go:build !cli

package main

import (
	"strings"
	"testing"
)

func TestMigrationsThatShareANumberAreNamed(t *testing.T) {
	const own = "CREATE INDEX idx_a ON orders(a);\n"
	for name, c := range map[string]struct {
		files   []string
		written string
		want    string // the named file, "" for none
	}{
		"one number each":           {[]string{"0001_a.sql", "0002_b.sql"}, "", ""},
		"a full check":              {[]string{"0001_a.sql", "0002_b.sql", "0002_c.sql"}, "", "0002_c.sql"},
		"the file just written":     {[]string{"0002_b.sql", "0002_c.sql"}, "migrations/0002_b.sql", "0002_b.sql"},
		"another width":             {[]string{"2_b.sql", "0002_c.sql"}, "migrations/2_b.sql", "2_b.sql"},
		"a write of another number": {[]string{"0002_b.sql", "0002_c.sql", "0003_d.sql"}, "migrations/0003_d.sql", ""},
		"a write of another file":   {[]string{"0002_b.sql", "0002_c.sql"}, "app.yaml", ""},
		"a file set aside":          {[]string{"0002_b.failed.sql", "0002_c.sql"}, "", ""},
	} {
		dir := t.TempDir()
		for _, f := range c.files {
			writeTestFile(t, dir, "migrations/"+f, own)
		}
		got := migrationNumberWarnings(dir, c.written)
		if c.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: %+v", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].File != "migrations/"+c.want || got[0].Severity != "warning" || !strings.Contains(got[0].Message, "The next free number is 0003.") {
			t.Errorf("%s: %+v, want a warning on %s", name, got, c.want)
		}
	}
}
