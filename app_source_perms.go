//go:build !cli

package main

// Source files can be shared by processes in the same group. An owner-only
// umask prevents the other process from reading generated files. Set the
// intended source mode after creation and repair older files on load.

import (
	"os"
	"path/filepath"
	"strings"
)

// appSourceFileMode / appSourceDirMode are the modes both processes need:
// group read+write so either side can rewrite the other's files.
const (
	appSourceFileMode os.FileMode = 0o664
	appSourceDirMode  os.FileMode = 0o775
)

// writeAppSourceFile writes a source-tree file from the app process and makes
// it group read/writable despite the unit's umask. A link at path is refused,
// never written through (a migration linked to data.db must not truncate the
// database or widen it to the source mode).
func writeAppSourceFile(path string, data []byte) error {
	f, err := openNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, appSourceFileMode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	_ = chmodNoFollow(path, appSourceFileMode)
	return nil
}

// repairAppSourceModes widens migrations/ and its *.sql files, the derived
// schema.sql and the history .gitignore when this process owns them and they
// are narrower than the shared modes (a .gitignore may have been written
// 0600). Silent: a file owned by the other user is left alone (chmod would
// fail), and nothing else in the tree is touched. Only a regular file or a
// directory is widened, never through a link (lstat, then a chmod through a
// descriptor opened without following one): a schema.sql or migration linked
// to data.db would otherwise open the database to the group at every start.
func repairAppSourceModes(dir string) {
	widen := func(path string, want os.FileMode) {
		info, err := os.Lstat(path)
		if err != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
			return
		}
		if info.Mode().Perm()&want != want {
			_ = chmodNoFollow(path, info.Mode().Perm()|want)
		}
	}
	migDir := filepath.Join(dir, "migrations")
	if entries, err := os.ReadDir(migDir); err == nil {
		widen(migDir, appSourceDirMode)
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
				widen(filepath.Join(migDir, e.Name()), appSourceFileMode)
			}
		}
	}
	widen(filepath.Join(dir, "schema.sql"), appSourceFileMode)
	widen(filepath.Join(dir, ".gitignore"), appSourceFileMode)
}
