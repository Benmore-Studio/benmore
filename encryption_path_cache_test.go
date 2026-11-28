//go:build !cli

package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// The per-query key lookup finds a registered path without touching the disk,
// still finds the key of a path reached through a link, and remembers nothing
// about where a path leads: only that a path was its own canonical name.
func TestCryptoKeyLookupRemembersNoResolution(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(real, "data.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	RegisterDBEncryptionKey(dbPath, key)
	t.Cleanup(func() { dbCryptoRegistry.Delete(canonicalDBPath(dbPath)) })

	viaLink := filepath.Join(dir, "link", "data.db")
	for i := 0; i < 2; i++ {
		keys := cryptoKeysForDBPath(viaLink)
		if keys == nil || !bytes.Equal(keys.aes, key) {
			t.Fatalf("lookup %d through the link: got %v, want the registered key", i, keys)
		}
	}
	if _, ok := dbPathOwnName.Load(viaLink); ok {
		t.Fatal("a path that leads elsewhere was remembered")
	}
	// The link now leads to another directory: the next lookup follows it.
	other := filepath.Join(dir, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "data.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if keys := cryptoKeysForDBPath(viaLink); keys != nil {
		t.Fatal("a lookup through a link that was re-pointed still answered the old target's key")
	}

	missing := filepath.Join(real, "later.db")
	if keys := cryptoKeysForDBPath(missing); keys != nil {
		t.Fatalf("unregistered path found keys")
	}
	if _, ok := dbPathOwnName.Load(missing); ok {
		t.Fatal("a path whose file does not exist was remembered")
	}

	// An unregistered file that is its own canonical name is remembered as
	// that, and a registration made through it once it leads elsewhere
	// forgets it.
	plain := filepath.Join(other, "data.db")
	t.Cleanup(func() { forgetDBPathOwnName(plain) })
	if keys := cryptoKeysForDBPath(plain); keys != nil {
		t.Fatal("unregistered path found keys")
	}
	if _, ok := dbPathOwnName.Load(plain); !ok {
		t.Fatal("a path that is its own canonical name was not remembered as one")
	}
	if err := os.Remove(plain); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dbPath, plain); err != nil {
		t.Fatal(err)
	}
	if keys := cryptoKeysForDBPath(plain); keys != nil {
		t.Fatal("a path remembered as its own name answered the key of what it was later linked to")
	}
	RegisterDBEncryptionKey(plain, key) // resolves to dbPath
	if _, ok := dbPathOwnName.Load(plain); ok {
		t.Fatal("a registration that resolved the path elsewhere left it remembered as its own name")
	}
}

// A connection's SQL functions use the key of the database the connection
// opened, whatever is put at that database's path afterwards. A tenant can
// replace its own data.db with a link to another app's: a lookup that
// resolved the path again (on every call, or once and remembered) then gave
// the connection the other app's key - with a memo, for the life of the
// process, also after the link was removed.
func TestCryptoKeyOfAConnectionIgnoresALinkPutAtItsPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	open := func(name string, key []byte) (*sql.DB, string) {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "data.db")
		db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(p, dir))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		db.SetMaxOpenConns(1)
		mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY)")
		if key != nil {
			RegisterDBEncryptionKey(p, key)
		}
		t.Cleanup(func() { dbCryptoRegistry.Delete(canonicalDBPath(p)); forgetDBPathOwnName(p) })
		return db, p
	}
	keyA, keyB, keyC := bytes.Repeat([]byte{0xA}, 32), bytes.Repeat([]byte{0xB}, 32), bytes.Repeat([]byte{0xC}, 32)
	dbA, pathA := open("app-a", keyA)
	_, pathB := open("app-b", keyB)
	dbC, pathC := open("app-c", keyC)
	_, pathSeen := open("app-seen", nil)
	_, pathNew := open("app-new", nil)
	keyName := func(k *dbCryptoKeys) string {
		if k == nil {
			return "none"
		}
		for name, want := range map[string][]byte{"A": keyA, "B": keyB, "C": keyC} {
			if bytes.Equal(k.aes, want) {
				return name
			}
		}
		return "unknown"
	}
	sealedWith := func(db *sql.DB) string {
		var ct string
		if err := db.QueryRow("SELECT benmore_encrypt('x')").Scan(&ct); err != nil {
			t.Fatal(err)
		}
		for name, k := range map[string][]byte{"A": keyA, "B": keyB, "C": keyC} {
			if p, err := fieldDecryptCtx(k, "", ct); err == nil && p == "x" {
				return name
			}
		}
		return "none"
	}
	swapIn := func(path string) {
		if err := os.Rename(path, path+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(pathB, path); err != nil {
			t.Fatal(err)
		}
	}
	swapOut := func(path string) {
		os.Remove(path)
		if err := os.Rename(path+".real", path); err != nil {
			t.Fatal(err)
		}
	}

	// App C: a key lookup happened before its file was swapped.
	if got := sealedWith(dbC); got != "C" {
		t.Fatalf("app C seals with %s", got)
	}
	swapIn(pathC)
	if got := sealedWith(dbC); got != "C" {
		t.Errorf("app C's connection seals with key %s while a link to app B sits at its path", got)
	}
	swapOut(pathC)

	// App A: its open connection has never looked a key up. data.db is
	// swapped for a link to app B's file, lookups run, and the link is
	// removed again.
	swapIn(pathA)
	during := sealedWith(dbA)
	byPath := keyName(cryptoKeysForDBPath(pathA))
	swapOut(pathA)
	after := sealedWith(dbA)
	if during != "A" || after != "A" {
		t.Errorf("app A's connection (opened on its own file) seals with key %s while a link to app B sits at its path and key %s after the link is removed; want its own key both times", during, after)
	}
	if byPath != "A" || keyName(cryptoKeysForDBPath(pathA)) != "A" {
		t.Errorf("a lookup by app A's registered path answered key %s while the link was in place", byPath)
	}

	// A database with no registered key, looked up before the swap: the
	// lookup stays at its own path and finds nothing, never app B's key.
	if got := keyName(cryptoKeysForDBPath(pathSeen)); got != "none" {
		t.Fatalf("an unregistered database has key %s", got)
	}
	swapIn(pathSeen)
	if got := keyName(cryptoKeysForDBPath(pathSeen)); got != "none" {
		t.Errorf("a lookup by an unregistered database's path answered key %s while a link to app B sits there", got)
	}
	swapOut(pathSeen)

	// One never looked up, with no registered key, follows the link while it
	// is there (the path is all the lookup has) and stops when it is gone:
	// nothing is pinned.
	swapIn(pathNew)
	cryptoKeysForDBPath(pathNew)
	swapOut(pathNew)
	if got := keyName(cryptoKeysForDBPath(pathNew)); got != "none" {
		t.Errorf("after a lookup made while a link sat at an unregistered database's path, later lookups answer key %s", got)
	}
}

// The name SQLite reports for an open database is the canonical path the key
// registry uses, also when the database was opened through a linked
// directory or a linked file. connCanonicalDBPath relies on it.
func TestSQLiteReportsTheCanonicalDatabasePath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(root, "dirlink")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(real, "data.db")
	seed, err := sql.Open("sqlite3_benmore", sqliteAppDSN(target, real))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, seed, "CREATE TABLE t (id INTEGER PRIMARY KEY)")
	seed.Close()
	if err := os.Symlink(target, filepath.Join(root, "filelink.db")); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{3}, 32)
	RegisterDBEncryptionKey(target, key)
	t.Cleanup(func() { dbCryptoRegistry.Delete(canonicalDBPath(target)) })

	for name, opened := range map[string]string{
		"its own path":       target,
		"a linked directory": filepath.Join(root, "dirlink", "data.db"),
		"a linked file":      filepath.Join(root, "filelink.db"),
	} {
		db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(opened, real))
		if err != nil {
			t.Fatal(err)
		}
		var reported, ct string
		if err := db.QueryRow("SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&reported); err != nil {
			t.Fatal(err)
		}
		if reported != canonicalDBPath(opened) || connCanonicalDBPath(reported) != target {
			t.Errorf("opened through %s: SQLite reports %q, the registry key is %q", name, reported, canonicalDBPath(opened))
		}
		if err := db.QueryRow("SELECT benmore_encrypt('x')").Scan(&ct); err != nil {
			t.Fatal(err)
		}
		if p, err := fieldDecryptCtx(key, "", ct); err != nil || p != "x" {
			t.Errorf("opened through %s: the connection did not seal with the database's registered key (%v)", name, err)
		}
		db.Close()
	}
}

// The lookup an auto-CRUD read makes for a database with a registered key.
func BenchmarkCryptoKeysForDBPath(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "data.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		b.Fatal(err)
	}
	dbPath = canonicalDBPath(dbPath) // the name SQLite reports
	RegisterDBEncryptionKey(dbPath, bytes.Repeat([]byte{7}, 32))
	b.Cleanup(func() { dbCryptoRegistry.Delete(canonicalDBPath(dbPath)) })
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if cryptoKeysForDBPath(dbPath) == nil {
			b.Fatal("no keys")
		}
	}
}

// The same lookup in an app with no encrypted fields: nothing is registered
// for its database, the case the lookup was first made cheap for.
func BenchmarkCryptoKeysForUnregisteredDBPath(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "data.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		b.Fatal(err)
	}
	dbPath = canonicalDBPath(dbPath)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if cryptoKeysForDBPath(dbPath) != nil {
			b.Fatal("keys for an unregistered path")
		}
	}
}

// What resolving the path on every call costs, for comparison: the lookup
// did this before any of it was remembered.
func BenchmarkCanonicalDBPath(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "data.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if canonicalDBPath(dbPath) == "" {
			b.Fatal("no path")
		}
	}
}
