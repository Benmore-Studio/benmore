//go:build !cli

package main

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

func openMigrationTestDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func execMigrationTestSQL(t *testing.T, db *sql.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := db.Exec(stmt, args...); err != nil {
		t.Fatalf("exec %q: %v", stmt, err)
	}
}

func migrationTestHasColumn(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	cols, err := GetTableColumns(db, table)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cols {
		if strings.EqualFold(c.Name, column) {
			return true
		}
	}
	return false
}

func TestMigrateAddColumnsRollbackOnFailure(t *testing.T) {
	dir := t.TempDir()
	db := openMigrationTestDB(t, dir)
	defer db.Close()
	execMigrationTestSQL(t, db, `CREATE TABLE widgets (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)`)
	execMigrationTestSQL(t, db, `INSERT INTO widgets (name) VALUES ('existing')`)

	result, err := Migrate(db, []Table{{
		Name: "widgets",
		Columns: []Column{
			{Name: "id", Type: "INTEGER", PK: true},
			{Name: "name", Type: "TEXT"},
			{Name: "first_new", Type: "TEXT"},
			{Name: "bad-name", Type: "TEXT"},
			{Name: "later_new", Type: "TEXT"},
		},
	}}, false)
	if err == nil {
		t.Fatal("expected second ADD COLUMN to fail")
	}
	if len(result.Added) != 0 {
		t.Fatalf("failed migration should not report committed additions, got %v", result.Added)
	}
	for _, col := range []string{"first_new", "bad-name", "later_new"} {
		if migrationTestHasColumn(t, db, "widgets", col) {
			t.Fatalf("column %s survived failed additive migration; expected table-level rollback", col)
		}
	}
}

func TestPreparePreMigrationBackupProdFailureRefusesDevWarns(t *testing.T) {
	prodDir := filepath.Join(t.TempDir(), "customer-app")
	if err := os.MkdirAll(filepath.Join(prodDir, ".benmore"), 0700); err != nil {
		t.Fatal(err)
	}
	prodDB := openMigrationTestDB(t, prodDir)
	execMigrationTestSQL(t, prodDB, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
	prodDB.Close()
	if err := os.WriteFile(filepath.Join(prodDir, ".benmore", "backups"), []byte("not a dir"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePreMigrationBackup(prodDir, true); err == nil {
		t.Fatal("prod backup failure should abort before migration")
	}

	devDir := filepath.Join(t.TempDir(), "customer-app-dev")
	if err := os.MkdirAll(filepath.Join(devDir, ".benmore"), 0700); err != nil {
		t.Fatal(err)
	}
	devDB := openMigrationTestDB(t, devDir)
	execMigrationTestSQL(t, devDB, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
	devDB.Close()
	if err := os.WriteFile(filepath.Join(devDir, ".benmore", "backups"), []byte("not a dir"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePreMigrationBackup(devDir, true); err != nil {
		t.Fatalf("dev backup failure should warn and continue, got %v", err)
	}
}

func TestBackupPermissionsAllowRouterVerification(t *testing.T) {
	dir := t.TempDir()
	db := openMigrationTestDB(t, dir)
	execMigrationTestSQL(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
	db.Close()
	backupDir := filepath.Join(dir, backupDirName)
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(backupDir, "pre-migrate-legacy.db")
	if err := os.WriteFile(legacyPath, []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}

	backupPath, err := backupDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0770 {
		t.Errorf("backups permissions = %04o, want 0770", got)
	}
	// Darwin clears/rejects setgid on temporary directories for an
	// unprivileged process even when chmod returns after applying the
	// ordinary permission bits, so only assert the inheritance bit on Linux.
	if runtime.GOOS == "linux" && info.Mode()&os.ModeSetgid == 0 {
		t.Error("backups directory must keep setgid so new files inherit the directory's group")
	}
	for _, path := range []string{legacyPath, backupPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0640 {
			t.Errorf("%s permissions = %04o, want 0640", filepath.Base(path), got)
		}
	}
}

func TestScheduledBackupPermissionsAllowRouterVerification(t *testing.T) {
	dir := t.TempDir()
	db := openMigrationTestDB(t, dir)
	execMigrationTestSQL(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
	db.Close()

	backupPath, err := scheduledBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(filepath.Dir(backupPath))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" && dirInfo.Mode()&os.ModeSetgid == 0 {
		t.Error("scheduled backup directory must keep setgid")
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Errorf("scheduled backup permissions = %04o, want 0640", got)
	}
}

// With the tenant-data lock off, an instance's .benmore/backups can still be
// at 0700 with no marker, and a process that may not set a set-id bit has its
// chmod to 02770 refused. The pre-migrate snapshot must still be taken: 0770
// without a set-id bit is accepted, and a refused 02770 falls back to it.
func TestUnlockedBackupWorksWhenSetIDChmodIsRefused(t *testing.T) {
	if tenantDataLockOn() {
		t.Skip("this host carries the tenant-data lock marker")
	}
	dir := t.TempDir()
	db := openMigrationTestDB(t, dir)
	execMigrationTestSQL(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
	db.Close()
	backupDir := filepath.Join(dir, backupDirName)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(backupDir, "pre-migrate-20260101T000000Z.db")
	if err := os.WriteFile(locked, []byte("snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	was := backupChmod
	var chmods []string
	backupChmod = func(path string, mode os.FileMode) error {
		chmods = append(chmods, filepath.Base(path)+" "+mode.String())
		if mode&(os.ModeSetgid|os.ModeSetuid) != 0 {
			return &os.PathError{Op: "chmod", Path: path, Err: os.ErrPermission}
		}
		return os.Chmod(path, mode)
	}
	t.Cleanup(func() { backupChmod = was })

	snap, err := backupDatabase(dir)
	if err != nil {
		t.Fatalf("pre-migrate snapshot from a 0700 backups dir with set-id chmods refused: %v (chmods %v)", err, chmods)
	}
	sched, err := scheduledBackup(dir)
	if err != nil {
		t.Fatalf("scheduled snapshot with set-id chmods refused: %v (chmods %v)", err, chmods)
	}
	info, err := os.Stat(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o770 || info.Mode()&(os.ModeSetgid|os.ModeSetuid) != 0 {
		t.Fatalf("backups dir mode %v, want drwxrwx--- without a set-id bit", info.Mode())
	}
	for _, p := range []string{snap, sched, locked} {
		if got := mustFileMode(t, p); got != backupPermission {
			t.Errorf("%s mode %o, want %o", filepath.Base(p), got, backupPermission)
		}
	}

	// 0770 without setgid is right as it is: the next snapshot asks for no
	// directory chmod at all (a set-id one would be refused again).
	chmods = nil
	if _, err := backupDatabase(dir); err != nil {
		t.Fatal(err)
	}
	for _, c := range chmods {
		if strings.HasPrefix(c, filepath.Base(backupDir)+" ") {
			t.Fatalf("a 0770 backups dir was chmodded again: %v", chmods)
		}
	}
}

func mustFileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestBackupFilePermissionRepairDecision(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		want bool
	}{
		{name: "canonical router-owned file", mode: 0640, want: false},
		{name: "group-readable but writable", mode: 0660, want: true},
		{name: "owner-only", mode: 0600, want: true},
		{name: "canonical bits plus setgid", mode: 0640 | os.ModeSetgid, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := backupFilePermissionNeedsRepair(tc.mode); got != tc.want {
				t.Fatalf("mode %v needs repair = %v, want %v", tc.mode, got, tc.want)
			}
		})
	}
}

func TestEnsureBackupFilePermissionSkipsCorrectModeAndFailsClosedOnRepairError(t *testing.T) {
	chmodCalls := 0
	chmod := func(string, os.FileMode) error {
		chmodCalls++
		return os.ErrPermission
	}
	if err := ensureBackupFilePermission("router.db", 0640, chmod); err != nil {
		t.Fatalf("canonical mode should not require chmod: %v", err)
	}
	if chmodCalls != 0 {
		t.Fatalf("canonical mode invoked chmod %d times", chmodCalls)
	}
	if err := ensureBackupFilePermission("app.db", 0600, chmod); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("wrong mode with denied chmod = %v, want permission error", err)
	}
	if chmodCalls != 1 {
		t.Fatalf("wrong mode invoked chmod %d times, want 1", chmodCalls)
	}
}

func TestPrepareBackupDirPreservesCanonicalFileAndRepairsWrongMode(t *testing.T) {
	dir := t.TempDir()
	backupDir := filepath.Join(dir, backupDirName)
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	canonical := filepath.Join(backupDir, "pre-migrate-router.db")
	wrong := filepath.Join(backupDir, "pre-migrate-app.db")
	if err := os.WriteFile(canonical, []byte("router snapshot"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrong, []byte("app snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareBackupDir(backupDir); err != nil {
		t.Fatalf("prepare backup dir with canonical router-owned file: %v", err)
	}
	if after, err := os.ReadFile(canonical); err != nil || string(after) != string(before) {
		t.Fatalf("canonical backup changed: bytes=%q err=%v", after, err)
	}
	for _, path := range []string{canonical, wrong} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != backupPermission {
			t.Errorf("%s permission = %04o, want %04o", filepath.Base(path), got, backupPermission)
		}
	}
}

// A snapshot another account put into .benmore/backups cannot be chmodded by
// the app. It is left as it is with a warning; the app's own file, the
// directory and the snapshot being written still fail closed.
func TestForeignBackupFileDoesNotRefuseTheNextSnapshot(t *testing.T) {
	if tenantDataLockOn() {
		t.Skip("this host carries the tenant-data lock marker")
	}
	const foreign = "pre-migrate-20260101T000000Z.db"
	setup := func(t *testing.T) (dir string) {
		dir = t.TempDir()
		db := openMigrationTestDB(t, dir)
		execMigrationTestSQL(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
		db.Close()
		if err := os.MkdirAll(filepath.Join(dir, backupDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, backupDirName, foreign), []byte("copy"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	wasChmod, wasOwned := backupChmod, backupOwned
	t.Cleanup(func() { backupChmod, backupOwned = wasChmod, wasOwned })
	refuse := func(match func(base string) bool) {
		backupChmod = func(path string, mode os.FileMode) error {
			if match(filepath.Base(path)) {
				return &os.PathError{Op: "chmod", Path: path, Err: syscall.EPERM}
			}
			return os.Chmod(path, mode)
		}
	}
	isForeign := func(base string) bool { return base == foreign }

	dir := setup(t)
	refuse(isForeign)
	backupOwned = func(info os.FileInfo) bool { return info.Name() != foreign }
	if snap, err := backupDatabase(dir); err != nil || snap == "" {
		t.Fatalf("snapshot beside a file of another account = %q, %v", snap, err)
	}
	if got := mustFileMode(t, filepath.Join(dir, backupDirName, foreign)); got != 0o600 {
		t.Fatalf("the other account's file changed mode: %o", got)
	}

	// Its own file refusing the chmod is not explained by ownership.
	backupOwned = wasOwned
	if _, err := backupDatabase(setup(t)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("own file with a refused chmod = %v, want a permission error", err)
	}
	backupOwned = func(os.FileInfo) bool { return false }
	refuse(func(base string) bool { return base == filepath.Base(backupDirName) })
	if _, err := backupDatabase(setup(t)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("directory with a refused chmod = %v, want a permission error", err)
	}
	refuse(func(base string) bool { return base != foreign && strings.HasPrefix(base, backupPrefix) })
	if _, err := backupDatabase(setup(t)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("new snapshot with a refused chmod = %v, want a permission error", err)
	}
}

func TestPostMigrationMissingColumnServesWithoutRestore(t *testing.T) {
	dir := t.TempDir()
	db := openMigrationTestDB(t, dir)
	defer db.Close()
	execMigrationTestSQL(t, db, `CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`)
	execMigrationTestSQL(t, db, `INSERT INTO notes (body) VALUES ('before')`)
	backupPath, err := backupDatabase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "schema.sql"), []byte(`CREATE TABLE notes (
	id INTEGER PRIMARY KEY,
	body TEXT,
	title TEXT
);
`), 0600); err != nil {
		t.Fatal(err)
	}

	// A column the drift parser expects but that isn't physically present is
	// NOT corruption. verifyPostMigrationAndRestore must keep serving (return
	// nil) and must NOT auto-restore the older backup - restoring would revert
	// every write since the backup and re-detect the same drift next boot
	// (permanent crash-loop + data loss).
	if err := verifyPostMigrationAndRestore(dir, db, backupPath); err != nil {
		t.Fatalf("missing-column drift should serve, not fail/restore; got %v", err)
	}

	// data.db must be untouched: no corrupt-aside file, original row intact.
	if matches, _ := corruptCopies(dir); len(matches) != 0 {
		t.Fatalf("missing-column drift must NOT move data.db aside; found %v", matches)
	}
	verify := openMigrationTestDB(t, dir)
	defer verify.Close()
	var n int
	if err := verify.QueryRow(`SELECT COUNT(*) FROM notes WHERE body = 'before'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("original row count = %d, want 1 (data must not be reverted)", n)
	}
}

func TestExpandContractGuidanceDetectsRenameShapedDiff(t *testing.T) {
	guidance := expandContractGuidance(&MigrateResult{
		Added:   []string{"ALTER TABLE users ADD COLUMN display_name TEXT"},
		Blocked: []string{"DROP COLUMN users.name - BLOCKED (destructive, requires --force)"},
	})
	if len(guidance) == 0 {
		t.Fatal("expected rename-shaped diff guidance")
	}
	got := strings.Join(guidance, "\n")
	for _, want := range []string{"rename-shaped", "expand/contract", "dual-write", "backfill", "force"} {
		if !strings.Contains(got, want) {
			t.Fatalf("guidance %q missing %q", got, want)
		}
	}
}

// corruptCopies lists auto-recovery's moved-aside originals, wherever they
// are: .benmore/backups, or next to data.db.
func corruptCopies(dir string) ([]string, error) {
	var out []string
	for _, d := range []string{dir, filepath.Join(dir, backupDirName)} {
		m, err := filepath.Glob(filepath.Join(d, "data.db.corrupt-*"))
		if err != nil {
			return nil, err
		}
		out = append(out, m...)
	}
	return out, nil
}
