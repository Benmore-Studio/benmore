//go:build !cli

package main

import (
	"os"
	"path/filepath"
)

// tenantDataLockOn reports whether this host has the tenant-data lock, under
// which an app's data files stay owner-only: a variable so a hosting build can
// install its check and tests can switch it.
var tenantDataLockOn = func() bool { return false }

// tenantDataLockExempt names one instance directory the lock does not apply
// to; empty means none.
var tenantDataLockExempt = ""

func tenantDataLockedFor(instanceDir string) bool {
	if tenantDataLockExempt != "" && filepath.Base(filepath.Clean(instanceDir)) == tenantDataLockExempt {
		return false
	}
	return tenantDataLockOn()
}

// appDataFileMode is the mode an app gives its own data file (database,
// snapshot) when it was cur and the writer wanted want. Under the lock it is
// cur with the group and other bits cleared: a mode is only ever narrowed,
// never widened, and an owner-only file is left as it is.
func appDataFileMode(cur, want os.FileMode, locked bool) os.FileMode {
	if locked {
		return cur.Perm() &^ 0o077
	}
	return want
}

// tightenAppDataFile applies appDataFileMode to path (a file in the instance
// directory's root), skipping the chmod when nothing changes (a service
// under systemd's RestrictSUIDSGID is refused even a no-op chmod that carries
// a set-id bit).
func tightenAppDataFile(path string, want os.FileMode, chmod func(string, os.FileMode) error) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	locked := tenantDataLockedFor(filepath.Dir(path))
	mode := appDataFileMode(info.Mode(), want, locked)
	if info.Mode().Perm() == mode && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 {
		return nil
	}
	return chmod(path, mode)
}
