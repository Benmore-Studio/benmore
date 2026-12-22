//go:build !cli && !windows

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func authorityFoundationTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAppMCPAuthorityLegacyRelativeEntriesUseAbsoluteOwner(t *testing.T) {
	base := authorityFoundationTempDir(t)
	app := filepath.Join(base, "relative-app")
	if err := os.Mkdir(app, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	relative := filepath.Base(app)
	t.Setenv("BENMORE_MCP_AUTHORITY_DIR", "")

	release, view, err := beginAppMCPPolicyChange(context.Background(), relative)
	if err != nil || release == nil || view != nil {
		if release != nil {
			release()
		}
		t.Fatalf("clean relative unbound policy entry did not preserve the no-op: release=%v view=%v err=%v", release != nil, view, err)
	}
	t.Cleanup(release)
	release()
	if err := invalidateAppMCPForRestore(relative); err != nil {
		t.Fatalf("clean relative unbound restore invalidation did not preserve the no-op: %v", err)
	}
	if _, _, err := appMCPAuthorityRoot(relative); err == nil {
		t.Fatal("relative no-authority root discovery unexpectedly selected an owner")
	}
	for _, malformed := range []string{"", "./" + relative, relative + "/../" + relative} {
		if _, _, err := beginAppMCPPolicyChange(context.Background(), malformed); err == nil {
			t.Fatalf("non-clean legacy path was accepted by policy entry: %q", malformed)
		}
		if err := invalidateAppMCPForRestore(malformed); err == nil {
			t.Fatalf("non-clean legacy path was accepted by restore entry: %q", malformed)
		}
		if _, _, _, err := acquireAppMCPWritePolicy(context.Background(), malformed); err == nil {
			t.Fatalf("non-clean legacy path was accepted by write entry: %q", malformed)
		}
	}

	authority := filepath.Join(base, "authority")
	if err := os.Mkdir(authority, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENMORE_MCP_AUTHORITY_DIR", authority)
	owner, err := acquireAppMCPAuthorityLease(context.Background(), app)
	if err != nil {
		t.Fatal(err)
	}
	cleanupAppMCPAuthorityLease(t, owner)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}

	root, key, err := appMCPAuthorityRoot(relative)
	if err != nil {
		t.Fatalf("configured relative owner did not resolve: %v", err)
	}
	if want := hashBytesSHA256([]byte(app)); key != want {
		_ = root.Close()
		t.Fatalf("relative owner selected a different absolute key: got=%q want=%q", key, want)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}

	writeCtx, writeRelease, writeView, err := acquireAppMCPWritePolicy(context.Background(), relative)
	if err != nil || writeCtx == nil || writeRelease == nil || writeView == nil || writeView.path != app || writeView.key != hashBytesSHA256([]byte(app)) || writeView.owner == nil || writeView.ownsResources {
		if writeRelease != nil {
			writeRelease()
		}
		t.Fatalf("relative write entry did not return an absolute non-owning view: ctx=%v view=%+v err=%v", writeCtx != nil, writeView, err)
	}
	t.Cleanup(writeRelease)
	if err := writeView.Close(); err == nil || !strings.Contains(err.Error(), "cannot close its owner") {
		t.Fatalf("relative borrowed view could close the absolute owner: %v", err)
	}
	if err := validateAppMCPAuthorityLease(writeView); err != nil {
		t.Fatalf("borrowed-view Close disturbed its absolute owner: %v", err)
	}
	writeRelease()
	if err := validateAppMCPAuthorityLease(writeView); err == nil {
		t.Fatal("relative borrowed view remained live after its owner release")
	}

	reacquired, err := acquireAppMCPAuthorityLease(context.Background(), app)
	if err != nil {
		t.Fatalf("relative write release did not free the absolute owner: %v", err)
	}
	cleanupAppMCPAuthorityLease(t, reacquired)
	if err := reacquired.Close(); err != nil {
		t.Fatal(err)
	}
}

// Authority is keyed by an app's path. An app replaced by a link, or reached
// through a linked parent, must be refused by every entry, with and without a
// configured authority directory, and change nothing.
func TestAppMCPAuthorityRefusesAnAliasedApp(t *testing.T) {
	base := authorityFoundationTempDir(t)
	t.Chdir(base)
	for _, dir := range []string{"parent", "parent/app", "other", "other/app", "authority"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	app, authority := filepath.Join(base, "parent/app"), filepath.Join(base, "authority")
	for link, target := range map[string]string{"parent/linked-app": app, "linked-parent": filepath.Join(base, "parent")} {
		if err := os.Symlink(target, filepath.Join(base, link)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BENMORE_MCP_AUTHORITY_DIR", authority)
	if _, err := updateAppMCPEpoch(app, true, false, true); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(authority, hashBytesSHA256([]byte(app))+".json")
	before, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}

	refused := func(alias string) {
		t.Helper()
		for _, configured := range []string{"", authority} {
			t.Setenv("BENMORE_MCP_AUTHORITY_DIR", configured)
			for entry, call := range map[string]func() error{
				"root":    func() error { _, _, err := appMCPAuthorityRoot(alias); return err },
				"policy":  func() error { _, _, err := beginAppMCPPolicyChange(context.Background(), alias); return err },
				"restore": func() error { return invalidateAppMCPForRestore(alias) },
				"write":   func() error { _, _, _, err := acquireAppMCPWritePolicy(context.Background(), alias); return err },
			} {
				if entry == "write" && configured == "" {
					continue // refused earlier: no authority directory
				}
				if err := call(); err == nil || !strings.Contains(err.Error(), "original canonical app path") {
					t.Errorf("%s accepted %q with authority %q: %v", entry, alias, configured, err)
				}
			}
		}
		after, err := os.ReadFile(record)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("%q changed the app's authority record: %v", alias, err)
		}
		if entries, err := os.ReadDir(authority); err != nil || len(entries) != 2 {
			t.Fatalf("%q left something in the authority directory: %v %v", alias, entries, err)
		}
	}
	for _, alias := range []string{"parent/linked-app", "linked-parent/app"} {
		refused(alias)
		refused(filepath.Join(base, alias))
	}

	// The app's own path, once somebody has put a link to another app there.
	saved := app + ".saved"
	if err := os.Rename(app, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "other/app"), app); err != nil {
		t.Fatal(err)
	}
	refused(app)
	if err := os.Remove(app); err != nil {
		t.Fatal(err)
	}

	// Missing for a moment, as in a restore, is not an alias.
	t.Setenv("BENMORE_MCP_AUTHORITY_DIR", authority)
	if err := invalidateAppMCPForRestore(app); err != nil {
		t.Fatalf("an app whose directory is being replaced could not be turned off: %v", err)
	}
	if err := os.Rename(saved, app); err != nil {
		t.Fatal(err)
	}
	if state, err := currentAppMCPEpoch(app); err != nil || state == nil || state.Exposed {
		t.Fatalf("the restore did not turn the connector off: %+v %v", state, err)
	}
}

func TestAppMCPAuthorityRefusesALinkedAuthorityDirectory(t *testing.T) {
	base := authorityFoundationTempDir(t)
	app, authority, linked := filepath.Join(base, "app"), filepath.Join(base, "authority"), filepath.Join(base, "linked")
	for _, dir := range []string{app, authority} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(authority, linked); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENMORE_MCP_AUTHORITY_DIR", linked)
	if _, err := acquireAppMCPAuthorityLease(context.Background(), app); err == nil {
		t.Fatal("a linked authority directory was accepted")
	}
	if entries, err := os.ReadDir(authority); err != nil || len(entries) != 0 {
		t.Fatalf("the refused directory was written to: %v %v", entries, err)
	}
}
