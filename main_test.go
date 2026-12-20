//go:build !cli

package main

import (
	"fmt"
	"os"
	"sync"
	"testing"
)

// A test's t.TempDir expires before the next test starts. Only immutable
// executables shared by tests belong here. No directory is needed for a
// listing, a helper process, or a suite that never requests a build.
var testBuildDir string
var packageBuildDir = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "benmore-test-build-")
	if err == nil {
		testBuildDir = dir
	}
	return dir, err
})

func TestMain(m *testing.M) {
	if appMCPPDFHelperMain() {
		return
	}
	if err := appMCPPDFConfigureTestWorker(); err != nil {
		fmt.Fprintln(os.Stderr, "PDF test worker:", err)
		os.Exit(2)
	}
	code := m.Run()
	if testBuildDir != "" {
		if err := os.RemoveAll(testBuildDir); err != nil {
			fmt.Fprintln(os.Stderr, "remove test build:", err)
			code = 1
		}
	}
	os.Exit(code)
}
