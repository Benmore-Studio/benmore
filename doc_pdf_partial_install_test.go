//go:build !cli

package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// pdfFixedFilesFixture points the fixed document-tool paths at files of the
// test's own: two tool binaries and two trained-data files.
func pdfFixedFilesFixture(t *testing.T) (paths []string) {
	t.Helper()
	dir := t.TempDir()
	paths = []string{
		filepath.Join(dir, "pdftotext"), filepath.Join(dir, "tesseract"),
		filepath.Join(dir, "eng.traineddata"), filepath.Join(dir, "osd.traineddata"),
	}
	previous := pdfExtractionFixedFiles
	pdfExtractionFixedFiles = paths
	pdfPartialInstallLogged = sync.Once{}
	t.Cleanup(func() {
		pdfExtractionFixedFiles = previous
		pdfPartialInstallLogged = sync.Once{}
	})
	return paths
}

func installPDFFixedFile(t *testing.T, path string) {
	t.Helper()
	mode := os.FileMode(0o755)
	if strings.HasSuffix(path, ".traineddata") {
		mode = 0o644
	}
	if err := os.WriteFile(path, []byte("x"), mode); err != nil {
		t.Fatal(err)
	}
}

func TestPDFPartialInstallNamesWhatAnEarlierSetupLacks(t *testing.T) {
	paths := pdfFixedFilesFixture(t)
	if got := pdfExtractionPartialInstall(); got != "" {
		t.Fatalf("a host with no document tools is not a partial install, got %q", got)
	}
	// The host as an earlier release set it up: everything but the orientation data.
	for _, path := range paths[:3] {
		installPDFFixedFile(t, path)
	}
	if got := pdfExtractionPartialInstall(); got != paths[3] {
		t.Fatalf("partial install = %q, want the missing orientation data %q", got, paths[3])
	}
	installPDFFixedFile(t, paths[3])
	if got := pdfExtractionPartialInstall(); got != "" {
		t.Fatalf("a complete install reported %q", got)
	}
	// A tool that cannot be executed, and a directory where a file belongs, are missing.
	if err := os.Chmod(paths[0], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(paths[2]); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths[2], 0o755); err != nil {
		t.Fatal(err)
	}
	if got, want := pdfExtractionPartialInstall(), paths[0]+", "+paths[2]; got != want {
		t.Fatalf("partial install = %q, want %q", got, want)
	}
}

func TestPDFUnavailableThroughPartialInstallSaysWhyOnce(t *testing.T) {
	paths := pdfFixedFilesFixture(t)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	if pdfExtractionAvailable(t.TempDir()) {
		t.Fatal("extraction available with no tools")
	}
	if logs.Len() != 0 {
		t.Fatalf("a host without document tools logged: %s", logs.String())
	}
	for _, path := range paths[:3] {
		installPDFFixedFile(t, path)
	}
	for range 3 {
		if pdfExtractionAvailable(t.TempDir()) {
			t.Fatal("extraction available without the orientation data")
		}
	}
	if got := strings.Count(logs.String(), "[pdf] extraction is unavailable"); got != 1 {
		t.Fatalf("logged %d times, want once:\n%s", got, logs.String())
	}
	if !strings.Contains(logs.String(), paths[3]) || !strings.Contains(logs.String(), "install-doc-tools.sh") {
		t.Fatalf("the log line does not name the missing file and the fix: %s", logs.String())
	}
}
