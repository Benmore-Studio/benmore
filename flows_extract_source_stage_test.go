//go:build !cli

package main

// `run: extract_text` and `run: export_docx` read their source before they
// wait for the file-work slot: the result cache is keyed by the file's hash.
// Only a small fixed number of runs per app may hold a source in that stage.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtractionRunsWaitingForTheSlotHoldABoundedNumberOfSources(t *testing.T) {
	for _, run := range []string{"extract_text", "export_docx"} {
		app, _, cleanup := signedURLApp(t)
		t.Cleanup(cleanup)
		const runs = 6
		for i := 0; i < runs; i++ {
			name := fmt.Sprintf("waiting-%d.pdf", i)
			if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", name), []byte(fmt.Sprintf("%%PDF-1.4 source %d of %s", i, run)), 0o600); err != nil {
				t.Fatal(err)
			}
			mustExec(t, app.DB, fmt.Sprintf(`INSERT INTO docs (id, user_id, file_url) VALUES (%d, 1, '/uploads/private/%s')`, 10+i, name))
		}
		release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
		if !ok {
			t.Fatal("the file-work slot is not free")
		}
		done := make(chan error, runs)
		for i := 0; i < runs; i++ {
			go func(i int) {
				ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
				source := fmt.Sprintf("uploads/private/waiting-%d.pdf", i)
				record := &FlowUploadRecord{Table: "docs", ID: fmt.Sprint(10 + i)}
				if run == "extract_text" {
					done <- execStepExtractText(ctx, &FlowStep{Name: "text", Type: run, ExtractText: &FlowExtractText{SourcePath: source}, UploadRecord: record})
				} else {
					done <- execStepExportDOCX(ctx, &FlowStep{Name: "out", Type: run, ExportDOCX: &FlowPrivateConversion{SourcePath: source}, UploadRecord: record})
				}
			}(i)
		}
		// Every run is now waiting: for the slot with its source read, or for
		// its turn to read. Remove the files: a run that had not read finds none.
		time.Sleep(700 * time.Millisecond)
		select {
		case err := <-done:
			t.Errorf("%s: a run ended while the file-work slot was held: %v", run, err)
		default:
		}
		for i := 0; i < runs; i++ {
			if err := os.Remove(filepath.Join(app.Dir, "uploads", "private", fmt.Sprintf("waiting-%d.pdf", i))); err != nil {
				t.Fatal(err)
			}
		}
		release()
		hadRead, notRead := 0, 0
		for i := 0; i < runs; i++ {
			select {
			case err := <-done:
				switch {
				case err != nil && err.Error() == run+": unsupported_file" && !pdfExtractionAvailable(app.Dir):
					// No extractor on this host, so only a missing file answers this.
					notRead++
				case err != nil && strings.HasPrefix(err.Error(), run+": "):
					hadRead++
				default:
					t.Errorf("%s: unexpected answer %v", run, err)
				}
			case <-time.After(60 * time.Second):
				t.Fatalf("%s: a run did not end once the slot was free", run)
			}
		}
		if !pdfExtractionAvailable(app.Dir) && (hadRead != 2 || notRead != runs-2) {
			t.Errorf("%s: %d of %d runs held their source while they waited for the slot, want 2 (%d MiB at most, not %d)", run, hadRead, runs, 2*DefaultIngestLimits().MaxFileBytes>>20, runs*int(DefaultIngestLimits().MaxFileBytes>>20))
		}
	}
}
