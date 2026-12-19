//go:build !cli

package main

// `run: inspect_private_upload` and `run: render_pdf_signatures` start a
// sandboxed PDF worker child. They take the app's file-work slot for it, like
// the other document steps: after authorization and the budget check, with a
// bounded wait that fails `limit_exceeded`.

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pdfSlotRun(app *App, session *Session, run string, wait context.Context) error {
	ctx := &FlowContext{App: app, Session: session, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	if wait != nil {
		ctx.Request = httptest.NewRequest("POST", "/sign", nil).WithContext(wait)
	}
	if run == "inspect_private_upload" {
		return execStepInspectPrivateUpload(ctx, &FlowStep{Name: "pdf", Type: run, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"},
			InspectPrivateUpload: &FlowInspectPrivateUpload{SourcePath: "/uploads/private/secret.pdf", Kind: "png"}})
	}
	return execStepRenderPDFSignatures(ctx, &FlowStep{Name: "out", Type: run, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"},
		RenderPDFSignatures: &FlowRenderPDFSignatures{SourcePath: "/uploads/private/secret.pdf", SourceSHA256: strings.Repeat("0", 64), PlacementsJSON: "[]"}})
}

func TestPDFWorkerStepsTakeTheFileWorkSlotBeforeTheyRead(t *testing.T) {
	for run, read := range map[string]string{"inspect_private_upload": pdfRecordInspectRead, "render_pdf_signatures": pdfRecordRenderRead} {
		app := pdfRecordTestApp(t)
		release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
		if !ok {
			t.Fatal("the file-work slot is not free")
		}
		done := make(chan error, 1)
		go func() { done <- pdfSlotRun(app, &Session{UserID: 1, Role: "user"}, run, nil) }()
		select {
		case err := <-done:
			release()
			t.Errorf("%s ran while another call held the app's file-work slot: %v", run, err)
			continue
		case <-time.After(500 * time.Millisecond):
		}
		release()
		select {
		case err := <-done:
			if err == nil || err.Error() != read {
				t.Errorf("%s, once the slot was free: %v, want the file read (%q)", run, err, read)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s did not run once the slot was free", run)
		}
		// The step gave the slot back.
		again, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
		if !ok {
			t.Fatalf("%s kept the file-work slot", run)
		}
		// A step that waits holds nothing: the file is removed while it waits,
		// and it then finds no file instead of going on with bytes it had read.
		go func() { done <- pdfSlotRun(app, &Session{UserID: 1, Role: "user"}, run, nil) }()
		time.Sleep(300 * time.Millisecond)
		if err := os.Remove(filepath.Join(app.Dir, "uploads", "private", "secret.pdf")); err != nil {
			t.Fatal(err)
		}
		again()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "does not exist") {
				t.Errorf("%s answered %v for a file removed while it waited for the slot: it had read the source first", run, err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s did not run once the slot was free", run)
		}
	}
}

func TestPDFWorkerStepsWaitIsBoundedAndCountsAgainstTheBudget(t *testing.T) {
	for _, run := range []string{"inspect_private_upload", "render_pdf_signatures"} {
		app := pdfRecordTestApp(t)
		// The wait for the slot ends with the request, with the fixed code.
		release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
		if !ok {
			t.Fatal("the file-work slot is not free")
		}
		wait, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		started := time.Now()
		err := pdfSlotRun(app, &Session{UserID: 1, Role: "user"}, run, wait)
		cancel()
		release()
		if err == nil || err.Error() != run+": limit_exceeded" {
			t.Errorf("%s with the slot held past its deadline: %v, want %s: limit_exceeded", run, err, run)
		}
		if waited := time.Since(started); waited < 250*time.Millisecond || waited > 10*time.Second {
			t.Errorf("%s waited %s for the slot, want its request's 300ms", run, waited)
		}
		// A signed-in user with no extractor time left is refused before the
		// slot is asked for and before the file is read.
		session := &Session{UserID: 1, Role: "user"}
		key := extractTextBudgetKey(app.Dir, session.UserID)
		extractTextBudgetSpend(key, time.Now(), extractTextUserBudget)
		err = pdfSlotRun(app, session, run, nil)
		extractTextBudgets.Lock()
		delete(extractTextBudgets.users, key)
		extractTextBudgets.Unlock()
		if err == nil || err.Error() != run+": limit_exceeded" {
			t.Errorf("%s for a user with no extractor time left: %v, want %s: limit_exceeded", run, err, run)
		}
		// A run with no signed-in user has no budget and still takes the slot.
		if err := pdfSlotRun(app, nil, run, nil); err == nil || strings.Contains(err.Error(), "limit_exceeded") {
			t.Errorf("%s with no signed-in user: %v", run, err)
		}
	}
}
