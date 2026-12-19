//go:build !cli

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// convertTestApp is an app whose docs row 1 (user 1) stores the private file
// uploads/private/<name> with the given bytes, and no Chrome: a conversion
// that passes every check stops at `unavailable_provider`.
func convertTestApp(t *testing.T, name string, data []byte) *App {
	t.Helper()
	app, _, cleanup := signedURLApp(t)
	t.Cleanup(cleanup)
	if err := EnsureUploadOwnersTable(app.DB); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	mustExecArgs(t, app.DB, `UPDATE docs SET file_url = ? WHERE id = 1`, "/uploads/private/"+name)
	realLocator := pdfChromeLocator
	pdfChromeLocator = func() string { return "" }
	t.Cleanup(func() { pdfChromeLocator = realLocator })
	return app
}

func convertTestStep(app *App, session *Session, name string) (*FlowContext, *FlowStep) {
	ctx := &FlowContext{App: app, Session: session, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	step := &FlowStep{Name: "out", Type: "convert_to_pdf", ConvertToPDF: &FlowPrivateConversion{SourcePath: "uploads/private/" + name}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"}}
	return ctx, step
}

// The Word reader runs in the app process, so the step parses only while it
// holds the app's file-work slot: with the slot held by another job it waits,
// whatever the document is.
func TestConvertToPDFParsesOnlyWhileHoldingTheFileWorkSlot(t *testing.T) {
	bomb := prefixedDOCX(t, strings.Repeat(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`, docxMaxPageBreaks+1), "")
	app := convertTestApp(t, "bomb.docx", bomb)
	release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
	if !ok {
		t.Fatal("the file-work slot is not free")
	}
	held := true
	defer func() {
		if held {
			release()
		}
	}()
	ctx, step := convertTestStep(app, nil, "bomb.docx")
	done := make(chan error, 1)
	go func() { done <- execStepConvertToPDF(ctx, step) }()
	select {
	case err := <-done:
		t.Fatalf("with the app's file-work slot held by another job the step read and parsed the document and answered %v", err)
	case <-time.After(750 * time.Millisecond):
	}
	held = false
	release()
	select {
	case err := <-done:
		if err == nil || err.Error() != "convert_to_pdf: limit_exceeded" {
			t.Fatalf("a document of %d page breaks, once the slot was free: %v", docxMaxPageBreaks+1, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the step did not run once the slot was free")
	}
	// The slot is free again after the step.
	again, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
	if !ok {
		t.Fatal("the step kept the file-work slot")
	}
	again()
}

// A signed-in user with no extractor time left is refused before the document
// is parsed, and the parse itself is charged to that budget.
func TestConvertToPDFChecksTheBudgetBeforeParsing(t *testing.T) {
	app := convertTestApp(t, "broken.docx", []byte("PK\x03\x04 not a package"))
	session := &Session{UserID: 1, Role: "user"}
	key := extractTextBudgetKey(app.Dir, session.UserID)
	t.Cleanup(func() {
		extractTextBudgets.Lock()
		delete(extractTextBudgets.users, key)
		extractTextBudgets.Unlock()
	})
	used := func() time.Duration {
		extractTextBudgets.Lock()
		defer extractTextBudgets.Unlock()
		if u := extractTextBudgets.users[key]; u != nil {
			return u.used
		}
		return 0
	}
	ctx, step := convertTestStep(app, session, "broken.docx")
	if err := execStepConvertToPDF(ctx, step); err == nil || err.Error() != "convert_to_pdf: unsupported_file" {
		t.Fatalf("a broken document with budget left: %v", err)
	}
	if used() <= 0 {
		t.Errorf("reading a document that failed was not charged to the user's extractor time")
	}
	extractTextBudgetSpend(key, time.Now(), extractTextUserBudget)
	ctx, step = convertTestStep(app, session, "broken.docx")
	if err := execStepConvertToPDF(ctx, step); err == nil || err.Error() != "convert_to_pdf: limit_exceeded" {
		t.Fatalf("a user with no extractor time left had the document parsed: %v, want convert_to_pdf: limit_exceeded", err)
	}
}

// convertTestWorker replaces the conversion's renderer and PDF worker: the
// render answers pdf, and the worker answers inspect.
func convertTestWorker(t *testing.T, pdf []byte, available bool, inspect func(context.Context, []byte) (privateUploadInspection, error)) (rendered, inspected *int) {
	t.Helper()
	rendered, inspected = new(int), new(int)
	realRender, realAvailable, realInspect := convertRenderPDF, convertPDFWorkerAvailable, convertInspectPDF
	t.Cleanup(func() {
		convertRenderPDF, convertPDFWorkerAvailable, convertInspectPDF = realRender, realAvailable, realInspect
	})
	convertRenderPDF = func(context.Context, []byte) ([]byte, error) {
		*rendered++
		return pdf, nil
	}
	convertPDFWorkerAvailable = func(string) bool { return available }
	convertInspectPDF = func(ctx context.Context, appDir, kind string, source []byte) (privateUploadInspection, error) {
		*inspected++
		if kind != "pdf" || !bytes.Equal(source, pdf) {
			t.Errorf("the worker was asked for kind %q of %d bytes", kind, len(source))
		}
		return inspect(ctx, source)
	}
	return rendered, inspected
}

// The printed PDF is Chrome's output for an untrusted document: its page
// count is read by the sandboxed PDF worker, never by pdfcpu in this process.
// These bytes are no PDF at all, so an in-process read of them fails.
func TestConvertToPDFReadsThePageCountInTheSandboxedWorker(t *testing.T) {
	app := convertTestApp(t, "report.docx", docxTestPackage(t))
	printed := []byte("%PDF-1.7 what Chrome printed; pdfcpu in this process must never see it")
	rendered, inspected := convertTestWorker(t, printed, true, func(context.Context, []byte) (privateUploadInspection, error) {
		return privateUploadInspection{Kind: "pdf", PageCount: 2, Pages: make([]pdfPageGeometry, 2)}, nil
	})
	ctx, step := convertTestStep(app, &Session{UserID: 1, Role: "user"}, "report.docx")
	if err := execStepConvertToPDF(ctx, step); err != nil {
		t.Fatalf("the step read the printed PDF itself instead of asking the worker: %v", err)
	}
	out, _ := ctx.Data["out"].(map[string]any)
	if out["page_count"] != 2 || *rendered != 1 || *inspected != 1 {
		t.Errorf("output %v after %d render(s) and %d worker inspection(s)", out, *rendered, *inspected)
	}
	stored, err := os.ReadFile(filepath.Join(app.Dir, filepath.FromSlash(fmt.Sprint(out["path"]))))
	if err != nil || !bytes.Equal(stored, printed) {
		t.Errorf("stored output: %v", err)
	}
}

// The worker's failures answer the step's fixed codes, as for the other steps
// that use it, and a host that cannot run the worker is refused before Chrome
// is started.
func TestConvertToPDFWorkerFailuresAreFixedCodes(t *testing.T) {
	printed := []byte("%PDF-1.7 printed")
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"over the page or size limit":        {errPDFStampLimit, "convert_to_pdf: limit_exceeded"},
		"worker could not run or was killed": {errAppMCPPDFUnavailable, "convert_to_pdf: unavailable_provider"},
		"worker timed out":                   {context.DeadlineExceeded, "convert_to_pdf: timeout"},
		"not a PDF the worker reads":         {errPDFSourceUnreadable, "convert_to_pdf: render_failed"},
		"an encrypted print":                 {errPDFSourceEncrypted, "convert_to_pdf: render_failed"},
	} {
		app := convertTestApp(t, "report.docx", docxTestPackage(t))
		convertTestWorker(t, printed, true, func(context.Context, []byte) (privateUploadInspection, error) {
			return privateUploadInspection{}, tc.err
		})
		ctx, step := convertTestStep(app, nil, "report.docx")
		err := execStepConvertToPDF(ctx, step)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
		if entries, _ := os.ReadDir(filepath.Join(app.Dir, "uploads", "private", "__converted__")); len(entries) != 0 {
			t.Errorf("%s: an output was stored", name)
		}
	}
	app := convertTestApp(t, "report.docx", docxTestPackage(t))
	rendered, inspected := convertTestWorker(t, printed, false, func(context.Context, []byte) (privateUploadInspection, error) {
		return privateUploadInspection{Kind: "pdf", PageCount: 1, Pages: make([]pdfPageGeometry, 1)}, nil
	})
	ctx, step := convertTestStep(app, nil, "report.docx")
	if err := execStepConvertToPDF(ctx, step); err == nil || err.Error() != "convert_to_pdf: unavailable_provider" {
		t.Errorf("a host without the PDF worker: %v", err)
	}
	if *rendered != 0 || *inspected != 0 {
		t.Errorf("a host without the PDF worker still ran Chrome (%d) or the worker (%d)", *rendered, *inspected)
	}
}

// A run that waits for the file-work slot holds nothing: the source is read
// once the slot is taken. Data-event flows start up to 32 runs at once, and
// 32 sources of 25 MiB read before the wait would all be held in memory
// together. Here the file is removed while the step waits, so a step that had
// already read it would go on with its bytes.
func TestConvertToPDFReadsItsSourceOnlyWhileHoldingTheFileWorkSlot(t *testing.T) {
	app := convertTestApp(t, "report.docx", docxTestPackage(t))
	release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
	if !ok {
		t.Fatal("the file-work slot is not free")
	}
	ctx, step := convertTestStep(app, nil, "report.docx")
	done := make(chan error, 1)
	go func() { done <- execStepConvertToPDF(ctx, step) }()
	select {
	case err := <-done:
		release()
		t.Fatalf("the step did not wait for the slot: %v", err)
	case <-time.After(750 * time.Millisecond):
	}
	if err := os.Remove(filepath.Join(app.Dir, "uploads", "private", "report.docx")); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	select {
	case err := <-done:
		if err == nil || err.Error() != "convert_to_pdf: unsupported_file" {
			t.Fatalf("the step answered %v for a file removed while it waited: it had read the source before it held the slot (want convert_to_pdf: unsupported_file)", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the step did not run once the slot was free")
	}
}

// The conversion's check of the PDF worker before Chrome starts keeps its
// verdict: one probe (a start of this binary) serves the conversions of the
// next ten minutes, an unavailable worker is asked again after a minute.
func TestConvertToPDFKeepsThePDFWorkerVerdict(t *testing.T) {
	realProbe := convertPDFWorkerProbe
	t.Cleanup(func() { convertPDFWorkerProbe = realProbe })
	probes, available := 0, true
	convertPDFWorkerProbe = func(string) bool { probes++; return available }
	dir := t.TempDir()
	t.Cleanup(func() { convertWorkerVerdicts.Delete(dir) })
	for i := 0; i < 5; i++ {
		if !convertPDFWorkerVerdict(dir) {
			t.Fatal("an available worker was reported unavailable")
		}
	}
	if probes != 1 {
		t.Errorf("5 conversions ran %d probes, want 1", probes)
	}
	if other := t.TempDir(); !convertPDFWorkerVerdict(other) || probes != 2 {
		t.Errorf("another app's verdict was not its own probe (%d probes)", probes)
	}
	// Past its lifetime a verdict is asked for again, and a change is seen.
	convertWorkerVerdicts.Store(dir, convertWorkerVerdict{available: true, at: time.Now().Add(-convertWorkerAvailableFor - time.Second)})
	available = false
	if convertPDFWorkerVerdict(dir) || convertPDFWorkerVerdict(dir) || probes != 3 {
		t.Errorf("an expired verdict was kept, or an unavailable one not kept (%d probes)", probes)
	}
	convertWorkerVerdicts.Store(dir, convertWorkerVerdict{available: false, at: time.Now().Add(-convertWorkerUnavailableFor - time.Second)})
	available = true
	if !convertPDFWorkerVerdict(dir) || probes != 4 {
		t.Errorf("an unavailable worker was not asked again after its minute (%d probes)", probes)
	}
}
