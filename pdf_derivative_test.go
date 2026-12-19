//go:build !cli

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func normalizedFixture(t *testing.T, source []byte) []byte {
	t.Helper()
	frame, err := encodePDFInspectRequest("pdf", source, true)
	if err != nil {
		t.Fatal(err)
	}
	var result bytes.Buffer
	if err := runPDFInspectWorker(bytes.NewReader(frame), &result); err != nil {
		t.Fatal(err)
	}
	out, err := decodeInspectOutput(result.Bytes(), "pdf", true)
	if err != nil || out.PageCount == 0 || len(out.Copy) == 0 {
		t.Fatalf("worker frame: %v", err)
	}
	assertPlainPDFCopy(t, out.Copy)
	if _, err := decodeInspectOutput(result.Bytes(), "pdf", false); err == nil {
		t.Fatal("unexpected PDF payload accepted")
	}
	if _, err := decodeInspectOutput(result.Bytes()[:result.Len()-1], "pdf", true); err == nil {
		t.Fatal("truncated PDF payload accepted")
	}
	return out.Copy
}

func TestPDFNormalizedCopyRetriedThenErased(t *testing.T) {
	app := pdfRecordTestApp(t)
	src := "uploads/private/secret.pdf"
	original := stampSignedFixturePDF()
	if err := os.WriteFile(filepath.Join(app.Dir, src), original, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := &FlowContext{App: app, Data: map[string]any{}, Session: &Session{UserID: 9, Role: "admin"}}
	step := &FlowStep{Name: "doc", Type: "inspect_private_upload", InspectPrivateUpload: &FlowInspectPrivateUpload{Kind: "pdf", SourcePath: src, Normalize: true}}
	if err := execStepInspectPrivateUpload(ctx, step); err == nil || !strings.Contains(err.Error(), "with.record") {
		t.Fatalf("unbound normalization: %v", err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(original))
	var path string
	for i := 0; i < 2; i++ {
		b := normalizedFixture(t, original)
		key, digest, err := savePrivateCopy(context.Background(), ctx, step, src, privateConversionScope("docs", "1"), sum, ".pdf", b, pdfStampMaxOutputBytes)
		if err != nil || key == src || digest != fmt.Sprintf("%x", sha256.Sum256(b)) || digest == sum || i == 1 && key != path {
			t.Fatalf("unstable derivative %q %s: %v", key, digest, err)
		}
		path = key
	}
	if got, err := os.ReadFile(filepath.Join(app.Dir, src)); err != nil || !bytes.Equal(got, original) {
		t.Fatal("source changed")
	}
	if person, ok := derivedTestPerson(t, app, path); !ok || person != 1 {
		t.Fatal("lost upload provenance")
	}
	if !derivedTestStored(app, path) {
		t.Fatal("missing before erasure")
	}
	deleteAccountPrivateUploads(context.Background(), app, 1, 0, "operator@example.com")
	if derivedTestStored(app, path) || derivedTestStored(app, src) {
		t.Fatal("file survived erasure")
	}
}

func TestPDFFlowRefusals(t *testing.T) {
	for _, tc := range []struct {
		cause  error
		status int
		code   string
	}{
		{errPDFSourceEncrypted, 422, "pdf_password_protected"}, {errPDFSourceSigned, 422, "pdf_signed"},
		{errPDFStampLimit, 422, "pdf_too_large"}, {ErrIngestTooLarge, 422, "pdf_too_large"},
		{errPDFFormAppearanceMissing, 422, "pdf_form_appearance_missing"}, {errPDFSourceUnreadable, 422, "pdf_unreadable"},
		{errPDFBusy, 503, "pdf_busy"}, {context.DeadlineExceeded, 503, "pdf_timeout"}, {errAppMCPPDFUnavailable, 503, "pdf_tools_unavailable"},
	} {
		w := httptest.NewRecorder()
		e := pdfFlowError(fmt.Errorf("private context: %w", tc.cause))
		if !answerPDFRefusal(w, e, "req") || !errors.Is(e, tc.cause) || w.Code != tc.status || (w.Header().Get("Retry-After") != "") != (tc.status == 503) || strings.Contains(w.Body.String(), "private context") {
			t.Fatalf("%s: %d %s", tc.code, w.Code, w.Body.String())
		}
		var payload map[string]string
		if json.Unmarshal(w.Body.Bytes(), &payload) != nil || payload["code"] != tc.code || payload["error"] != tc.code || payload["request_id"] != "req" {
			t.Fatalf("wrong body %s", w.Body.String())
		}
	}
	if answerPDFRefusal(httptest.NewRecorder(), context.DeadlineExceeded, "req") {
		t.Fatal("unrelated timeout remapped")
	}
}

func TestPDFOversizeHTTP(t *testing.T) {
	app := pdfRecordTestApp(t)
	if err := os.Truncate(filepath.Join(app.Dir, "uploads/private/secret.pdf"), pdfStampMaxInputBytes+1); err != nil {
		t.Fatal(err)
	}
	f := &Flow{Name: "inspect", Trigger: FlowTrigger{Type: "http", Method: "POST", Path: "/inspect"}, Steps: []FlowStep{{Name: "pdf", Type: "inspect_private_upload", InspectPrivateUpload: &FlowInspectPrivateUpload{SourcePath: "uploads/private/secret.pdf", Kind: "pdf"}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"}}}}
	w := httptest.NewRecorder()
	_ = executeFlowHTTP(app, f, w, httptest.NewRequest("POST", "/inspect", nil))
	if w.Code != 422 || !strings.Contains(w.Body.String(), "pdf_too_large") {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
}
