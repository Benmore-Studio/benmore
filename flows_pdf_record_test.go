//go:build !cli

package main

// `with.record` on `run: inspect_private_upload` and `run:
// render_pdf_signatures`: the uploader rule of serve_file. With a record, a
// file the row does not vouch for is refused; without one the file is read
// and a log line names a file the caller did not upload.

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pdfRecordTestApp is an app where user 1 uploaded uploads/private/secret.pdf
// and stores it in docs row 1, and user 2 copied the reference into docs row 2
// (auto-CRUD lets a user store any text in a row of their own).
func pdfRecordTestApp(t *testing.T) *App {
	t.Helper()
	app, _, cleanup := signedURLApp(t)
	t.Cleanup(cleanup)
	if err := EnsureUploadOwnersTable(app.DB); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/secret.pdf', 1)`)
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (2, 2, '/uploads/private/secret.pdf')`)
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (3, 2, '/uploads/private/other.pdf')`)
	unvouchedUploadLogged.Delete(app.Dir)
	return app
}

const (
	// What each step answers once it has read the file: the file is a .pdf
	// inspected as a png, and the render's hash is not the file's.
	pdfRecordInspectRead = "inspect_private_upload kind does not match the private file extension"
	pdfRecordRenderRead  = "render_pdf_signatures source hash does not match the approved source snapshot"
)

func pdfRecordRun(app *App, session *Session, run string, record *FlowUploadRecord) string {
	ctx := &FlowContext{App: app, Session: session, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	var err error
	if run == "inspect_private_upload" {
		err = execStepInspectPrivateUpload(ctx, &FlowStep{Name: "pdf", Type: run, UploadRecord: record,
			InspectPrivateUpload: &FlowInspectPrivateUpload{SourcePath: "/uploads/private/secret.pdf", Kind: "png"}})
	} else {
		err = execStepRenderPDFSignatures(ctx, &FlowStep{Name: "out", Type: run, UploadRecord: record,
			RenderPDFSignatures: &FlowRenderPDFSignatures{SourcePath: "/uploads/private/secret.pdf", SourceSHA256: strings.Repeat("0", 64), PlacementsJSON: "[]"}})
	}
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func TestPDFStepsEnforceTheUploaderRuleWithARecord(t *testing.T) {
	app := pdfRecordTestApp(t)
	owner, other := &Session{UserID: 1, Role: "user"}, &Session{UserID: 2, Role: "user"}
	rec := func(table, id string) *FlowUploadRecord { return &FlowUploadRecord{Table: table, ID: id} }
	for run, read := range map[string]string{"inspect_private_upload": pdfRecordInspectRead, "render_pdf_signatures": pdfRecordRenderRead} {
		cases := []struct {
			name    string
			session *Session
			record  *FlowUploadRecord
			want    string // the whole answer, or what a refusal holds
			refused bool
		}{
			{"the uploader, through the row that stores the file", owner, rec("docs", "1"), read, false},
			{"another user who copied the reference into a row of their own", other, rec("docs", "2"), "this record does not own the file", true},
			{"no signed-in caller, the uploader's row (a schedule)", nil, rec("docs", "1"), read, false},
			{"no signed-in caller, the copied reference", nil, rec("docs", "2"), "this record does not own the file", true},
			{"a row that stores another file", owner, rec("docs", "3"), "the `record:` row does not reference this file", true},
			{"a row that does not exist", owner, rec("docs", "999"), "the `record:` row does not reference this file", true},
			{"a table the app does not have", owner, rec("nope", "1"), "`record:` must name a table of this app", true},
			{"a framework table", owner, rec("_benmore_upload_owners", "1"), "`record:` must name a table of this app", true},
			{"a record with no id", owner, rec("docs", ""), "`record:` must name a table of this app", true},
		}
		for _, tc := range cases {
			got := pdfRecordRun(app, tc.session, run, tc.record)
			if tc.refused {
				if !strings.HasPrefix(got, run+" refused: ") || !strings.Contains(got, tc.want) {
					t.Errorf("%s, %s: %q, want a refusal holding %q before the file is read", run, tc.name, got, tc.want)
				}
			} else if got != tc.want {
				t.Errorf("%s, %s: %q, want the file read (%q)", run, tc.name, got, tc.want)
			}
		}
	}
	// An admin's upload is vouched by any row that references it, as for serve_file.
	mustExec(t, app.DB, `UPDATE _benmore_upload_owners SET uploader_admin = 1, user_id = 9 WHERE path = 'private/secret.pdf'`)
	if got := pdfRecordRun(app, other, "inspect_private_upload", rec("docs", "2")); got != pdfRecordInspectRead {
		t.Errorf("a file an admin attached, read through a row that references it: %q", got)
	}
}

// Without `record:` both steps read the file and write the log line
// serve_file writes when the caller did not upload it.
func TestPDFStepsWithoutARecordStillReadAndLogAFileTheCallerDidNotUpload(t *testing.T) {
	for run, read := range map[string]string{"inspect_private_upload": pdfRecordInspectRead, "render_pdf_signatures": pdfRecordRenderRead} {
		app := pdfRecordTestApp(t)
		var logged bytes.Buffer
		log.SetOutput(&logged)
		got := pdfRecordRun(app, &Session{UserID: 2, Role: "user"}, run, nil)
		again := pdfRecordRun(app, &Session{UserID: 2, Role: "user"}, run, nil)
		log.SetOutput(os.Stderr)
		if got != read || again != read {
			t.Errorf("%s with no record: %q then %q, want the file read (%q)", run, got, again, read)
		}
		line := run + " [" + filepath.Base(app.Dir) + "]: acted on uploads/private/secret.pdf, a private file the caller did not upload, with no `record:` naming the row that owns it."
		if n := strings.Count(logged.String(), line); n != 1 {
			t.Errorf("%s with no record: the log line was written %d times, want once (throttled per app):\n%s", run, n, logged.String())
		}
		// The uploader's own read logs nothing.
		unvouchedUploadLogged.Delete(app.Dir)
		logged.Reset()
		log.SetOutput(&logged)
		got = pdfRecordRun(app, &Session{UserID: 1, Role: "user"}, run, nil)
		log.SetOutput(os.Stderr)
		if got != read || strings.Contains(logged.String(), "did not upload") {
			t.Errorf("%s with no record, by the uploader: %q, log %q", run, got, logged.String())
		}
	}
}

// A signature image is not covered by the render step's `record:` (that row
// stores the source PDF): it is never refused by it, and a read of an image
// the caller did not upload writes the same log line.
func TestRenderPDFSignaturesRecordCoversTheSourceNotTheSignatureImages(t *testing.T) {
	app := pdfRecordTestApp(t)
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/sig.png', 7)`)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	got := pdfStepUploadRefusal(&FlowContext{App: app, Session: &Session{UserID: 1}}, "render_pdf_signatures", nil, "uploads/private/sig.png")
	log.SetOutput(os.Stderr)
	if got != "" {
		t.Errorf("a signature image the caller did not upload was refused: %q", got)
	}
	if !strings.Contains(logged.String(), "render_pdf_signatures ["+filepath.Base(app.Dir)+"]: acted on uploads/private/sig.png, a private file the caller did not upload") {
		t.Errorf("no log line for the signature image: %q", logged.String())
	}
	// A reference the reader refuses is left to the reader and its error.
	for _, raw := range []string{"", "uploads/public.png", "uploads/private/../x.png", "https://example.test/uploads/private/sig.png", "uploads/private/mcp-artifacts/artifact_1.png"} {
		if got := pdfStepUploadRefusal(&FlowContext{App: app}, "render_pdf_signatures", &FlowUploadRecord{Table: "docs", ID: "1"}, raw); got != "" {
			t.Errorf("reference %q: %q, want it left to the reader", raw, got)
		}
	}
}

func TestPDFStepRecordParsesAndIsCheckedAtWriteTimeAndByCheck(t *testing.T) {
	steps := convertGHASteps([]FlowStepGHA{
		{ID: "pdf", Run: "inspect_private_upload", With: map[string]any{"source_path": "${{ steps.doc.outputs.first.file_url }}", "kind": "pdf", "record": map[string]any{"table": "docs", "id": "${{ steps.doc.outputs.first.id }}"}}},
		{ID: "out", Run: "render_pdf_signatures", With: map[string]any{"source_path": "x", "source_sha256": "y", "placements_json": "[]", "record": map[string]any{"table": "docs", "id": 7}}},
		{ID: "bare", Run: "inspect_private_upload", With: map[string]any{"source_path": "x", "kind": "pdf"}},
	})
	if len(steps) != 3 || steps[0].UploadRecord == nil || steps[0].UploadRecord.Table != "docs" || !strings.Contains(steps[0].UploadRecord.ID, "doc") ||
		steps[1].UploadRecord == nil || steps[1].UploadRecord.ID != "7" || steps[2].UploadRecord != nil {
		t.Fatalf("`with.record` did not parse: %+v", steps)
	}
	async := "on:\n  request: { method: POST, path: /sign, auth: required, mode: async }\njobs:\n  j:\n    steps:\n" +
		"      - id: doc\n        run: sql\n        query: SELECT id, file_url FROM docs WHERE id = :id AND user_id = :user_id\n"
	step := func(run, with string) string {
		return "      - id: out\n        run: " + run + "\n        with: " + with + "\n"
	}
	record := `record: { table: docs, id: "${{ steps.doc.outputs.first.id }}" }`
	cases := []struct {
		name, src string
		refused   string // "" = accepted
	}{
		{"normalize with a record", async + step("inspect_private_upload", "{ source_path: x, kind: pdf, normalize: true, "+record+" }"), ""},
		{"normalize needs a record", async + step("inspect_private_upload", "{ source_path: x, kind: pdf, normalize: true }"), "with.normalize"},
		{"normalize needs boolean", async + step("inspect_private_upload", "{ source_path: x, kind: pdf, normalize: 'true', "+record+" }"), "with.normalize"},
		{"normalize rejects png", async + step("inspect_private_upload", "{ source_path: x, kind: png, normalize: true, "+record+" }"), "with.normalize"},
		{"inspect with a record", async + step("inspect_private_upload", `{ source_path: "${{ steps.doc.outputs.first.file_url }}", kind: pdf, `+record+` }`), ""},
		{"inspect without a record", async + step("inspect_private_upload", `{ source_path: "${{ steps.doc.outputs.first.file_url }}", kind: pdf }`), ""},
		{"render with a record", async + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]", `+record+` }`), ""},
		{"render without a record", async + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]" }`), ""},
		{"inspect, templated record table", async + step("inspect_private_upload", `{ source_path: "x", kind: pdf, record: { table: "${{ table }}", id: 1 } }`), "must be a literal table name"},
		{"render, templated record table", async + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]", record: { table: "${{ table }}", id: 1 } }`), "must be a literal table name"},
		{"inspect, unknown record key", async + step("inspect_private_upload", `{ source_path: "x", kind: pdf, record: { table: docs, id: 1, column: file_url } }`), "with.record.column"},
		{"render, record with no id", async + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]", record: { table: docs } }`), "has no `id:`"},
		{"render, record and a flatten that is no boolean", async + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]", flatten: "yes", `+record+` }`), "must be true or false"},
		{"inspect, a key that is still unknown", async + step("inspect_private_upload", `{ source_path: "x", kind: pdf, owner: 1 }`), "owner"},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		for name, content := range map[string]string{
			"app.yaml":      "name: records\n",
			"schema.prisma": "model docs {\n  id Int @id @default(autoincrement())\n  user_id Int?\n  file_url String?\n}\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(dir, "flows"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "flows", "sign.yaml"), []byte(tc.src), 0o644); err != nil {
			t.Fatal(err)
		}
		gate := ValidateOnWriteIn(dir, "flows/sign.yaml", tc.src)
		var check []string
		for _, f := range runCheck(dir, "", false).Findings {
			if f.Severity == "error" && strings.Contains(f.File, "flows") {
				check = append(check, f.Message)
			}
		}
		checkText := strings.Join(check, "\n")
		switch {
		case tc.refused == "" && (gate != "" || len(check) > 0):
			t.Errorf("%s: should be accepted; write gate %q; check %q", tc.name, gate, checkText)
		case tc.refused != "" && (!strings.Contains(gate, tc.refused) || !strings.Contains(checkText, tc.refused)):
			t.Errorf("%s: want %q from the write gate and from check; write gate %q; check %q", tc.name, tc.refused, gate, checkText)
		}
	}
}
