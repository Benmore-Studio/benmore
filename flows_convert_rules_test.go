//go:build !cli

package main

// The rules `run: convert_to_pdf` and `run: export_docx` keep around the
// conversion itself: which references they read, where an output is stored,
// what the write gate and `benmore check` accept, what the print may reach,
// and that no tool text reaches an output.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every reference a conversion step must not read, and the caller check for a
// reference a request chose.
func TestConvertToPDFReadsOnlyAPrivateUploadItsRecordVouchesFor(t *testing.T) {
	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	if err := EnsureUploadOwnersTable(app.DB); err != nil {
		t.Fatal(err)
	}
	docx := docxTestPackage(t)
	write := func(rel string) {
		t.Helper()
		full := filepath.Join(app.Dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, docx, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("uploads/private/report.docx")
	write("uploads/public.docx")
	write("uploads/private/mcp-artifacts/artifact_1.docx")
	write("outside.docx")
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/report.docx', 1)`)
	mustExec(t, app.DB, `CREATE TABLE _benmore_users (id INTEGER PRIMARY KEY, email TEXT, avatar TEXT)`)
	mustExec(t, app.DB, `INSERT INTO _benmore_users (id, email, avatar) VALUES (1, 'a@b.test', '/uploads/private/report.docx')`)
	set := func(id int, user int, ref string) {
		mustExec(t, app.DB, fmt.Sprintf(`INSERT OR REPLACE INTO docs (id, user_id, file_url) VALUES (%d, %d, '%s')`, id, user, ref))
	}
	realLocator := pdfChromeLocator
	pdfChromeLocator = func() string { return "" } // a step that passes every check stops at "no Chrome"
	defer func() { pdfChromeLocator = realLocator }()
	const reached = "convert_to_pdf: unavailable_provider"
	run := func(session *Session, source string, record *FlowUploadRecord, requestChose bool) string {
		ctx := &FlowContext{App: app, Session: session, Data: map[string]any{"path": source}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
		tmpl := source
		if requestChose {
			ctx.RequestKeys = map[string]bool{"path": true}
			tmpl = "{{path}}"
		}
		step := &FlowStep{Name: "out", Type: "convert_to_pdf", ConvertToPDF: &FlowPrivateConversion{SourcePath: tmpl}, UploadRecord: record}
		err := execStepConvertToPDF(ctx, step)
		if err == nil {
			return "ok"
		}
		return err.Error()
	}
	owner, other := &Session{UserID: 1, Role: "user"}, &Session{UserID: 2, Role: "user"}
	rec := func(table, id string) *FlowUploadRecord { return &FlowUploadRecord{Table: table, ID: id} }
	cases := []struct {
		name, source string
		store        string // what row 1 of docs holds ("" = the source itself)
		session      *Session
		record       *FlowUploadRecord
		requestChose bool
		wantReached  bool
	}{
		{"own private file, own row", "uploads/private/report.docx", "", owner, rec("docs", "1"), false, true},
		{"own private file, leading slash", "/uploads/private/report.docx", "", owner, rec("docs", "1"), false, true},
		{"request-chosen, own row", "uploads/private/report.docx", "", owner, rec("docs", "1"), true, true},
		{"request-chosen, another user's row (owner-scoped table)", "uploads/private/report.docx", "", other, rec("docs", "1"), true, false},
		{"request-chosen, no signed-in caller", "uploads/private/report.docx", "", nil, rec("docs", "1"), true, false},
		{"public upload", "uploads/public.docx", "", owner, rec("docs", "1"), false, false},
		{"file outside uploads", "outside.docx", "", owner, rec("docs", "1"), false, false},
		{"absolute path", "/etc/hosts.docx", "", owner, rec("docs", "1"), false, false},
		{"dot-dot out of private", "uploads/private/../public.docx", "", owner, rec("docs", "1"), false, false},
		{"dot-dot out of uploads", "uploads/private/../../outside.docx", "", owner, rec("docs", "1"), false, false},
		{"percent-encoded dot-dot", "uploads/private/%2e%2e/public.docx", "", owner, rec("docs", "1"), false, false},
		{"backslash", `uploads\private\report.docx`, "", owner, rec("docs", "1"), false, false},
		{"other letter case of the private folder", "uploads/PRIVATE/report.docx", "", owner, rec("docs", "1"), false, false},
		{"doubled slash", "uploads/private//report.docx", "", owner, rec("docs", "1"), false, false},
		{"query string", "uploads/private/report.docx?x=1", "", owner, rec("docs", "1"), false, false},
		{"file: URL", "file:///" + filepath.ToSlash(filepath.Join(app.Dir, "uploads/private/report.docx")), "", owner, rec("docs", "1"), false, false},
		{"another site's URL", "https://media.example.test/private/other-app/uploads/private/report.docx", "", owner, rec("docs", "1"), false, false},
		{"connector artifact storage", "uploads/private/mcp-artifacts/artifact_1.docx", "", owner, rec("docs", "1"), false, false},
		{"record in a framework table", "uploads/private/report.docx", "", owner, rec("_benmore_users", "1"), false, false},
		{"record table that does not exist", "uploads/private/report.docx", "", owner, rec("nope", "1"), false, false},
		{"record table with SQL in its name", "uploads/private/report.docx", "", owner, rec(`docs" --`, "1"), false, false},
		{"record id with SQL in it", "uploads/private/report.docx", "", owner, rec("docs", "1 OR 1=1"), false, false},
		{"row that names another file", "uploads/private/report.docx", "/uploads/private/else.docx", owner, rec("docs", "1"), false, false},
	}
	for _, tc := range cases {
		store := tc.store
		if store == "" {
			store = tc.source
		}
		set(1, 1, strings.ReplaceAll(store, "'", "''"))
		got := run(tc.session, tc.source, tc.record, tc.requestChose)
		if (got == reached) != tc.wantReached {
			t.Errorf("%s: got %q, reached the converter=%v, want %v", tc.name, got, got == reached, tc.wantReached)
		}
	}
	// Another user's upload, referenced from the attacker's own row.
	set(1, 1, "/uploads/private/report.docx")
	set(2, 2, "/uploads/private/report.docx")
	if got := run(other, "uploads/private/report.docx", rec("docs", "2"), true); got == reached || !strings.Contains(got, "does not own the file") {
		t.Errorf("user 2 converted user 1's upload through a row of their own: %q", got)
	}
	if entries, _ := os.ReadDir(filepath.Join(app.Dir, "uploads", "private", "__converted__")); len(entries) != 0 {
		t.Errorf("a refused or unfinished step wrote %d outputs", len(entries))
	}
}

// Where an output is stored: one object per record, input and output, with
// the run's user recorded, and a record id never becomes a path.
func TestConversionOutputIsStoredUnderItsRecordAndNeverReplaced(t *testing.T) {
	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	if err := EnsureUploadOwnersTable(app.DB); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"1", "../../../etc", "a/b", "..", ".", "", strings.Repeat("9", 65), "A B", "x\x00y", "é", `a\b`, "%2e%2e", "1.0"} {
		scope := privateConversionScope("docs", id)
		seg := strings.TrimPrefix(scope, "docs/")
		if strings.ContainsAny(seg, `/\.%`) || seg == "" || strings.Count(scope, "/") != 1 || len(seg) > 64 {
			t.Errorf("record id %q became the path segment %q", id, seg)
		}
	}
	if privateConversionScope("docs", "a/b") == privateConversionScope("docs", "a_b") || privateConversionScope("docs", "A") == privateConversionScope("docs", "a") {
		t.Errorf("two record ids share a scope")
	}
	save := func(session *Session, scope, sourceSHA string, output []byte) (string, string, error) {
		ctx := &FlowContext{App: app, Session: session, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
		return savePrivateConversionOutput(ctx, &FlowStep{Name: "out", Type: "export_docx"}, "uploads/private/secret.pdf", scope, sourceSHA, ".docx", output, 1<<20)
	}
	sha := strings.Repeat("ab", 32)
	p1, s1, err := save(&Session{UserID: 7, Role: "user", GroupID: "g1"}, privateConversionScope("docs", "1"), sha, []byte("output one"))
	if err != nil {
		t.Fatal(err)
	}
	p2, _, err := save(&Session{UserID: 8, Role: "user", GroupID: "g2"}, privateConversionScope("docs", "2"), sha, []byte("output one"))
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 || !strings.HasPrefix(p1, "uploads/private/__converted__/docs/1/"+sha+"/"+s1) {
		t.Errorf("paths %q %q", p1, p2)
	}
	var uid int64
	var group string
	if err := app.DB.QueryRow(`SELECT user_id, group_id FROM _benmore_upload_owners WHERE path = ?`, strings.TrimPrefix(p1, "uploads/")).Scan(&uid, &group); err != nil || uid != 7 || group != "g1" {
		t.Errorf("uploader of %s: user %d group %q (%v)", p1, uid, group, err)
	}
	// A second run by another user with the same record, input and output
	// reuses the object and leaves its recorded uploader alone.
	p3, _, err := save(&Session{UserID: 9, Role: "user", GroupID: "g9"}, privateConversionScope("docs", "1"), sha, []byte("output one"))
	if err != nil || p3 != p1 {
		t.Fatalf("repeat: %q %v", p3, err)
	}
	if err := app.DB.QueryRow(`SELECT user_id FROM _benmore_upload_owners WHERE path = ?`, strings.TrimPrefix(p1, "uploads/")).Scan(&uid); err != nil || uid != 7 {
		t.Errorf("a repeat by another user changed the recorded uploader to %d (%v)", uid, err)
	}
	// A run with no signed-in user records no uploader.
	p4, _, err := save(nil, privateConversionScope("docs", "3"), sha, []byte("scheduled output"))
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_upload_owners WHERE path = ?`, strings.TrimPrefix(p4, "uploads/")).Scan(&n); err != nil || n != 0 {
		t.Errorf("a run with no signed-in user recorded %d uploader rows (%v)", n, err)
	}
	// An object already at the output's name with other bytes is never replaced.
	full := filepath.Join(app.Dir, filepath.FromSlash(p1))
	if err := os.WriteFile(full, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := save(&Session{UserID: 7}, privateConversionScope("docs", "1"), sha, []byte("output one")); err == nil || err.Error() != "export_docx: storage_failed" {
		t.Errorf("an object with the output's name and other bytes: %v", err)
	}
	if b, _ := os.ReadFile(full); string(b) != "tampered" {
		t.Errorf("the existing object was rewritten")
	}
}

// The write gate (write_file / push) and `benmore check` on the conversion
// steps.
func TestConversionStepsWriteGateAndCheckAgree(t *testing.T) {
	async := "on:\n  request: { method: POST, path: /convert, auth: required, mode: async }\njobs:\n  j:\n    steps:\n"
	step := func(run, with string) string {
		return "      - id: out\n        run: " + run + "\n        with: " + with + "\n"
	}
	good := `{ source_path: "${{ steps.doc.outputs.first.file_url }}", record: { table: docs, id: "${{ steps.doc.outputs.first.id }}" } }`
	lookup := "      - id: doc\n        run: sql\n        query: SELECT id, file_url FROM docs WHERE id = :id AND user_id = :user_id\n"
	cases := []struct {
		name, src string
		refused   string // "" = accepted
	}{
		{"convert_to_pdf, async, record", async + lookup + step("convert_to_pdf", good), ""},
		{"export_docx, async, record", async + lookup + step("export_docx", good), ""},
		{"schedule", "on:\n  schedule: { cron: \"*/5 * * * *\" }\njobs:\n  j:\n    steps:\n" + strings.ReplaceAll(lookup, " WHERE id = :id AND user_id = :user_id", " LIMIT 1") + step("convert_to_pdf", good), ""},
		{"synchronous request flow", strings.Replace(async, ", mode: async", "", 1) + lookup + step("convert_to_pdf", good), "can take minutes"},
		{"transaction", strings.Replace(async, "mode: async", "mode: async, transaction: true", 1) + lookup + step("export_docx", good), "transaction: true"},
		{"no record", async + lookup + step("convert_to_pdf", `{ source_path: "${{ steps.doc.outputs.first.file_url }}" }`), "needs `with.record"},
		{"no source_path", async + lookup + step("export_docx", `{ record: { table: docs, id: 1 } }`), "needs `with.source_path`"},
		{"templated record table", async + lookup + step("convert_to_pdf", `{ source_path: "${{ steps.doc.outputs.first.file_url }}", record: { table: "${{ table }}", id: 1 } }`), "must be a literal table name"},
		{"unknown with key", async + lookup + step("convert_to_pdf", `{ source_path: "x", output_path: "uploads/private/a.pdf", record: { table: docs, id: 1 } }`), "output_path"},
		{"unknown record key", async + lookup + step("convert_to_pdf", `{ source_path: "x", record: { table: docs, id: 1, column: file_url } }`), "with.record.column"},
		{"ocr key on export_docx", async + lookup + step("export_docx", `{ source_path: "x", ocr: false, record: { table: docs, id: 1 } }`), "ocr"},
		{"render_pdf_signatures flatten not a boolean", async + lookup + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]", flatten: "yes" }`), "must be true or false"},
		{"render_pdf_signatures unknown key", async + lookup + step("render_pdf_signatures", `{ source_path: "x", source_sha256: "y", placements_json: "[]", output: "z" }`), "output"},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		for name, content := range map[string]string{
			"app.yaml":      "name: conversion\n",
			"schema.prisma": "model docs {\n  id Int @id @default(autoincrement())\n  user_id Int?\n  file_url String?\n}\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(dir, "flows"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "flows", "convert.yaml"), []byte(tc.src), 0o644); err != nil {
			t.Fatal(err)
		}
		gate := ValidateOnWriteIn(dir, "flows/convert.yaml", tc.src)
		var check []string
		for _, f := range runCheck(dir, "", false).Findings {
			if f.Severity == "error" && strings.Contains(f.File, "flows") {
				check = append(check, f.Message)
			}
		}
		checkText := strings.Join(check, "\n")
		gateRefused, checkRefused := gate != "", len(check) > 0
		switch {
		case tc.refused == "" && (gateRefused || checkRefused):
			t.Errorf("%s: should be accepted; write gate %q; check %q", tc.name, gate, checkText)
		case tc.refused != "" && (!strings.Contains(gate, tc.refused) || !strings.Contains(checkText, tc.refused)):
			t.Errorf("%s: want %q from both; write gate %q; check %q", tc.name, tc.refused, gate, checkText)
		}
	}
	// The command runtime refuses both steps in every phase.
	for _, run := range []string{"convert_to_pdf", "export_docx"} {
		if err := validateAppMCPCommandRuntimeSteps([]FlowStep{{Name: "x", Type: run}}, "execute", nil); err == nil {
			t.Errorf("an approved command may hold a %s step", run)
		}
	}
}

// Tool text that reaches an output: version strings and the worker's refusal line.
func TestDocumentToolTextNeverReachesAnOutput(t *testing.T) {
	for in, want := range map[string]string{
		"pdftotext version 22.02.0\nCopyright":                              "22.02.0",
		"pdftotext version 22.02.0<script>alert(1)</script>":                "",
		"pdftotext version " + strings.Repeat("9", 33):                      "",
		"pdftotext version 1.0\"; DROP TABLE x; --":                         "1.0\";",
		"junk\npdftotext version 24.02.0-ubuntu1 extra words":               "24.02.0-ubuntu1",
		"pdftotext version \x1b[31m1.0":                                     "",
		"Syntax Error: pdftotext version 9.9 (text from inside a document)": "",
	} {
		got := appMCPPDFParseVersion(in, "pdftotext version ")
		if in == "pdftotext version 1.0\"; DROP TABLE x; --" {
			want = "" // a quote is outside the allowed set
		}
		if got != want {
			t.Errorf("version from %q: %q, want %q", in, got, want)
		}
	}
	for stderr, want := range map[string]error{
		"pdf_stamp_failed:encrypted\n":                        errPDFSourceEncrypted,
		"pdf_stamp_failed:signed":                             errPDFSourceSigned,
		"pdf_stamp_failed:form_appearance\n":                  errPDFFormAppearanceMissing,
		"pdf_stamp_failed:encrypted\npdf_stamp_failed:signed": nil,
		"pdf_stamp_failed:<b>anything</b>":                    nil,
		"panic: runtime error\npdf_stamp_failed:limit":        nil,
		"": nil,
	} {
		if got := pdfWorkerFailure([]byte(stderr)); !errors.Is(got, want) || (want == nil && got != nil) {
			t.Errorf("worker stderr %q: %v, want %v", stderr, got, want)
		}
	}
	for _, err := range []error{
		fmt.Errorf("%w: Chrome renderer_crashed: signal: killed: /tmp/benmore-pdf-123/profile [ERROR:secret]", errConversionRenderFailed),
		fmt.Errorf("%w: entry %q", ErrIngestCorrupt, "word/<script>"),
		errors.New(`open /example/apps/x/uploads/private/a.docx: permission denied`),
		errAppMCPPDFResourceExhausted, context.DeadlineExceeded, errPDFStampLimit, ErrIngestEncrypted,
	} {
		code := conversionErrorCode(err)
		if strings.ContainsAny(code, " /<:") || len(code) > 24 {
			t.Errorf("error code %q carries tool text", code)
		}
	}
}

// The print proxy as the Word conversion configures it: no allowed host and
// the print policy. No Chrome is run.
func TestConversionPrintProxyServesOnlyTheDocument(t *testing.T) {
	doc := []byte("<!DOCTYPE html><p>doc</p>")
	sandbox, err := newPDFSandbox(doc, docxPrintCSP, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sandbox.Close()
	proxyURL, _ := url.Parse("http://" + sandbox.ProxyAddr())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(method, target string) (int, string, http.Header) {
		req, _ := http.NewRequest(method, target, nil)
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error(), nil
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header
	}
	status, body, header := get("GET", sandbox.DocURL())
	if status != 200 || body != string(doc) || header.Get("Content-Security-Policy") != docxPrintCSP || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("document: %d %q %v", status, body, header)
	}
	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://127.0.0.1:" + strings.Split(sandbox.ProxyAddr(), ":")[1] + "/",
		"http://localhost/", "http://[::1]/", "http://example.com/", "http://metadata.google.internal/",
		"http://" + pdfOriginHost + "/", "http://" + pdfOriginHost + "/wrong-token", "http://" + pdfOriginHost + "/" + sandbox.token + "/x",
		"http://" + strings.ToUpper(pdfOriginHost) + ".evil.test/" + sandbox.token,
	} {
		status, body, _ := get("GET", target)
		if status == 200 || strings.Contains(body, "doc</p>") {
			t.Errorf("%s answered %d %q", target, status, body)
		}
	}
	if status, _, _ := get("POST", sandbox.DocURL()); status == 200 {
		t.Errorf("POST to the document answered 200")
	}
	// HTTPS anywhere needs CONNECT, which has no allowed host here.
	for _, target := range []string{"https://example.com/", "https://169.254.169.254/", "https://127.0.0.1/", "https://" + pdfOriginHost + "/" + sandbox.token} {
		status, body, _ := get("GET", target)
		if status != 0 || !strings.Contains(body, "Forbidden") {
			t.Errorf("%s: %d %q", target, status, body)
		}
	}
	args := strings.Join(pdfChromeArgs(sandbox.ProxyAddr(), sandbox.DocURL(), "/tmp/out.pdf", "/tmp/profile"), "\n")
	for _, want := range []string{"--proxy-server=http://" + sandbox.ProxyAddr(), "--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--disable-background-networking", "--disable-extensions", "--js-flags=--jitless", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--no-sandbox"} {
		if !strings.Contains(args, want) {
			t.Errorf("Chrome arguments lack %q", want)
		}
	}
	for _, banned := range []string{"--allow-file-access", "--remote-debugging", "--disable-web-security", "--enable-unsafe", "file://"} {
		if strings.Contains(args, banned) {
			t.Errorf("Chrome arguments hold %q", banned)
		}
	}
	for _, directive := range []string{"default-src 'none'", "script-src 'none'", "connect-src 'none'", "img-src data:", "frame-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "font-src 'none'"} {
		if !strings.Contains(docxPrintCSP, directive) {
			t.Errorf("print CSP lacks %q", directive)
		}
	}
}
