//go:build !cli

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func extractTextProblemsFor(t *testing.T, src string) []string {
	t.Helper()
	var file FlowFileGHA
	if err := decodeConfigYAML([]byte(src), &file); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return flowStepValueProblems(file)
}

func hasProblem(problems []string, part string) bool {
	for _, p := range problems {
		if strings.Contains(p, part) {
			return true
		}
	}
	return false
}

const extractTextStep = `run: extract_text
        with:
          source_path: "${{ steps.doc.outputs.first.file_url }}"
          record: { table: documents, id: "${{ steps.doc.outputs.first.id }}" }`

// A job or schedule transaction holds the app's write lock for the whole run,
// and the step can wait and extract for 20 minutes: refused at write time
// wherever it would run inside the transaction, allowed in on_error (which
// runs after the rollback) and in a flow without a transaction.
func TestExtractTextRefusedInTransactionalFlows(t *testing.T) {
	asyncTx := "on:\n  request: { method: POST, path: /x, auth: required, mode: async, transaction: true }\njobs:\n  j:\n    steps:\n"
	scheduleTx := "on:\n  schedule: { cron: \"*/5 * * * *\", transaction: true }\njobs:\n  j:\n    steps:\n"
	asyncPlain := "on:\n  request: { method: POST, path: /x, auth: required, mode: async }\njobs:\n  j:\n    steps:\n"
	cases := []struct {
		name, src string
		refused   bool
	}{
		{"top level async", asyncTx + "      - " + extractTextStep + "\n", true},
		{"top level schedule", scheduleTx + "      - " + extractTextStep + "\n", true},
		{"in parallel", asyncTx + "      - run: parallel\n        steps:\n          - " + strings.ReplaceAll(extractTextStep, "\n        ", "\n            ") + "\n", true},
		{"in if", asyncTx + "      - if: \"1 == 1\"\n        steps:\n          - " + strings.ReplaceAll(extractTextStep, "\n        ", "\n            ") + "\n", true},
		{"in on_error", asyncTx + "      - run: sql\n        query: SELECT 1\n        on_error:\n          - " + strings.ReplaceAll(extractTextStep, "\n        ", "\n            ") + "\n", false},
		{"no transaction", asyncPlain + "      - " + extractTextStep + "\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := extractTextProblemsFor(t, tc.src)
			if got := hasProblem(problems, "can't run in a `transaction: true` flow"); got != tc.refused {
				t.Fatalf("refused=%v, want %v; problems=%q", got, tc.refused, problems)
			}
		})
	}
}

func TestExtractTextRefusesTransactionAtRunTime(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	tx, err := app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx := &FlowContext{App: app, Tx: tx, Data: map[string]any{}, Params: map[string]string{}, backgroundRun: true}
	step := &FlowStep{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/a.pdf"}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"}}
	if err := execStepExtractText(ctx, step); err == nil || !strings.Contains(err.Error(), "transaction: true") {
		t.Fatalf("extract_text ran inside a transaction: %v", err)
	}
}

// Without `record:` no row vouches for the reference, and a schedule reading
// a user-editable file_url column would extract any user's private PDF. The
// step always names the owning row, at write time and when it runs.
func TestExtractTextRequiresRecord(t *testing.T) {
	src := "on:\n  schedule: { cron: \"*/5 * * * *\" }\njobs:\n  j:\n    steps:\n      - run: extract_text\n        with: { source_path: \"${{ steps.doc.outputs.first.file_url }}\" }\n"
	if problems := extractTextProblemsFor(t, src); !hasProblem(problems, "needs `with.record") {
		t.Fatalf("a step without record: passed the write gate: %q", problems)
	}
	if problems := extractTextProblemsFor(t, strings.Replace(src, "file_url }}\" }", "file_url }}\", record: { table: docs, id: 1 } }", 1)); hasProblem(problems, "needs `with.record") {
		t.Fatalf("a step with record: was refused: %q", problems)
	}

	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	if err := EnsureUploadOwnersTable(app.DB); err != nil {
		t.Fatal(err)
	}
	// User 1 uploaded secret.pdf; user 2 stored its reference in a row of their own.
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/secret.pdf', 1)`)
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (2, 2, '/uploads/private/secret.pdf')`)
	run := func(record *FlowUploadRecord) error {
		ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
		step := &FlowStep{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/secret.pdf"}, UploadRecord: record}
		return execStepExtractText(ctx, step)
	}
	if err := run(nil); err == nil || !strings.Contains(err.Error(), "with.record") {
		t.Fatalf("a scheduled run without record: was not refused: %v", err)
	}
	if err := run(&FlowUploadRecord{Table: "docs", ID: "2"}); err == nil || !strings.Contains(err.Error(), "does not own the file") {
		t.Fatalf("another user's upload through a row of user 2 was not refused: %v", err)
	}
	// The uploader's own row passes the ownership check and reaches the
	// extractor (secret.pdf is not a PDF, so it stops there).
	if err := run(&FlowUploadRecord{Table: "docs", ID: "1"}); err == nil || !strings.Contains(err.Error(), "unsupported_file") {
		t.Fatalf("the uploader's own row did not reach the extractor: %v", err)
	}
}

const (
	extractTextCallerRefusal = "extract_text refused: the signed-in caller cannot read the `record:` row"
	// The test files do not exist, so a caller who passes every check stops
	// at the private read and no parser can start.
	extractTextReachedRead = "extract_text: unsupported_file"
)

// extractTextRequestRun runs the step on row 1 of table with a reference that
// arrived as request input, as in an async request flow.
func extractTextRequestRun(app *App, session *Session, table string) error {
	ctx := &FlowContext{
		App: app, Session: session, Writes: newFlowWriteLog(), backgroundRun: true,
		Data: map[string]any{"path": "uploads/private/held.pdf"}, Params: map[string]string{},
		RequestKeys: map[string]bool{"path": true},
	}
	step := &FlowStep{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "{{path}}"}, UploadRecord: &FlowUploadRecord{Table: table, ID: "1"}}
	return execStepExtractText(ctx, step)
}

// A request-chosen reference needs a caller who could read the `record:` row
// through auto-CRUD. The per-row scope alone is not enough: it is empty on a
// table with no owner or tenant column, so every signed-in caller would pass
// on an admin-only, role-gated, permission-gated or `off` table, and a
// credential with no read scope on the table would pass on its own rows.
func TestExtractTextCallerNeedsTableReadAccess(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE _benmore_permissions (resource_type TEXT, resource_id INTEGER, grant_type TEXT, grantee_id TEXT, permission TEXT, expires_at TEXT)`)
	app.Access = &AccessConfig{rolesDeclared: true, rules: map[string]map[AccessOp]string{
		"contracts": {OpRead: "admin"},
		"briefs":    {OpRead: "role:legal"},
		"ledgers":   {OpRead: "perm:ledgers.audit"},
		"vault":     {OpRead: "off"},
		"docs":      {OpRead: "self"},
		"notices":   {OpRead: "everyone"},
	}}
	for _, table := range []string{"contracts", "briefs", "ledgers", "vault"} {
		mustExec(t, app.DB, `CREATE TABLE `+table+` (id INTEGER PRIMARY KEY, file_url TEXT)`)
		mustExec(t, app.DB, `INSERT INTO `+table+` (id, file_url) VALUES (1, 'uploads/private/held.pdf')`)
		app.Tables = append(app.Tables, Table{Name: table, Columns: []Column{{Name: "id"}, {Name: "file_url"}}})
	}
	for _, table := range []string{"docs", "notices"} {
		mustExec(t, app.DB, `CREATE TABLE `+table+` (id INTEGER PRIMARY KEY, user_id INTEGER, file_url TEXT)`)
		mustExec(t, app.DB, `INSERT INTO `+table+` (id, user_id, file_url) VALUES (1, 2, 'uploads/private/held.pdf')`)
		app.Tables = append(app.Tables, Table{Name: table, Columns: []Column{{Name: "id"}, {Name: "user_id"}, {Name: "file_url"}}})
	}

	const refusal, reachedRead = extractTextCallerRefusal, extractTextReachedRead
	user := func(scopes string) *Session { return &Session{UserID: 2, Role: "user", Scopes: scopes} }
	cases := []struct {
		name, table string
		session     *Session
		want        string
	}{
		{"admin-only table, ordinary user", "contracts", user(""), refusal},
		{"admin-only table, admin", "contracts", &Session{UserID: 9, Role: "admin"}, reachedRead},
		{"role-gated table, ordinary user", "briefs", user(""), refusal},
		{"role-gated table, role holder", "briefs", &Session{UserID: 3, Role: "user", Roles: []string{"user", "legal"}}, reachedRead},
		{"perm-gated table, permission not held", "ledgers", user("ledgers:read"), refusal},
		{"perm-gated table, permission held", "ledgers", user("ledgers:read ledgers:audit"), reachedRead},
		{"read: off table, ordinary user", "vault", user(""), refusal},
		{"read: off table, admin", "vault", &Session{UserID: 9, Role: "admin"}, refusal},
		{"own row, unscoped sign-in", "docs", user(""), reachedRead},
		{"own row, credential scoped to this table", "docs", user("docs:read"), reachedRead},
		{"own row, credential scoped to another table", "docs", user("contracts:read"), refusal},
		{"another user's row", "docs", &Session{UserID: 7, Role: "user"}, refusal},
		{"no signed-in caller", "docs", nil, refusal},
		// The row scope still applies where the mode lets every signed-in
		// user read: stricter than a direct GET.
		{"everyone-readable table with an owner column, owner", "notices", user(""), reachedRead},
		{"everyone-readable table with an owner column, another user", "notices", &Session{UserID: 7, Role: "user"}, refusal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := extractTextRequestRun(app, tc.session, tc.table); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}

	// A reference no request chose (a schedule's own lookup) has no caller to
	// check: the row and the uploader rule decide.
	ctx := &FlowContext{App: app, Writes: newFlowWriteLog(), backgroundRun: true, Data: map[string]any{}, Params: map[string]string{}}
	step := &FlowStep{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/held.pdf"}, UploadRecord: &FlowUploadRecord{Table: "contracts", ID: "1"}}
	if err := execStepExtractText(ctx, step); err == nil || err.Error() != reachedRead {
		t.Fatalf("a scheduled run on an admin-only table: got %v, want %q", err, reachedRead)
	}
}

// On a tenant-keyed table the row scope is the tenant, so the row scope alone
// would let every member of the tenant through a role-gated table. The role
// is the gate, and it never reaches another tenant's rows.
func TestExtractTextCallerNeedsTenantRole(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	mustExec(t, app.DB, `CREATE TABLE _benmore_permissions (resource_type TEXT, resource_id INTEGER, grant_type TEXT, grantee_id TEXT, permission TEXT, expires_at TEXT)`)
	mustExec(t, app.DB, `CREATE TABLE cases (id INTEGER PRIMARY KEY, org_id TEXT, file_url TEXT)`)
	mustExec(t, app.DB, `INSERT INTO cases (id, org_id, file_url) VALUES (1, 'g1', 'uploads/private/held.pdf')`)
	app.Group = &GroupConfig{Table: "members", Key: "org_id", UserField: "email"}
	app.Access = &AccessConfig{rules: map[string]map[AccessOp]string{"cases": {OpRead: "role:manager"}}}
	app.Tables = []Table{{Name: "cases", Columns: []Column{{Name: "id"}, {Name: "org_id"}, {Name: "file_url"}}}}
	member := func(group string, roles ...string) *Session {
		return &Session{UserID: 2, Role: "user", GroupID: group, Roles: append([]string{"user"}, roles...)}
	}
	for _, tc := range []struct {
		name    string
		session *Session
		want    string
	}{
		{"member of the tenant without the role", member("g1"), extractTextCallerRefusal},
		{"manager of the tenant", member("g1", "manager"), extractTextReachedRead},
		{"manager of another tenant", member("g2", "manager"), extractTextCallerRefusal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := extractTextRequestRun(app, tc.session, "cases"); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// A repeat of the same bytes is answered from the cache: no slot, no
// extractor, no budget.
func TestExtractTextRepeatIsServedFromCache(t *testing.T) {
	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	content := []byte("%PDF-1.4 cached")
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "secret.pdf"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	key := extractTextCacheKey(app.Dir, sha, true)
	extractTextCachePut(key, extractTextResult{sha256: sha, parserVersion: "v", complete: true, pages: []string{"hello", "world"}}, time.Now())
	// Exhaust the caller's budget: a cache hit must not need it.
	budgetKey := extractTextBudgetKey(app.Dir, 1)
	extractTextBudgetSpend(budgetKey, time.Now(), extractTextUserBudget)
	ctx := &FlowContext{App: app, Session: &Session{UserID: 1}, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	step := &FlowStep{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/secret.pdf"}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"}}
	if err := execStepExtractText(ctx, step); err != nil {
		t.Fatalf("cached extraction failed: %v", err)
	}
	out, _ := ctx.Data["text"].(map[string]any)
	pages, _ := out["pages"].([]map[string]any)
	if out["source_sha256"] != sha || out["page_count"] != 2 || len(pages) != 2 || pages[1]["text"] != "world" {
		t.Fatalf("unexpected cached output: %#v", out)
	}
	// A different OCR setting is a different result.
	off := false
	step.ExtractText.OCR = &off
	if err := execStepExtractText(ctx, step); err == nil || !strings.Contains(err.Error(), "limit_exceeded") {
		t.Fatalf("a miss with no budget left was not refused: %v", err)
	}
}

// The step takes the same per-process work slot as the connector's file
// tools: two extractions at once could exceed the process's memory limit.
func TestExtractTextWaitsForTheProcessWorkSlot(t *testing.T) {
	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "secret.pdf"), []byte("%PDF-1.4 waits for the slot"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
	if !ok {
		t.Fatal("work slot unavailable")
	}
	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	step := &FlowStep{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/secret.pdf"}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"}}
	done := make(chan error, 1)
	go func() { done <- execStepExtractText(ctx, step) }()
	select {
	case err := <-done:
		release()
		t.Fatalf("the step ran while a file call held the work slot: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case <-done: // the extraction itself fails or succeeds; it only has to run
	case <-time.After(30 * time.Second):
		t.Fatal("the step did not take the work slot once it was free")
	}
}

func TestExtractTextUserBudget(t *testing.T) {
	key := extractTextBudgetKey(t.TempDir(), 7)
	start := time.Now()
	if !extractTextBudgetAllows(key, start) {
		t.Fatal("a new user has no budget")
	}
	extractTextBudgetSpend(key, start, extractTextUserBudget-time.Second)
	if !extractTextBudgetAllows(key, start.Add(time.Minute)) {
		t.Fatal("budget ran out early")
	}
	extractTextBudgetSpend(key, start.Add(time.Minute), 2*time.Second)
	if extractTextBudgetAllows(key, start.Add(2*time.Minute)) {
		t.Fatal("spent budget still allows another extraction")
	}
	if !extractTextBudgetAllows(key, start.Add(extractTextBudgetWindow)) {
		t.Fatal("budget did not renew after the window")
	}
}

func TestExtractTextCacheBounds(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	big := strings.Repeat("x", extractTextCacheBytes/2)
	a, b, c := extractTextCacheKey(dir, "a", true), extractTextCacheKey(dir, "b", true), extractTextCacheKey(dir, "c", true)
	extractTextCachePut(a, extractTextResult{pages: []string{big}}, now)
	extractTextCachePut(b, extractTextResult{pages: []string{big}}, now)
	if _, ok := extractTextCacheGet(a, now); ok {
		t.Fatal("cache kept more than its byte limit")
	}
	if _, ok := extractTextCacheGet(b, now); !ok {
		t.Fatal("newest entry was evicted")
	}
	extractTextCachePut(c, extractTextResult{pages: []string{"small"}}, now)
	if _, ok := extractTextCacheGet(c, now.Add(extractTextCacheTTL+time.Second)); ok {
		t.Fatal("expired entry was served")
	}
}

// The conversion steps (`run: convert_to_pdf`, `run: export_docx`) obey the
// rules of extract_text: background runs only, no transaction, a `record:`
// that vouches for the uploader, references with no value refused before
// anything is read, and a stored, hash-checked output named by its input.
func TestPrivateConversionStepsFollowExtractTextRules(t *testing.T) {
	sync := "on:\n  request: { method: POST, path: /x, auth: required }\njobs:\n  j:\n    steps:\n      - run: convert_to_pdf\n        with: { source_path: \"uploads/private/a.docx\", record: { table: docs, id: 1 } }\n"
	if problems := extractTextProblemsFor(t, sync); !hasProblem(problems, "`run: convert_to_pdf` can take minutes") {
		t.Fatalf("a synchronous flow passed the write gate: %q", problems)
	}
	tx := "on:\n  schedule: { cron: \"*/5 * * * *\", transaction: true }\njobs:\n  j:\n    steps:\n      - run: export_docx\n        with: { source_path: \"uploads/private/a.pdf\", record: { table: docs, id: 1 } }\n"
	if problems := extractTextProblemsFor(t, tx); !hasProblem(problems, "`run: export_docx` can't run in a `transaction: true` flow") {
		t.Fatalf("a transactional flow passed the write gate: %q", problems)
	}
	noRecord := "on:\n  schedule: { cron: \"*/5 * * * *\" }\njobs:\n  j:\n    steps:\n      - run: export_docx\n        with: { source_path: \"uploads/private/a.pdf\" }\n"
	if problems := extractTextProblemsFor(t, noRecord); !hasProblem(problems, "`run: export_docx` needs `with.record") {
		t.Fatalf("a step without record: passed the write gate: %q", problems)
	}

	app, _, cleanup := signedURLApp(t)
	defer cleanup()
	if err := EnsureUploadOwnersTable(app.DB); err != nil {
		t.Fatal(err)
	}
	docx := docxTestPackage(t)
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "report.docx"), docx, 0o600); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/report.docx', 1)`)
	mustExec(t, app.DB, `UPDATE docs SET file_url = '/uploads/private/report.docx' WHERE id = 1`)
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (2, 2, '/uploads/private/report.docx')`)
	actor := int64(1)
	run := func(runType, source string, record *FlowUploadRecord, background bool) (map[string]any, error) {
		ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: background, Session: &Session{UserID: actor}}
		step := &FlowStep{Name: "out", Type: runType, UploadRecord: record}
		conversion := &FlowPrivateConversion{SourcePath: source}
		var err error
		if runType == "convert_to_pdf" {
			step.ConvertToPDF = conversion
			err = execStepConvertToPDF(ctx, step)
		} else {
			step.ExportDOCX = conversion
			err = execStepExportDOCX(ctx, step)
		}
		out, _ := ctx.Data["out"].(map[string]any)
		return out, err
	}
	own := &FlowUploadRecord{Table: "docs", ID: "1"}
	for _, tc := range []struct {
		name, runType, source string
		record                *FlowUploadRecord
		background            bool
		want                  string
	}{
		{"synchronous", "convert_to_pdf", "uploads/private/report.docx", own, false, "runs only in an async"},
		{"no record", "convert_to_pdf", "uploads/private/report.docx", nil, true, "with.record"},
		{"another user's row", "convert_to_pdf", "uploads/private/report.docx", &FlowUploadRecord{Table: "docs", ID: "2"}, true, "does not own the file"},
		{"unresolved reference", "convert_to_pdf", "{{nothing}}", own, true, "unresolved template reference"},
		{"public reference", "export_docx", "uploads/report.pdf", own, true, "export_docx: unsupported_file"},
		{"wrong file type", "export_docx", "uploads/private/report.docx", own, true, "export_docx: unsupported_file"},
		{"file the row does not name", "convert_to_pdf", "uploads/private/absent.docx", own, true, "does not reference this file"},
	} {
		// The uploader is user 1, who vouches for any row they name: the refusal is for another caller.
		actor = 1
		if tc.name == "another user's row" {
			actor = 2
		}
		if _, err := run(tc.runType, tc.source, tc.record, tc.background); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error with %q", tc.name, err, tc.want)
		}
	}
	actor = 1
	if entries, _ := os.ReadDir(filepath.Join(app.Dir, "uploads", "private", "__converted__")); len(entries) != 0 {
		t.Fatalf("a refused step wrote %d outputs", len(entries))
	}

	// A document over a structural limit fails before Chrome is asked for.
	bomb := prefixedDOCX(t, strings.Repeat(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`, docxMaxPageBreaks+1), "")
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "bomb.docx"), bomb, 0o600); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/bomb.docx', 1)`)
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (4, 1, '/uploads/private/bomb.docx')`)
	realLocator := pdfChromeLocator
	pdfChromeLocator = func() string {
		t.Error("Chrome was asked for before a document over its limits was refused")
		return ""
	}
	if _, err := run("convert_to_pdf", "uploads/private/bomb.docx", &FlowUploadRecord{Table: "docs", ID: "4"}, true); err == nil || err.Error() != "convert_to_pdf: limit_exceeded" {
		t.Errorf("a page-break bomb: %v", err)
	}
	pdfChromeLocator = realLocator
	if got := privateConversionScope("docs", "1"); got != "docs/1" {
		t.Errorf("scope %q", got)
	}
	if a, b := privateConversionScope("docs", "../x"), privateConversionScope("docs", "../y"); a == b || strings.Contains(a, "..") || strings.Count(a, "/") != 1 {
		t.Errorf("an unsafe id must be hashed to its own safe segment: %q %q", a, b)
	}

	chrome := pdfChromeLocator()
	if chrome == "" {
		t.Skip("no Chrome installed: the conversion itself is not run")
	}
	warmTestChrome(t, chrome)
	if !headlessPrintWorks(t, chrome) {
		t.Skip("headless Chrome cannot print in this environment")
	}
	// The step reads the print's page count in the sandboxed PDF worker, which
	// this host may be unable to run (it needs Linux and Landlock). What this
	// part exercises is the real print and where its output is stored, so the
	// worker is replaced by the same parser run in this process;
	// TestConvertToPDFReadsThePageCountInTheSandboxedWorker holds the step to
	// the worker.
	realAvailable, realInspect := convertPDFWorkerAvailable, convertInspectPDF
	defer func() { convertPDFWorkerAvailable, convertInspectPDF = realAvailable, realInspect }()
	convertPDFWorkerAvailable = func(string) bool { return true }
	convertInspectPDF = func(_ context.Context, _, kind string, source []byte) (privateUploadInspection, error) {
		info, err := inspectPDF(source)
		return privateUploadInspection{Kind: kind, PageCount: info.PageCount, Pages: info.Pages}, err
	}
	out, err := run("convert_to_pdf", "uploads/private/report.docx", own, true)
	if err != nil {
		t.Fatal(err)
	}
	inputSum := sha256.Sum256(docx)
	inputSHA := hex.EncodeToString(inputSum[:])
	read := func(out map[string]any) ([]byte, string) {
		t.Helper()
		path, _ := out["path"].(string)
		b, err := os.ReadFile(filepath.Join(app.Dir, filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("the output is not stored at %s: %v", path, err)
		}
		sum := sha256.Sum256(b)
		return b, hex.EncodeToString(sum[:])
	}
	stored, storedSHA := read(out)
	wantPath := "uploads/private/__converted__/docs/1/" + inputSHA + "/" + storedSHA + ".pdf"
	pages, _ := out["page_count"].(int)
	if out["path"] != wantPath || out["sha256"] != storedSHA || out["source_sha256"] != inputSHA || out["source_path"] != "uploads/private/report.docx" || pages < 2 || !strings.HasPrefix(string(stored), "%PDF") {
		t.Fatalf("outputs %v for stored %d bytes", out, len(stored))
	}
	var uploader int64
	if err := app.DB.QueryRow(`SELECT user_id FROM _benmore_upload_owners WHERE path = ?`, strings.TrimPrefix(wantPath, "uploads/")).Scan(&uploader); err != nil || uploader != 1 {
		t.Errorf("the run's user is not recorded as the output's uploader: %d %v", uploader, err)
	}
	// A repeat prints again: a new object under its own hash, the first untouched.
	again, err := run("convert_to_pdf", "uploads/private/report.docx", own, true)
	if err != nil {
		t.Fatal(err)
	}
	if againBytes, againSHA := read(again); againSHA != again["sha256"] || (againSHA != storedSHA) != (again["path"] != out["path"]) {
		t.Errorf("a repeat must be stored under its own hash (%s vs %s, %d bytes)", again["path"], out["path"], len(againBytes))
	}
	if firstBytes, firstSHA := read(out); firstSHA != storedSHA || !bytes.Equal(firstBytes, stored) {
		t.Error("the first output was changed by a repeat conversion")
	}
	// Identical bytes under another record are another object.
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (3, 1, '/uploads/private/report.docx')`)
	other, err := run("convert_to_pdf", "uploads/private/report.docx", &FlowUploadRecord{Table: "docs", ID: "3"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := other["path"].(string); !strings.HasPrefix(p, "uploads/private/__converted__/docs/3/"+inputSHA+"/") || p == out["path"] {
		t.Errorf("two records with identical bytes share an object: %v %v", other["path"], out["path"])
	}
}
