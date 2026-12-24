//go:build !cli

package main

// `run: convert_to_pdf` (private DOCX -> private PDF) and `run: export_docx`
// (private PDF -> private DOCX, text only). Both read one private upload of
// the app, write one new private object under uploads/private/__converted__/
// and answer {path, sha256, source_path, source_sha256, page_count}. They obey
// the rules of `run: extract_text` (flows_pdf_signatures.go): background runs
// only, never in a transaction, `with.record` required, the uploader rule,
// bounded input, fixed error codes and no tool output in an error.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

const (
	// convertRenderTimeout bounds one Chrome print; convertStepTimeout the
	// storage work around it.
	convertRenderTimeout = 90 * time.Second
	convertStepTimeout   = 2 * time.Minute

	privateConversionDir = "uploads/private/__converted__/"

	// docxPrintCSP is the policy the printed document is served with: no script,
	// no network, and images only from data: URIs.
	docxPrintCSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'none'; connect-src 'none'; font-src 'none'; frame-src 'none'; object-src 'none'; media-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'"
)

var (
	errConversionChromeUnavailable = errors.New("no Chrome is installed")
	errConversionRenderFailed      = errors.New("the renderer produced no PDF")
)

// The three things `run: convert_to_pdf` does outside this process. Tests
// replace them; nothing else does.
var (
	convertRenderPDF          = renderHTMLToPDF
	convertPDFWorkerAvailable = convertPDFWorkerVerdict
	convertPDFWorkerProbe     = appMCPPDFIsolationAvailable
	convertInspectPDF         = appMCPInspectPrivateUpload
)

// How long the conversion's own check of the PDF worker keeps a verdict.
const (
	convertWorkerAvailableFor   = 10 * time.Minute
	convertWorkerUnavailableFor = time.Minute
)

var convertWorkerVerdicts sync.Map // app dir -> convertWorkerVerdict

type convertWorkerVerdict struct {
	available bool
	at        time.Time
}

// convertPDFWorkerVerdict answers whether the PDF worker can run for appDir,
// for the check `run: convert_to_pdf` makes before it starts Chrome. The
// probe behind it starts a copy of this binary and is run again by the worker
// call itself, every time (nothing else in the process keeps its verdict), so
// asking it here too would be a second probe for every conversion. The
// verdict is kept in this process only, per app directory: an available
// worker for convertWorkerAvailableFor, an unavailable one for
// convertWorkerUnavailableFor, so installing the tools takes effect within a
// minute. A kept verdict decides only whether Chrome is started: a stale
// "available" still ends in the worker's own probe and the same
// `unavailable_provider`, only after the print.
func convertPDFWorkerVerdict(appDir string) bool {
	now := time.Now()
	if v, ok := convertWorkerVerdicts.Load(appDir); ok {
		verdict := v.(convertWorkerVerdict)
		keep := convertWorkerUnavailableFor
		if verdict.available {
			keep = convertWorkerAvailableFor
		}
		if age := now.Sub(verdict.at); age >= 0 && age < keep {
			return verdict.available
		}
	}
	available := convertPDFWorkerProbe(appDir)
	convertWorkerVerdicts.Store(appDir, convertWorkerVerdict{available: available, at: now})
	return available
}

func isPrivateConversionStep(runType string) bool {
	return runType == "convert_to_pdf" || runType == "export_docx"
}

// privateConversionSourceKind is the file type a conversion step reads.
func privateConversionSourceKind(runType string) (ext, label string) {
	if runType == "convert_to_pdf" {
		return ".docx", "DOCX"
	}
	return ".pdf", "PDF"
}

func privateConversionSyncProblem(runType string) string {
	return fmt.Sprintf("`run: %s` can take minutes and cannot run in a synchronous request flow (30 s limit). Add `mode: async` under `on: request:`, or put the step in an async or scheduled flow and `run: enqueue` that flow (api(at:\"pdf\") -> %s).", runType, runType)
}

func privateConversionTransactionMessage(runType string) string {
	return fmt.Sprintf("`run: %s` can't run in a `transaction: true` flow: the job or schedule holds the app's write lock for the whole transaction, and the conversion waits for the app's one file-work slot and runs for up to minutes, so every other write would wait. Convert in a flow without `transaction: true` and store the output path with a following `run: sql`.", runType)
}

// privateConversionValueProblems refuses the values a conversion step cannot honor.
func privateConversionValueProblems(runType string, with map[string]any) []string {
	var problems []string
	_, label := privateConversionSourceKind(runType)
	if p, ok := with["source_path"].(string); !ok || strings.TrimSpace(p) == "" {
		problems = append(problems, fmt.Sprintf("`run: %s` needs `with.source_path`: the private %s upload reference, taken from a row.", runType, label))
	}
	if _, ok := with["record"]; !ok {
		problems = append(problems, fmt.Sprintf("`run: %s` needs `with.record: { table: <table>, id: \"${{ steps.<id>.outputs.first.id }}\" }` naming the row that stores `source_path`: the file must have been uploaded by that row's owner or tenant.", runType))
	}
	return problems
}

// conversionErrorCode maps a failure to a fixed code. Parser, renderer and
// storage text never reaches the flow error.
func conversionErrorCode(err error) string {
	switch {
	case errors.Is(err, errConversionChromeUnavailable):
		return "unavailable_provider"
	case errors.Is(err, errConversionRenderFailed):
		return "render_failed"
	case errors.Is(err, ErrIngestEncrypted):
		return "encrypted_file"
	case errors.Is(err, errPDFStampLimit):
		return "limit_exceeded"
	}
	return extractTextErrorCode(err)
}

// convertInspectErrorCode maps a failure of the PDF worker on the printed PDF
// to the step's code. The worker's refusals keep the meaning they have for
// the other steps that use it (over the page or size limit, tooling that
// could not run); a print the worker cannot read is the renderer's failure.
func convertInspectErrorCode(err error) string {
	switch {
	case errors.Is(err, errPDFStampLimit):
		return "limit_exceeded"
	case errors.Is(err, errAppMCPPDFUnavailable):
		return "unavailable_provider"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout"
	}
	return "render_failed"
}

// privateConversionSource is what the prelude authorizes and reads: the
// reference as the step gave it, its logical path, the scope (the `record:`
// row) the output is stored under, and the file's bytes once read.
type privateConversionSource struct {
	path    string
	data    []byte
	logical string
	scope   string
}

// privateConversionScope names the `record:` row as two safe path segments:
// the table (already a plain identifier) and the id, kept when it is a short
// run of letters, digits, `_` and `-` and replaced by a hash of itself otherwise.
func privateConversionScope(table, id string) string {
	safe := id != "" && len(id) <= 64
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			safe = false
		}
	}
	if !safe {
		sum := sha256.Sum256([]byte(id))
		id = "x" + hex.EncodeToString(sum[:12])
	}
	return table + "/" + id
}

// authorizePrivateConversionSource applies the checks of `run: extract_text`
// to the step's source and reads nothing. Errors are "<step>: <code>" or
// "<step> refused: <why>".
func authorizePrivateConversionSource(ctx *FlowContext, step *FlowStep, sourceTemplate string) (privateConversionSource, error) {
	name := step.Type
	if !ctx.backgroundRun {
		return privateConversionSource{}, fmt.Errorf("%s runs only in an async, enqueued or scheduled flow, not in a synchronous request flow", name)
	}
	if ctx.Tx != nil {
		return privateConversionSource{}, errors.New(privateConversionTransactionMessage(name))
	}
	record := step.UploadRecord
	if record == nil {
		return privateConversionSource{}, fmt.Errorf("%s: name the row that owns the file with `with.record: {table, id}`", name)
	}
	path := strings.TrimSpace(interpolateCtx(sourceTemplate, ctx))
	recordID := strings.TrimSpace(interpolateCtx(record.ID, ctx))
	// A reference with no value is not read as the text `{{name}}`: nothing has
	// been read or written yet.
	if err := ctx.unresolvedRefsBeforeEffect(step); err != nil {
		return privateConversionSource{}, err
	}
	tainted := ctx.taintedRef(sourceTemplate) != ""
	backend := storageBackendForApp(ctx.App)
	logical, err := privateUploadPath(ctx.App, backend, path)
	if err != nil {
		return privateConversionSource{}, fmt.Errorf("%s: %s", name, conversionErrorCode(err))
	}
	if why := flowPrivateUploadOwnerRefusal(ctx, record, recordID, backend, path, logical); why != "" {
		return privateConversionSource{}, fmt.Errorf("%s refused: %s", name, why)
	}
	if tainted && !flowCallerCanReadRecord(ctx, record.Table, recordID) {
		return privateConversionSource{}, fmt.Errorf("%s refused: the signed-in caller cannot read the `record:` row", name)
	}
	if ext, _ := privateConversionSourceKind(name); strings.ToLower(filepath.Ext(logical)) != ext {
		return privateConversionSource{}, fmt.Errorf("%s: unsupported_file", name)
	}
	return privateConversionSource{path: path, logical: logical, scope: privateConversionScope(record.Table, recordID)}, nil
}

// read reads the authorized source (at most the ingest file limit) into
// source.data. Errors are "<step>: <code>".
func (source *privateConversionSource) read(ctx *FlowContext, step *FlowStep) error {
	readCtx, cancel := context.WithTimeout(flowStepContext(ctx), extractTextReadTimeout)
	defer cancel()
	data, logical, err := readAppPrivateStorageContext(ctx, readCtx, source.path, DefaultIngestLimits().MaxFileBytes)
	if err != nil {
		return fmt.Errorf("%s: %s", step.Type, conversionErrorCode(err))
	}
	source.data, source.logical = data, logical
	return nil
}

// recordConversionOwner records the run's user as the uploader of the output
// before its bytes are stored, as the upload handler does for a private upload
// (recordUploadOwner): the file is then the user's own for account erasure and
// for the uploader rule of a later `record:`. A run with no signed-in user
// (a schedule, a job with no actor) records nothing: the reference rule alone
// applies to its file, as for any file a server-side step wrote. Whose
// document the output was made from is recorded apart from this, for every
// run (recordDerivedUpload).
func recordConversionOwner(ctx *FlowContext, key string, output []byte) error {
	session := ctx.Session
	if session == nil || session.UserID == 0 {
		return nil
	}
	if err := EnsureUploadOwnersTable(ctx.App.DB); err != nil {
		return err
	}
	admin := 0
	if session.IsAdmin() {
		admin = 1
	}
	facts := measureUpload(output)
	_, err := ctx.App.DB.Exec(`INSERT OR IGNORE INTO `+privateUploadOwnersTable+` (path, user_id, group_id, uploader_admin, size_bytes, detected_type) VALUES (?, ?, ?, ?, ?, ?)`,
		uploadRelPath(key), session.UserID, session.EffectiveGroupID(), admin, facts.size, facts.detectedType)
	return err
}

// savePrivateConversionOutput stores one converted file as a new object keyed
// by its record, its input and its own hash:
// uploads/private/__converted__/<table>/<id>/<input sha256>/<output sha256>.<ext>.
// A run never replaces an object another run (or another record) stored. On
// local disk a save truncates the file in place, so an existing exact-hash
// file is reused, never rewritten under a reader. Remote storage replaces
// objects whole and answers 403 (not 404) for a missing private key, so it is
// never read first: the step saves, then reads back and compares the exact hash.
func savePrivateConversionOutput(ctx *FlowContext, step *FlowStep, sourceLogical, scope, sourceSHA, ext string, output []byte, maxBytes int64) (path, sha string, err error) {
	stepCtx, cancel := context.WithTimeout(flowStepContext(ctx), convertStepTimeout)
	defer cancel()
	return savePrivateCopy(stepCtx, ctx, step, sourceLogical, scope, sourceSHA, ext, output, maxBytes)
}

func savePrivateCopy(stepCtx context.Context, ctx *FlowContext, step *FlowStep, sourceLogical, scope, sourceSHA, ext string, output []byte, maxBytes int64) (path, sha string, err error) {
	fail := func(cause error) (string, string, error) {
		log.Printf("%s [%s]: storing %s output: %v", step.Type, filepath.Base(ctx.App.Dir), scope, cause)
		return "", "", fmt.Errorf("%s: storage_failed", step.Type)
	}
	backend := storageBackendForApp(ctx.App)
	if backend == nil {
		return fail(errors.New("no storage backend"))
	}
	sum := sha256.Sum256(output)
	sha = hex.EncodeToString(sum[:])
	key := privateConversionDir + scope + "/" + sourceSHA + "/" + sha + ext
	if err := recordConversionOwner(ctx, key, output); err != nil {
		return fail(err)
	}
	// Whoever ran the step, the output is a copy of the source document: it
	// is recorded as made from the source uploader's file, so that account's
	// erasure removes it with the source (upload_derived.go).
	if err := recordDerivedUpload(ctx, sourceLogical, key); err != nil {
		return fail(err)
	}
	if _, local := backend.(*LocalStorage); local {
		if existing, logical, readErr := readAppPrivateStorageContext(ctx, stepCtx, key, maxBytes); readErr == nil {
			existingSum := sha256.Sum256(existing)
			if hex.EncodeToString(existingSum[:]) != sha {
				return fail(errors.New("a stored object has the output's name and other bytes"))
			}
			return logical, sha, nil
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return fail(readErr)
		}
	}
	_, path, err = persistPDFStampOutput(
		func() error {
			if err := stepCtx.Err(); err != nil {
				return err
			}
			_, err := backend.Save(key, bytes.NewReader(output))
			return err
		},
		func() ([]byte, string, error) { return readAppPrivateStorageContext(ctx, stepCtx, key, maxBytes) },
		output, sha,
	)
	if err != nil {
		return fail(err)
	}
	return path, sha, nil
}

func publishPrivateConversionOutput(ctx *FlowContext, step *FlowStep, source, sourceSHA, path, sha string, pages int) {
	publishPDFStepOutput(ctx, step.Name, map[string]any{
		"path": path, "sha256": sha, "source_path": source, "source_sha256": sourceSHA, "page_count": pages,
	})
}

func execStepConvertToPDF(ctx *FlowContext, step *FlowStep) error {
	cfg := step.ConvertToPDF
	if ctx == nil || ctx.App == nil || cfg == nil || cfg.SourcePath == "" {
		return errors.New("convert_to_pdf requires an app and source_path")
	}
	// Every check of the reference runs first and reads nothing.
	source, err := authorizePrivateConversionSource(ctx, step, cfg.SourcePath)
	if err != nil {
		return err
	}
	// The time the conversion works (reading the document, then Chrome) is
	// charged to the signed-in user's extractor-time budget, the one
	// `extract_text` spends, and a user with none left is refused before the
	// document is read.
	budgetKey := ""
	if ctx.Session != nil && ctx.Session.UserID != 0 {
		budgetKey = extractTextBudgetKey(ctx.App.Dir, ctx.Session.UserID)
		if !extractTextBudgetAllows(budgetKey, time.Now()) {
			return errors.New("convert_to_pdf: limit_exceeded")
		}
	}
	// One file-work slot per app, taken before the document is read and held
	// through the save. The Word reader runs in this process and may hold up to
	// docxConversionHeapCeiling, so it waits its turn like a PDF extraction
	// does, and a run that waits holds nothing: data-event flows start up to 32
	// runs at once, and 32 sources of 25 MiB read before the wait would all be
	// held in memory together. Chrome output is not byte-stable either, so two
	// runs on one input must not race on the same key.
	waitCtx, waitCancel := context.WithTimeout(flowStepContext(ctx), appMCPPDFTotalTimeout)
	defer waitCancel()
	release, admitted := appMCPAcquireFileWork(waitCtx, ctx.App.Dir)
	if !admitted {
		return errors.New("convert_to_pdf: limit_exceeded")
	}
	defer release()
	started := time.Now()
	spend := func() {
		if budgetKey != "" {
			extractTextBudgetSpend(budgetKey, started, time.Since(started))
		}
	}
	if err := source.read(ctx, step); err != nil {
		return err
	}
	sum := sha256.Sum256(source.data)
	sourceSHA := hex.EncodeToString(sum[:])
	// Every limit of the document is checked here, before Chrome starts.
	doc, err := docxToHTML(source.data, DefaultIngestLimits())
	source.data = nil
	if err != nil {
		spend()
		return fmt.Errorf("convert_to_pdf: %s", conversionErrorCode(err))
	}
	// The page count of the print is read by the sandboxed PDF worker, like
	// every other pdfcpu parse (appMCPInspectPrivateUpload): the PDF is Chrome's
	// output for an untrusted document. A host that cannot run the worker is
	// refused here, before Chrome is started for a result that could not be used.
	if !convertPDFWorkerAvailable(ctx.App.Dir) {
		spend()
		return errors.New("convert_to_pdf: unavailable_provider")
	}
	// Chrome runs under the same memory limit as this process: what the parse
	// left behind (the source, the pieces the document was built from) goes back
	// to the system before it starts, not when the collector next gets to it.
	debug.FreeOSMemory()
	renderCtx, cancel := context.WithTimeout(flowStepContext(ctx), convertRenderTimeout)
	defer cancel()
	pdf, err := convertRenderPDF(renderCtx, doc)
	if err != nil {
		spend()
		// The log keeps the renderer's own words; the flow error is a fixed code.
		log.Printf("convert_to_pdf [%s]: render: %v", filepath.Base(ctx.App.Dir), err)
		code := conversionErrorCode(err)
		if code == "unsupported_file" {
			code = "render_failed"
		}
		return fmt.Errorf("convert_to_pdf: %s", code)
	}
	inspectCtx, inspectCancel := context.WithTimeout(flowStepContext(ctx), pdfStampInspectStepTimeout)
	inspection, err := convertInspectPDF(inspectCtx, ctx.App.Dir, "pdf", pdf)
	inspectCancel()
	spend()
	if err != nil {
		log.Printf("convert_to_pdf [%s]: inspect: %v", filepath.Base(ctx.App.Dir), err)
		return fmt.Errorf("convert_to_pdf: %s", convertInspectErrorCode(err))
	}
	path, sha, err := savePrivateConversionOutput(ctx, step, source.logical, source.scope, sourceSHA, ".pdf", pdf, pdfStampMaxOutputBytes)
	if err != nil {
		return err
	}
	publishPrivateConversionOutput(ctx, step, source.logical, sourceSHA, path, sha, inspection.PageCount)
	return nil
}

// renderHTMLToPDF prints one self-contained HTML document with the sandboxed
// headless Chrome `GET /pdf/<page>` uses (pdf_sandbox.go): the document is
// served from the isolated origin through the sandbox proxy, which here
// tunnels to no host at all and answers anything but the document with 403, and
// the document's own policy (docxPrintCSP) allows no script and no network.
func renderHTMLToPDF(ctx context.Context, doc []byte) ([]byte, error) {
	chrome := pdfChromeLocator()
	if chrome == "" {
		return nil, errConversionChromeUnavailable
	}
	sandbox, err := newPDFSandbox(doc, docxPrintCSP, nil)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	defer sandbox.Close()
	workDir, err := os.MkdirTemp("", "benmore-pdf-*")
	if err != nil {
		return nil, fmt.Errorf("work dir: %w", err)
	}
	defer os.RemoveAll(workDir)
	pdfPath := filepath.Join(workDir, "out.pdf")
	cmd := exec.CommandContext(ctx, chrome, pdfChromeArgs(sandbox.ProxyAddr(), sandbox.DocURL(), pdfPath, filepath.Join(workDir, "profile"))...)
	cmd.WaitDelay = 5 * time.Second
	output, err := runPDFChrome(ctx, cmd, pdfPath)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: Chrome %s: %v: %s", errConversionRenderFailed, classifyPDFRendererFailure(err).reason, err, tailBytes(output, pdfRendererLogTail))
	}
	if !pdfOutputComplete(pdfPath) {
		return nil, fmt.Errorf("%w: no complete PDF", errConversionRenderFailed)
	}
	// Over the size the PDF worker reads, the print is refused before it is
	// read into this process.
	info, err := os.Stat(pdfPath)
	if err != nil || info.Size() > pdfStampMaxInputBytes {
		return nil, errPDFStampLimit
	}
	return os.ReadFile(pdfPath)
}

func tailBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

func execStepExportDOCX(ctx *FlowContext, step *FlowStep) error {
	cfg := step.ExportDOCX
	if ctx == nil || ctx.App == nil || cfg == nil || cfg.SourcePath == "" {
		return errors.New("export_docx requires an app and source_path")
	}
	source, err := authorizePrivateConversionSource(ctx, step, cfg.SourcePath)
	if err != nil {
		return err
	}
	// As `run: extract_text`: one bounded wait for a turn to read the source
	// and for the file-work slot (acquireExtractTextSourceStage).
	waitCtx, waitCancel := context.WithTimeout(flowStepContext(ctx), appMCPPDFTotalTimeout)
	defer waitCancel()
	leaveStage, admitted := acquireExtractTextSourceStage(waitCtx, ctx.App.Dir)
	if !admitted {
		return errors.New("export_docx: limit_exceeded")
	}
	defer leaveStage()
	if err := source.read(ctx, step); err != nil {
		return err
	}
	sum := sha256.Sum256(source.data)
	sourceSHA := hex.EncodeToString(sum[:])
	result, code := extractPrivatePDFText(ctx, waitCtx, leaveStage, source.data, true)
	if code != "" {
		return fmt.Errorf("export_docx: %s", code)
	}
	// The extractor's output is capped; a partial document is never written.
	if result.truncated {
		return errors.New("export_docx: limit_exceeded")
	}
	if strings.TrimSpace(strings.Join(result.pages, "")) == "" {
		return errors.New("export_docx: no_text")
	}
	docx, err := buildDOCX(result.pages)
	if err != nil {
		return fmt.Errorf("export_docx: %s", conversionErrorCode(err))
	}
	path, sha, err := savePrivateConversionOutput(ctx, step, source.logical, source.scope, sourceSHA, ".docx", docx, DefaultIngestLimits().MaxFileBytes)
	if err != nil {
		return err
	}
	publishPrivateConversionOutput(ctx, step, source.logical, sourceSHA, path, sha, len(result.pages))
	return nil
}

// buildDOCX writes a minimal valid .docx: one paragraph per line of each
// page's text, and a page break before every page after the first. The bytes
// are deterministic for the same text (fixed entry times).
func buildDOCX(pages []string) ([]byte, error) {
	var body strings.Builder
	for i, page := range pages {
		for j, line := range strings.Split(page, "\n") {
			body.WriteString("<w:p>")
			if i > 0 && j == 0 {
				body.WriteString("<w:pPr><w:pageBreakBefore/></w:pPr>")
			}
			if line != "" {
				var text bytes.Buffer
				if err := xml.EscapeText(&text, []byte(line)); err != nil {
					return nil, err
				}
				body.WriteString(`<w:r><w:t xml:space="preserve">` + text.String() + "</w:t></w:r>")
			}
			body.WriteString("</w:p>")
		}
	}
	parts := []struct{ name, content string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="` + ooxmlContentTypesNS + `"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="` + ooxmlWordMainCT + `"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="rId1" Type="` + ooxmlOfficeDocumentRel + `" Target="word/document.xml"/></Relationships>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<w:document xmlns:w="` + ooxmlWordNS + `"><w:body>` + body.String() + `</w:body></w:document>`},
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, part := range parts {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: part.name, Method: zip.Deflate})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(part.content)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if int64(out.Len()) > DefaultIngestLimits().MaxFileBytes {
		return nil, ErrIngestTooLarge
	}
	return out.Bytes(), nil
}
