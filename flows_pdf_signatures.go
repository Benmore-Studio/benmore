//go:build !cli

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	pdfStampInspectStepTimeout = 90 * time.Second
	pdfStampRenderStepTimeout  = 120 * time.Second
)

type authoredPDFPlacement struct {
	Page          int          `json:"page"`
	Rect          pdfStampRect `json:"rect"`
	SignaturePath string       `json:"signature_path"`
	SignatureSHA  string       `json:"signature_sha256"`
}

type pdfPlacementFingerprint struct {
	Page         int          `json:"page"`
	Rect         pdfStampRect `json:"rect"`
	SignatureSHA string       `json:"signature_sha256"`
}

func execStepInspectPrivateUpload(ctx *FlowContext, step *FlowStep) error {
	if ctx == nil || ctx.App == nil || step.InspectPrivateUpload == nil {
		return errors.New("inspect_private_upload requires an app, source_path and kind")
	}
	stepCtx, cancel := context.WithTimeout(flowStepContext(ctx), pdfStampInspectStepTimeout)
	defer cancel()
	path := strings.TrimSpace(interpolateCtx(step.InspectPrivateUpload.SourcePath, ctx))
	kind := step.InspectPrivateUpload.Kind
	if kind != "pdf" && kind != "png" {
		return errors.New("inspect_private_upload kind must be pdf or png")
	}
	// The uploader rule, before any byte is read: with `with.record` a file
	// the row does not vouch for is refused; without it the file is read and
	// a log line names one the caller did not upload (flows_upload_owner.go).
	if why := pdfStepSourceRefusal(ctx, step, path); why != "" {
		return fmt.Errorf("inspect_private_upload refused: %s", why)
	}
	normalize := step.InspectPrivateUpload.Normalize
	var scope string
	if normalize {
		record := step.UploadRecord
		if kind != "pdf" || record == nil || ctx.Tx != nil {
			return errors.New("normalize requires kind: pdf and with.record outside a transaction")
		}
		if err := uploadsAllowed(ctx.App); err != nil {
			return err
		}
		id := strings.TrimSpace(interpolateCtx(record.ID, ctx))
		if ctx.taintedRef(step.InspectPrivateUpload.SourcePath) != "" && !flowCallerCanReadRecord(ctx, record.Table, id) {
			return errors.New("inspect_private_upload refused: the caller cannot read the source record")
		}
		scope = privateConversionScope(record.Table, id)
	}
	// The worker child runs under the app's file-work slot, taken before the
	// file is read (admitPDFWorkerStep).
	leave, err := admitPDFWorkerStep(ctx, stepCtx, step.Type)
	if err != nil {
		return err
	}
	defer leave()
	data, logical, err := readAppPrivateStorageContext(ctx, stepCtx, path, pdfStampMaxInputBytes)
	if err != nil {
		return err
	}
	if (kind == "pdf" && strings.ToLower(filepath.Ext(logical)) != ".pdf") || (kind == "png" && strings.ToLower(filepath.Ext(logical)) != ".png") {
		return errors.New("inspect_private_upload kind does not match the private file extension")
	}
	inspection, err := inspectPrivateUploadWorker(stepCtx, ctx.App.Dir, kind, data, normalize)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	result := map[string]any{"kind": kind, "source_path": logical, "source_sha256": hex.EncodeToString(sum[:])}
	if kind == "pdf" {
		result["page_count"] = inspection.PageCount
		result["pages"] = inspection.Pages
		if normalize {
			copyPath, copySHA, err := savePrivateCopy(stepCtx, ctx, step, logical, scope, hex.EncodeToString(sum[:]), ".pdf", inspection.Copy, pdfStampMaxOutputBytes)
			if err != nil {
				return err
			}
			result["normalized"], result["normalized_path"], result["normalized_sha256"] = true, copyPath, copySHA
		}
	} else {
		result["width"] = inspection.Width
		result["height"] = inspection.Height
	}
	publishPDFStepOutput(ctx, step.Name, result)
	return nil
}

func execStepRenderPDFSignatures(ctx *FlowContext, step *FlowStep) error {
	if ctx == nil || ctx.App == nil || step.RenderPDFSignatures == nil {
		return errors.New("render_pdf_signatures requires an app and render configuration")
	}
	stepCtx, cancel := context.WithTimeout(flowStepContext(ctx), pdfStampRenderStepTimeout)
	defer cancel()
	config := step.RenderPDFSignatures
	rawSource := strings.TrimSpace(interpolateCtx(config.SourcePath, ctx))
	// The uploader rule for the source, before any byte is read: with
	// `with.record` (the row that stores source_path) a file the row does not
	// vouch for is refused; without it the file is read and a log line names
	// one the caller did not upload.
	if why := pdfStepSourceRefusal(ctx, step, rawSource); why != "" {
		return fmt.Errorf("render_pdf_signatures refused: %s", why)
	}
	// The worker children run under the app's file-work slot, taken before
	// the source and the signature images are read and held through the save
	// (admitPDFWorkerStep).
	leave, err := admitPDFWorkerStep(ctx, stepCtx, step.Type)
	if err != nil {
		return err
	}
	defer leave()
	source, sourcePath, err := readAppPrivatePDFContext(ctx, stepCtx, rawSource)
	if err != nil {
		return err
	}
	sourceSum := sha256.Sum256(source)
	sourceSHA := hex.EncodeToString(sourceSum[:])
	expectedSourceSHA := strings.ToLower(strings.TrimSpace(interpolateCtx(config.SourceSHA256, ctx)))
	if !validSHA256(expectedSourceSHA) || expectedSourceSHA != sourceSHA {
		return errors.New("render_pdf_signatures source hash does not match the approved source snapshot")
	}
	geometry, err := appMCPInspectPrivateUpload(stepCtx, ctx.App.Dir, "pdf", source)
	if err != nil {
		return err
	}
	placements, err := decodeAuthoredPDFPlacements(interpolateCtx(config.PlacementsJSON, ctx))
	if err != nil {
		return err
	}
	workerPlacements := make([]pdfStampPlacement, len(placements))
	fingerprintPlacements := make([]pdfPlacementFingerprint, len(placements))
	var totalSignatureBytes uint64
	for i, placement := range placements {
		if placement.Page > geometry.PageCount {
			return fmt.Errorf("signature placement %d references page %d in a %d-page PDF", i+1, placement.Page, geometry.PageCount)
		}
		// `record:` names the row of the source PDF, not of a signature image:
		// an image is read with a log line when the caller did not upload it.
		// Its hash must be known to place it, and the inspect step that
		// reports the hash applies its own `record:`.
		pdfStepUploadRefusal(ctx, step.Type, nil, placement.SignaturePath)
		signature, _, err := readAppPrivateSignatureContext(ctx, stepCtx, placement.SignaturePath)
		if err != nil {
			return fmt.Errorf("signature placement %d: %w", i+1, err)
		}
		totalSignatureBytes, err = reservePDFStampImageBytes(totalSignatureBytes, len(signature))
		if err != nil {
			return errors.New("signature images exceed the aggregate size limit")
		}
		sum := sha256.Sum256(signature)
		actualSHA := hex.EncodeToString(sum[:])
		wantSHA := strings.ToLower(strings.TrimSpace(placement.SignatureSHA))
		if !validSHA256(wantSHA) || wantSHA != actualSHA {
			return fmt.Errorf("signature placement %d does not match the approved image snapshot", i+1)
		}
		workerPlacements[i] = pdfStampPlacement{Page: placement.Page, Rect: placement.Rect, Signature: signature}
		fingerprintPlacements[i] = pdfPlacementFingerprint{Page: placement.Page, Rect: placement.Rect, SignatureSHA: actualSHA}
	}
	inputSHA, err := pdfStampInputFingerprint(sourceSHA, fingerprintPlacements, config.Flatten)
	if err != nil {
		return err
	}
	result, err := appMCPPDFStamp(stepCtx, ctx.App.Dir, source, workerPlacements, config.Flatten)
	if err != nil {
		return err
	}
	// Key each uploaded artifact by its canonical input fingerprint and the
	// actual output hash; app-level durable job CAS chooses the winning
	// completion and losing artifacts remain private for reconciliation.
	key := "uploads/private/__pdf_stamp__/" + inputSHA + "/" + result.SHA256 + ".pdf"
	backend := storageBackendForApp(ctx.App)
	if backend == nil {
		return errors.New("PDF output storage is unavailable")
	}
	// The stamped copy holds the source document: it is recorded as made from
	// the source uploader's file before its bytes are stored, so that
	// account's erasure removes it with the source (upload_derived.go). It
	// gets no uploader record: the reference rule alone applies.
	if err := recordDerivedUpload(ctx, sourcePath, key); err != nil {
		log.Printf("render_pdf_signatures [%s]: recording the source of %s: %v", filepath.Base(ctx.App.Dir), key, err)
		return errors.New("persist stamped PDF: the output's source could not be recorded")
	}
	// A retry with the same inputs yields the same key. On local disk a save
	// truncates the file in place, so an existing exact-hash file is reused,
	// never rewritten under a reader. Remote storage replaces objects whole and
	// answers 403 (not 404) for a missing private key, so it is not read first.
	if _, local := backend.(*LocalStorage); local {
		if existing, _, readErr := readAppPrivateStorageContext(ctx, stepCtx, key, pdfStampMaxOutputBytes); readErr == nil {
			sum := sha256.Sum256(existing)
			if hex.EncodeToString(sum[:]) != result.SHA256 {
				return errors.New("content-addressed PDF output already exists with different bytes")
			}
			publishPDFStepOutput(ctx, step.Name, pdfStampOutput(sourcePath, key, result.SHA256, inputSHA, geometry.PageCount))
			return nil
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return fmt.Errorf("check existing PDF output: %w", readErr)
		}
	}
	_, storedPath, err := persistPDFStampOutput(
		func() error {
			if err := stepCtx.Err(); err != nil {
				return err
			}
			_, err := backend.Save(key, bytes.NewReader(result.PDF))
			return err
		},
		func() ([]byte, string, error) {
			return readAppPrivateStorageContext(ctx, stepCtx, key, pdfStampMaxOutputBytes)
		},
		result.PDF,
		result.SHA256,
	)
	if err != nil {
		return fmt.Errorf("persist stamped PDF: %w", err)
	}
	publishPDFStepOutput(ctx, step.Name, pdfStampOutput(sourcePath, storedPath, result.SHA256, inputSHA, geometry.PageCount))
	return nil
}

// admitPDFWorkerStep admits `run: inspect_private_upload` or `run:
// render_pdf_signatures` to the work its sandboxed PDF worker child does, the
// way the other document steps are admitted: a signed-in user with no
// extractor time left is refused, then the step waits for the app's file-work
// slot (and with it for the process-wide limit). Without the slot a step's
// child would start beside whatever else the app is running: a parser at its
// 512 MiB cap, a conversion, another worker. The wait ends with stepCtx, the
// step's own deadline and its request's, and both refusals are the fixed
// `<step>: limit_exceeded` of the other steps. The returned function gives
// the slot back and charges the time it was held to the user's budget.
func admitPDFWorkerStep(ctx *FlowContext, stepCtx context.Context, name string) (leave func(), err error) {
	budgetKey := ""
	if ctx.Session != nil && ctx.Session.UserID != 0 {
		budgetKey = extractTextBudgetKey(ctx.App.Dir, ctx.Session.UserID)
		if !extractTextBudgetAllows(budgetKey, time.Now()) {
			return nil, fmt.Errorf("%s: %w", name, errPDFBusy)
		}
	}
	release, admitted := appMCPAcquireFileWork(stepCtx, ctx.App.Dir)
	if !admitted {
		return nil, fmt.Errorf("%s: %w", name, errPDFBusy)
	}
	started := time.Now()
	return func() {
		release()
		if budgetKey != "" {
			extractTextBudgetSpend(budgetKey, started, time.Since(started))
		}
	}, nil
}

func reservePDFStampImageBytes(total uint64, next int) (uint64, error) {
	if next <= 0 || total > uint64(pdfStampMaxImagesBytes) || uint64(next) > uint64(pdfStampMaxImagesBytes)-total {
		return total, errors.New("aggregate signature image limit exceeded")
	}
	return total + uint64(next), nil
}

func persistPDFStampOutput(save func() error, readback func() ([]byte, string, error), expected []byte, expectedSHA string) ([]byte, string, error) {
	saveErr := save()
	stored, path, readErr := readback()
	if readErr != nil {
		if saveErr != nil {
			return nil, "", fmt.Errorf("save failed: %v; bounded readback failed: %w", saveErr, readErr)
		}
		return nil, "", fmt.Errorf("bounded readback failed: %w", readErr)
	}
	sum := sha256.Sum256(stored)
	if hex.EncodeToString(sum[:]) != expectedSHA || (saveErr == nil && !bytes.Equal(stored, expected)) {
		return nil, "", errors.New("stored PDF output failed exact hash readback")
	}
	return stored, path, nil
}

func publishPDFStepOutput(ctx *FlowContext, name string, result map[string]any) {
	ctx.DataMu.Lock()
	ctx.Data[name] = result
	ctx.Data[name+".outputs"] = result
	ctx.DataMu.Unlock()
	ctx.flatCache.invalidate()
}

// pdfStampInputFingerprint keys an output by everything that shapes it, so a
// flattened and an unflattened copy of the same input never share a key. A
// false flatten is left out, which keeps the keys of existing outputs.
func pdfStampInputFingerprint(sourceSHA string, placements []pdfPlacementFingerprint, flatten bool) (string, error) {
	canonical, err := json.Marshal(struct {
		SourceSHA  string                    `json:"source_sha256"`
		Placements []pdfPlacementFingerprint `json:"placements"`
		Flatten    bool                      `json:"flatten,omitempty"`
	}{SourceSHA: sourceSHA, Placements: placements, Flatten: flatten})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func pdfStampOutput(sourcePath, outputPath, outputSHA, inputSHA string, pageCount int) map[string]any {
	return map[string]any{"source_path": sourcePath, "path": outputPath, "sha256": outputSHA, "input_sha256": inputSHA, "page_count": pageCount}
}

func decodeAuthoredPDFPlacements(raw string) ([]authoredPDFPlacement, error) {
	if len(raw) == 0 || len(raw) > pdfStampWorkerHeaderMaxBytes {
		return nil, errors.New("placements_json is missing or too large")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var placements []authoredPDFPlacement
	if err := decoder.Decode(&placements); err != nil {
		return nil, fmt.Errorf("invalid placements_json: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("placements_json contains trailing data")
	}
	if len(placements) == 0 || len(placements) > pdfStampMaxPlacements {
		return nil, errors.New("placements_json count is outside the supported range")
	}
	for i, placement := range placements {
		if placement.Page < 1 || validatePDFStampRect(placement.Rect) != nil || !validSHA256(strings.ToLower(strings.TrimSpace(placement.SignatureSHA))) {
			return nil, fmt.Errorf("placement %d has invalid page, rectangle or signature hash", i+1)
		}
	}
	return placements, nil
}

func validSHA256(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func readAppPrivatePDF(ctx *FlowContext, raw string) ([]byte, string, error) {
	return readAppPrivatePDFContext(ctx, flowStepContext(ctx), raw)
}

func readAppPrivatePDFContext(ctx *FlowContext, requestCtx context.Context, raw string) ([]byte, string, error) {
	data, logical, err := readAppPrivateStorageContext(ctx, requestCtx, raw, pdfStampMaxInputBytes)
	if err != nil {
		return nil, "", err
	}
	if strings.ToLower(filepath.Ext(logical)) != ".pdf" {
		return nil, "", errors.New("source_path must reference a private PDF")
	}
	return data, logical, nil
}

func readAppPrivateSignatureContext(ctx *FlowContext, requestCtx context.Context, raw string) ([]byte, string, error) {
	data, logical, err := readAppPrivateStorageContext(ctx, requestCtx, raw, pdfStampMaxImageBytes)
	if err != nil {
		return nil, "", err
	}
	if strings.ToLower(filepath.Ext(logical)) != ".png" {
		return nil, "", errors.New("signature_path must reference a private PNG")
	}
	return data, logical, nil
}

func readAppPrivateStorage(ctx *FlowContext, raw string, maxBytes int64) ([]byte, string, error) {
	return readAppPrivateStorageContext(ctx, flowStepContext(ctx), raw, maxBytes)
}

func readAppPrivateStorageContext(ctx *FlowContext, requestCtx context.Context, raw string, maxBytes int64) ([]byte, string, error) {
	if ctx == nil || ctx.App == nil || raw == "" || maxBytes <= 0 || appMCPArtifactStorageReference(raw) {
		return nil, "", errors.New("private storage reference is invalid")
	}
	if requestCtx == nil {
		return nil, "", errors.New("private storage read requires a context")
	}
	if err := requestCtx.Err(); err != nil {
		return nil, "", err
	}
	backend := storageBackendForApp(ctx.App)
	if backend == nil {
		return nil, "", errors.New("private storage is unavailable")
	}
	logical, err := privateUploadPath(ctx.App, backend, raw)
	if err != nil {
		return nil, "", fmt.Errorf("private storage reference refused: %w", err)
	}
	if local, ok := backend.(*LocalStorage); ok {
		root := filepath.Join(local.Dir, "uploads")
		target := filepath.Join(local.Dir, filepath.FromSlash(logical))
		file, ok := openStoredUpload(root, target)
		if !ok {
			return nil, logical, os.ErrNotExist
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
		if err != nil {
			return nil, logical, err
		}
		if int64(len(data)) > maxBytes {
			return nil, logical, ErrIngestTooLarge
		}
		if err := requestCtx.Err(); err != nil {
			return nil, logical, err
		}
		return data, logical, nil
	}
	if s3, ok := backend.(*S3Storage); ok {
		return readAppS3Object(requestCtx, s3, logical, maxBytes)
	}
	if cdn, ok := backend.(*CDNStorage); ok {
		return readAppCDNObject(requestCtx, ctx.App, cdn, logical, maxBytes)
	}
	return nil, logical, errors.New("configured private storage backend does not support bounded reads")
}

func readAppS3Object(requestCtx context.Context, store *S3Storage, key string, maxBytes int64) ([]byte, string, error) {
	response, err := store.FetchContext(requestCtx, key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, key, os.ErrNotExist
		}
		return nil, key, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, key, fmt.Errorf("private object read returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, key, err
	}
	if int64(len(data)) > maxBytes {
		return nil, key, ErrIngestTooLarge
	}
	return data, key, nil
}

func flowStepContext(ctx *FlowContext) context.Context {
	if ctx != nil && ctx.Request != nil {
		return ctx.Request.Context()
	}
	return context.Background()
}

func readAppCDNObject(requestCtx context.Context, app *App, _ *CDNStorage, logical string, maxBytes int64) ([]byte, string, error) {
	data, _, err := appMCPReadPrivateUpload(requestCtx, app, logical, maxBytes)
	if err != nil {
		return nil, logical, err
	}
	return data, logical, nil
}

// extractTextOutputBytes caps the text one `run: extract_text` step puts in
// the flow context; the parser's own cap (64 MiB) is far above what a step
// output, a job row or a response should carry.
const extractTextOutputBytes = 1 << 20

// extractTextErrorCode maps a read or parser failure to a fixed code. Parser
// and tool text never reaches the flow error.
func extractTextErrorCode(err error) string {
	switch {
	case errors.Is(err, errAppMCPPDFUnavailable):
		return "unavailable_provider"
	case errors.Is(err, ErrIngestEncrypted):
		return "encrypted_pdf"
	case errors.Is(err, errAppMCPPDFResourceExhausted):
		return "resource_exhausted"
	case errors.Is(err, ErrIngestLimit), errors.Is(err, ErrIngestTooLarge):
		return "limit_exceeded"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout"
	}
	return "unsupported_file" // ErrIngestUnsupported, ErrIngestCorrupt and any other tool failure
}

// extractTextReadTimeout bounds the private read that precedes the cache
// lookup and the slot wait.
const extractTextReadTimeout = 2 * time.Minute

// execStepExtractText is `run: extract_text`: the text of a private PDF, page
// by page, from the connector's isolated Poppler/Tesseract extractor. It runs
// only in a background run (job, scheduled, data event), never inside a
// `transaction: true` flow, and always names the row that owns the file
// (`with.record`): that row must reference the file and the uploader must own
// it (flowPrivateUploadOwnerRefusal); when a request chose the reference, the
// signed-in caller must also be able to read the row: the table's read mode,
// the credential's read scope and the per-row scope (flowCallerCanReadRecord).
// Results are cached by file hash and each user has an extraction-time budget
// (flows_extract_text_limits.go).
func execStepExtractText(ctx *FlowContext, step *FlowStep) error {
	cfg := step.ExtractText
	if ctx == nil || ctx.App == nil || cfg == nil || cfg.SourcePath == "" {
		return errors.New("extract_text requires an app and source_path")
	}
	if !ctx.backgroundRun {
		return errors.New("extract_text runs only in an async, enqueued or scheduled flow, not in a synchronous request flow")
	}
	// A job or cron transaction holds the app's write lock (BEGIN IMMEDIATE)
	// for as long as the step waits for its slot and extracts: up to 20
	// minutes in which no other write could commit.
	if ctx.Tx != nil {
		return errors.New(extractTextTransactionMessage)
	}
	record := step.UploadRecord
	if record == nil {
		return errors.New("extract_text: name the row that owns the file with `with.record: {table, id}`")
	}
	path := strings.TrimSpace(interpolateCtx(cfg.SourcePath, ctx))
	tainted := ctx.taintedRef(cfg.SourcePath) != ""
	backend := storageBackendForApp(ctx.App)
	logical, err := privateUploadPath(ctx.App, backend, path)
	if err != nil {
		return fmt.Errorf("extract_text: %s", extractTextErrorCode(err))
	}
	recordID := strings.TrimSpace(interpolateCtx(record.ID, ctx))
	if why := flowPrivateUploadOwnerRefusal(ctx, record, recordID, backend, path, logical); why != "" {
		return fmt.Errorf("extract_text refused: %s", why)
	}
	// The record vouches for the file, but a request chose which record: the
	// caller must be allowed to read that row (table read mode, credential
	// scope and row scope: flowCallerCanReadRecord), or naming a victim's row
	// and its file_url would pass.
	if tainted && !flowCallerCanReadRecord(ctx, record.Table, recordID) {
		return errors.New("extract_text refused: the signed-in caller cannot read the `record:` row")
	}
	ocr := cfg.OCR == nil || *cfg.OCR
	// One bounded wait covers the turn to read the source and the file-work
	// slot. The source is read before the slot because the result cache is
	// keyed by its hash, so only extractTextWaitingSources runs of an app may
	// hold one while they wait (acquireExtractTextSourceStage).
	waitCtx, waitCancel := context.WithTimeout(flowStepContext(ctx), appMCPPDFTotalTimeout)
	defer waitCancel()
	leaveStage, admitted := acquireExtractTextSourceStage(waitCtx, ctx.App.Dir)
	if !admitted {
		return errors.New("extract_text: limit_exceeded")
	}
	defer leaveStage()
	readCtx, readCancel := context.WithTimeout(flowStepContext(ctx), extractTextReadTimeout)
	data, logical, err := readAppPrivateStorageContext(ctx, readCtx, path, DefaultIngestLimits().MaxFileBytes)
	readCancel()
	if err != nil {
		return fmt.Errorf("extract_text: %s", extractTextErrorCode(err))
	}
	result, code := extractPrivatePDFText(ctx, waitCtx, leaveStage, data, ocr)
	if code != "" {
		return fmt.Errorf("extract_text: %s", code)
	}
	publishExtractTextOutput(ctx, step.Name, logical, result)
	return nil
}

// extractPrivatePDFText is the extraction `run: extract_text` and `run:
// export_docx` share: the result cache (by file hash), the signed-in user's
// extractor-time budget and the app's one file-work slot. It returns a fixed
// error code ("" on success), never parser or tool text.
//
// The caller read data while holding one of the app's source stages; waitCtx
// bounds the wait for the slot, and leaveStage is called once the slot is
// held, when this run stops being one that waits with a source in memory.
func extractPrivatePDFText(ctx *FlowContext, waitCtx context.Context, leaveStage func(), data []byte, ocr bool) (extractTextResult, string) {
	sum := sha256.Sum256(data)
	cacheKey := extractTextCacheKey(ctx.App.Dir, hex.EncodeToString(sum[:]), ocr)
	if hit, ok := extractTextCacheGet(cacheKey, time.Now()); ok {
		return hit, ""
	}
	// The budget is per signed-in user; scheduled runs and jobs without an
	// actor are the author's own work (and repeats of the same file are free).
	budgetKey := ""
	if ctx.Session != nil && ctx.Session.UserID != 0 {
		budgetKey = extractTextBudgetKey(ctx.App.Dir, ctx.Session.UserID)
		if !extractTextBudgetAllows(budgetKey, time.Now()) {
			return extractTextResult{}, "limit_exceeded"
		}
	}
	// One slot per app, shared with the connector's file tools: a PDF extraction
	// is a CPU-heavy child for up to 10 minutes with a 512 MiB cap, so an app
	// runs one at a time.
	release, admitted := appMCPAcquireFileWork(waitCtx, ctx.App.Dir)
	if !admitted {
		return extractTextResult{}, "limit_exceeded"
	}
	defer release()
	leaveStage()
	// Another run may have extracted the same file while this one waited.
	if hit, ok := extractTextCacheGet(cacheKey, time.Now()); ok {
		return hit, ""
	}
	stepCtx, cancel := context.WithTimeout(flowStepContext(ctx), appMCPPDFTotalTimeout+time.Minute)
	defer cancel()
	started := time.Now()
	parsed, err := appMCPPDFExtractOCR(stepCtx, ctx.App.Dir, data, ocr)
	if budgetKey != "" {
		extractTextBudgetSpend(budgetKey, started, time.Since(started))
	}
	if err != nil {
		return extractTextResult{}, extractTextErrorCode(err)
	}
	result := newExtractTextResult(parsed)
	extractTextCachePut(cacheKey, result, time.Now())
	return result, ""
}

// extractTextTransactionMessage refuses the step in a `transaction: true`
// flow, at write time and when it runs.
const extractTextTransactionMessage = "`run: extract_text` can't run in a `transaction: true` flow: the job or schedule holds the app's write lock for the whole transaction, and extraction can wait 10 minutes for its slot and take 10 more, so every other write would wait (the write-transaction watchdog ends it first). Extract in a flow without `transaction: true` and write the text with a following `run: sql`; if the write must be atomic with other writes, `run: enqueue` a transactional flow and pass it the text."

// newExtractTextResult turns the extractor's words into the step's per-page
// text, capped at extractTextOutputBytes in total. The words stay in parser
// (reading) order: words of one line are joined by a space, lines by a
// newline, and blocks or paragraphs by a blank line.
func newExtractTextResult(parsed appMCPPDFResult) extractTextResult {
	texts := make([]strings.Builder, parsed.PageCount)
	last := make([]*appMCPPDFBlock, parsed.PageCount)
	confSum := make([]float64, parsed.PageCount)
	confWords := make([]int, parsed.PageCount)
	for i := range parsed.Blocks {
		word := &parsed.Blocks[i]
		if word.Page < 1 || word.Page > len(texts) {
			continue
		}
		// Only OCR words carry a confidence; native-text words never do.
		if word.Confidence != nil {
			confSum[word.Page-1] += *word.Confidence
			confWords[word.Page-1]++
		}
		text, prev := &texts[word.Page-1], last[word.Page-1]
		switch {
		case prev == nil:
		case word.textBlock != prev.textBlock:
			text.WriteString("\n\n")
		case word.textLine != prev.textLine:
			text.WriteByte('\n')
		default:
			text.WriteByte(' ')
		}
		text.WriteString(word.Value)
		last[word.Page-1] = word
	}
	result := extractTextResult{
		sha256: parsed.SHA256, parserVersion: parsed.ParserVersion, engine: parsed.Engine, complete: parsed.Complete,
		quality: slices.Clone(parsed.Quality), pages: make([]string, parsed.PageCount),
		pageOCR: make([]bool, parsed.PageCount), pageConfidence: make([]*float64, parsed.PageCount),
		pageRotation: make([]int, parsed.PageCount),
	}
	copy(result.pageRotation, parsed.OCRRotation)
	for i, n := range confWords {
		// OCR ran on the page (or it has OCR words, for a result built without
		// OCRPages): a page OCR found nothing on stays ocr with no confidence.
		result.pageOCR[i] = n > 0 || (i < len(parsed.OCRPages) && parsed.OCRPages[i])
		if n > 0 {
			mean := math.Round(confSum[i]/float64(n)*100) / 100
			result.pageConfidence[i] = &mean
		}
	}
	budget := extractTextOutputBytes
	for i := range result.pages {
		text := texts[i].String()
		if len(text) > budget {
			text, result.truncated = strings.ToValidUTF8(text[:budget], ""), true
		}
		budget -= len(text)
		result.pages[i] = text
	}
	return result
}

// extractTextEngineOutput is the `engine` output: the installed tool versions,
// each null when they could not be read.
func extractTextEngineOutput(e appMCPPDFEngine) map[string]any {
	version := func(v string) any {
		if v == "" {
			return nil
		}
		return v
	}
	return map[string]any{"pdftotext": version(e.Pdftotext), "tesseract": version(e.Tesseract)}
}

// publishExtractTextOutput writes a fresh output map (a cached result is
// shared, the maps a flow reads are not) and taints it: the text is the
// uploader's content, not the author's, so it stays out of sql_dynamic text.
func publishExtractTextOutput(ctx *FlowContext, name, logical string, r extractTextResult) {
	pages := make([]map[string]any, len(r.pages))
	for i, text := range r.pages {
		page := map[string]any{"page": i + 1, "text": text, "ocr": false, "confidence": nil, "rotation": 0}
		// Guard a result built without the per-page slices.
		if i < len(r.pageOCR) && i < len(r.pageConfidence) {
			page["ocr"] = r.pageOCR[i]
			if i < len(r.pageRotation) {
				page["rotation"] = r.pageRotation[i]
			}
			if c := r.pageConfidence[i]; c != nil {
				page["confidence"] = *c
			}
		}
		pages[i] = page
	}
	quality := slices.Clone(r.quality)
	if quality == nil {
		quality = []string{}
	}
	publishPDFStepOutput(ctx, name, map[string]any{
		"source_path": logical, "source_sha256": r.sha256, "parser_version": r.parserVersion, "engine": extractTextEngineOutput(r.engine),
		"complete": r.complete, "quality_flags": quality, "page_count": len(r.pages),
		"pages": pages, "truncated": r.truncated,
	})
	ctx.markTainted(name)
}

// Only PDF steps opt in. Keep the cause for job handling and logs but
// disclose only this closed set of codes over HTTP.
var errPDFBusy = errors.New("limit_exceeded")

type pdfRefusal struct {
	cause  error
	code   string
	status int
}

func (e *pdfRefusal) Error() string { return e.cause.Error() }
func (e *pdfRefusal) Unwrap() error { return e.cause }
func pdfFlowError(err error) error {
	if err == nil {
		return nil
	}
	for _, r := range []pdfRefusal{
		{errPDFSourceEncrypted, "pdf_password_protected", 422},
		{errPDFSourceSigned, "pdf_signed", 422},
		{errPDFStampLimit, "pdf_too_large", 422},
		{ErrIngestTooLarge, "pdf_too_large", 422},
		{errPDFFormAppearanceMissing, "pdf_form_appearance_missing", 422},
		{errPDFSourceUnreadable, "pdf_unreadable", 422},
		{errPDFBusy, "pdf_busy", 503},
		{context.DeadlineExceeded, "pdf_timeout", 503},
		{errAppMCPPDFUnavailable, "pdf_tools_unavailable", 503},
	} {
		if errors.Is(err, r.cause) {
			r.cause = err
			return &r
		}
	}
	return err
}
func answerPDFRefusal(w http.ResponseWriter, err error, id string) bool {
	var refused *pdfRefusal
	if !errors.As(err, &refused) {
		return false
	}
	w.Header().Set(requestIDHeader, id)
	if refused.status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "5")
	}
	httpJSON(w, refused.status, map[string]any{"error": refused.code, "code": refused.code, "request_id": id})
	return true
}
