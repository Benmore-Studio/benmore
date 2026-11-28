//go:build !cli

package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestAppMCPPDFArgsAreLiteralArgv(t *testing.T) {
	path := "/private/tmp/a b;$(touch nope).pdf"
	args := appMCPPDFWorkerArgs(1234, "/private/tmp/run dir", appMCPPDFTextPath, appMCPPDFTextArgs(path))
	want := []string{"1234", "/private/tmp/run dir", appMCPPDFTextPath, "-bbox-layout", "-f", "1", "-l", "201", path, "-"}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %#v, want %#v", args, want)
	}
	if appMCPPDFWorkerArgs(0, "/tmp", appMCPPDFTextPath, nil) != nil || appMCPPDFWorkerArgs(1, "/tmp", "/bin/sh", nil) != nil {
		t.Fatal("invalid budget or non-whitelisted binary must not produce worker args")
	}
	if got := appMCPPDFRenderArgs(path, "out", 3, appMCPPDFRenderSide([2]float64{612, 792})); strings.Join(got, "\x00") != strings.Join([]string{"-f", "3", "-l", "3", "-singlefile", "-gray", "-scale-to", "3300", "-png", path, "out"}, "\x00") {
		t.Fatalf("render argv = %#v", got)
	}
	if appMCPPDFRenderSide([2]float64{}) != 3300 || appMCPPDFRenderSide([2]float64{3370, 2384}) != appMCPPDFRenderMaxSide || appMCPPDFRenderSide([2]float64{1, 1}) != 64 {
		t.Fatal("render side: unknown size, oversize page or tiny page")
	}
	ocrArgs := appMCPPDFOCRArgs(path)
	if want := []string{path, "stdout", "-l", "eng", "--tessdata-dir", filepath.Dir(appMCPPDFEnglishData), "-c", "tessedit_create_tsv=1"}; strings.Join(ocrArgs, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("OCR argv = %#v, want %#v", ocrArgs, want)
	}
	testArgs := appMCPPDFWorkerInvocationArgs("/tmp/benmore.test", args)
	if len(testArgs) < 4 || testArgs[0] != "-test.run=^$" || testArgs[1] != "--" || testArgs[2] != appMCPPDFWorkerMarker || testArgs[3] != "1234" {
		t.Fatalf("test helper invocation = %#v", testArgs)
	}
}

func TestAppMCPPDFFrozenLimits(t *testing.T) {
	if appMCPPDFMaxPages != 200 || appMCPPDFMaxPixelsPerPage != 40_000_000 || appMCPPDFPageMemoryBytes != 512<<20 || appMCPPDFMaxTempBytes != 512<<20 || appMCPPDFTotalTimeout.String() != "10m0s" || appMCPPDFPageTimeout.String() != "1m0s" {
		t.Fatal("PDF resource contract changed")
	}
	for _, tc := range []struct {
		input int64
		want  int64
	}{{0, appMCPPDFMaxTempBytes}, {25 << 20, appMCPPDFMaxTempBytes - (25 << 20)}, {appMCPPDFMaxTempBytes, 0}, {-1, 0}} {
		if got := appMCPPDFTempBytes(tc.input); got != tc.want {
			t.Errorf("temp budget for input %d = %d, want %d", tc.input, got, tc.want)
		}
	}
}

func TestAppMCPPDFProcessingRecordStoresFrozenContract(t *testing.T) {
	app, _, actorID := newCommandProviderTaskFixture(t)
	id, err := appMCPRecordFileProcessing(app, actorID, "uploads/private/document.pdf", "hash", "private_upload", "v1", "application/pdf", DefaultIngestLimits(), false, []string{"provider_unavailable"})
	if err != nil {
		t.Fatal(err)
	}
	var parser, rawLimits string
	if err := app.DB.QueryRow(`SELECT parser_version,limits_json FROM _benmore_mcp_file_processings WHERE id=?`, id).Scan(&parser, &rawLimits); err != nil {
		t.Fatal(err)
	}
	var record struct {
		PDF map[string]any `json:"pdf"`
	}
	if err := json.Unmarshal([]byte(rawLimits), &record); err != nil {
		t.Fatal(err)
	}
	if parser != appMCPPDFParserVersion || record.PDF["max_pages"] != float64(appMCPPDFMaxPages) || record.PDF["max_decoded_pixels_per_page"] != float64(appMCPPDFMaxPixelsPerPage) || record.PDF["max_temp_bytes"] != float64(appMCPPDFMaxTempBytes) {
		t.Fatalf("parser=%q limits=%s", parser, rawLimits)
	}
}

func TestAppMCPPDFParseBBox(t *testing.T) {
	data := []byte(`<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd"><html xmlns="http://www.w3.org/1999/xhtml"><head></head><body><doc><page width="612.000000" height="792.000000"><flow><block xMin="72" yMin="63" xMax="127" yMax="75"><line xMin="72" yMin="63" xMax="127" yMax="75"><word xMin="10" yMin="20" xMax="40" yMax="30">Hello</word><word xMin="42" yMin="20" xMax="70" yMax="30">world</word></line></block></flow></page></doc></body></html>`)
	pages, err := appMCPPDFParseBBox(data)
	if err != nil || len(pages) != 1 || len(pages[0]) != 2 {
		t.Fatalf("pages=%#v err=%v", pages, err)
	}
	if got := pages[0][1]; got.Page != 1 || got.Ref != "p1w2" || got.BBoxUnit != "points" || got.BBox.XMax != 70 || got.Value != "world" {
		t.Fatalf("block = %#v", got)
	}
	for _, invalid := range [][]byte{
		[]byte(`<doc><page><word xMin="NaN" yMin="0" xMax="2" yMax="1">x</word></page></doc>`),
		[]byte(`<doc><page><word xMin="0" xMin="1" yMin="0" xMax="2" yMax="1">x</word></page></doc>`),
		[]byte(`<doc><page><word xMin="3" yMin="0" xMax="2" yMax="1">x</word></page></doc>`),
		[]byte(`<html xmlns="http://www.w3.org/1999/xhtml"><doc><page><word yMin="0" xMax="2" yMax="1">x</word></page></doc></html>`),
	} {
		if _, err := appMCPPDFParseBBox(invalid); err == nil {
			t.Fatalf("accepted invalid bbox: %s", invalid)
		}
	}
}

func TestAppMCPPDFNativeTextPageQuality(t *testing.T) {
	if got := appMCPPDFNativePageQuality(nil); len(got) != 0 {
		t.Fatalf("empty page quality = %#v", got)
	}
	got := appMCPPDFNativePageQuality([]appMCPPDFBlock{{Page: 1, Value: "native"}})
	if len(got) != 1 || got[0] != "native_text_only_pages" {
		t.Fatalf("native page quality = %#v", got)
	}
}

func TestAppMCPPDFFailurePreservesSourceIdentityWithoutPartialBlocks(t *testing.T) {
	failed := appMCPPDFFailureResult(appMCPPDFResult{
		Blocks:        []appMCPPDFBlock{{Page: 1, Value: "partial"}},
		Complete:      true,
		ParserVersion: appMCPPDFParserVersion,
		SHA256:        "source-hash",
		Quality:       []string{"ocr"},
	})
	if failed.Complete || failed.ParserVersion != appMCPPDFParserVersion || failed.SHA256 != "source-hash" || len(failed.Blocks) != 0 || len(failed.Quality) != 0 {
		t.Fatalf("failure result leaked partial data or lost provenance: %#v", failed)
	}
}

func TestAppMCPPDFParseTSV(t *testing.T) {
	data := []byte("level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n" +
		"5\t1\t1\t1\t1\t1\t12\t24\t30\t10\t87.5\tOCR word\n")
	blocks, err := appMCPPDFParseTSV(data, 4)
	if err != nil || len(blocks) != 1 {
		t.Fatalf("blocks=%#v err=%v", blocks, err)
	}
	if got := blocks[0]; got.Page != 4 || got.Ref != "p4w1" || got.BBoxUnit != "pixels" || got.BBox.XMax != 42 || got.BBox.YMax != 34 || got.Confidence == nil || *got.Confidence != 87.5 || len(got.Quality) != 1 || got.Quality[0] != "ocr" {
		t.Fatalf("block = %#v", got)
	}
	if _, err := appMCPPDFParseTSV([]byte("bad"), 1); err == nil {
		t.Fatal("accepted malformed TSV")
	}
	for _, fields := range [][]string{
		{"5", "1", "1", "1", "1", "1", "0", "0", "1", "1", "NaN", "bad"},
		{"5", "1", "1", "1", "1", "1", strconv.Itoa(int(^uint(0) >> 1)), "0", "1", "1", "90", "overflow x"},
		{"5", "1", "1", "1", "1", "1", "0", strconv.Itoa(int(^uint(0) >> 1)), "1", "1", "90", "overflow y"},
		{"5", "2", "1", "1", "1", "1", "0", "0", "1", "1", "90", "wrong page"},
	} {
		bad := []byte("level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n" + strings.Join(fields, "\t") + "\n")
		if _, err := appMCPPDFParseTSV(bad, 1); err == nil {
			t.Errorf("accepted invalid TSV row %q", fields)
		}
	}
}

func TestAppMCPPDFEncryptedOutput(t *testing.T) {
	for _, tc := range []struct {
		out       string
		encrypted bool
		wantErr   bool
	}{{"Encrypted: yes (print:yes copy:yes algorithm:AES-256)\n", true, false}, {"Encrypted: no\n", false, false}, {"unknown", false, true}} {
		got, err := appMCPPDFEncryptedOutput([]byte(tc.out))
		if (err != nil) != tc.wantErr || got != tc.encrypted {
			t.Errorf("encrypted(%q)=(%v,%v), want (%v,error=%v)", tc.out, got, err, tc.encrypted, tc.wantErr)
		}
	}
}

func TestAppMCPPDFPNGDimensions(t *testing.T) {
	header := []byte{137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 'I', 'H', 'D', 'R', 0, 0, 0x18, 0xb4, 0, 0, 0x18, 0xb4}
	if w, h, err := appMCPPDFPNGDimensions(bytes.NewReader(header)); err != nil || w != appMCPPDFRenderMaxSide || h != appMCPPDFRenderMaxSide || w*h > appMCPPDFMaxPixelsPerPage {
		t.Fatalf("dimensions = %dx%d err=%v", w, h, err)
	}
	tooWide := append([]byte(nil), header...)
	tooWide[18], tooWide[19], tooWide[20] = 0xff, 0xff, 0xff
	if _, _, err := appMCPPDFPNGDimensions(bytes.NewReader(tooWide)); err == nil {
		t.Fatal("accepted over-limit PNG dimensions")
	}
}

func TestAppMCPPDFIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	data := appMCPTestPDF(t, "Hello PDF")
	result, err := appMCPPDFExtract(context.Background(), appDir, data)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Complete || result.SHA256 == "" || len(result.Blocks) == 0 {
		t.Fatalf("incomplete extraction: %#v", result)
	}
	if !strings.Contains(strings.ToLower(joinPDFBlockValues(result.Blocks)), "hello") {
		t.Fatalf("extracted text = %q", joinPDFBlockValues(result.Blocks))
	}
}

func TestAppMCPPDFOCRIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	data := appMCPTestPDFFixture(t, "scanned_hello_world.pdf")
	appMCPAssertPDFHasNoNativeText(t, data)
	result, err := appMCPPDFExtract(context.Background(), appDir, data)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToUpper(joinPDFBlockValues(result.Blocks))
	if !result.Complete || !strings.Contains(text, "HELLO") || !strings.Contains(text, "WORLD") {
		t.Fatalf("OCR extraction complete=%v text=%q", result.Complete, text)
	}
	if result.Engine.Pdftotext == "" || result.Engine.Tesseract == "" {
		t.Fatalf("installed tool versions not read: %#v", result.Engine)
	}
	foundOCR := false
	for _, block := range result.Blocks {
		for _, quality := range block.Quality {
			if quality == "ocr" && block.Confidence != nil && *block.Confidence > 0 && *block.Confidence <= 100 && appMCPPDFValidBox(block.BBox.XMin, block.BBox.YMin, block.BBox.XMax, block.BBox.YMax) {
				foundOCR = true
			}
		}
	}
	if !foundOCR {
		t.Fatalf("OCR blocks do not contain confidence and quality metadata: %#v", result.Blocks)
	}
}

func TestAppMCPPDFEncryptedIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	data := appMCPTestPDFFixture(t, "encrypted_scan.pdf")
	result, err := appMCPPDFExtract(context.Background(), appDir, data)
	if !errors.Is(err, ErrIngestEncrypted) || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("encrypted PDF result=%#v err=%v", result, err)
	}
}

func TestAppMCPPDFRotatedOCRIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	data := appMCPTestPDFFixture(t, "scanned_hello_world_rotated.pdf")
	appMCPAssertPDFHasNoNativeText(t, data)
	result, err := appMCPPDFExtract(context.Background(), appDir, data)
	text := strings.ToUpper(joinPDFBlockValues(result.Blocks))
	if err != nil || !result.Complete || !strings.Contains(text, "HELLO") || !strings.Contains(text, "WORLD") {
		t.Fatalf("rotated OCR extraction complete=%v text=%q err=%v", result.Complete, text, err)
	}
	for _, block := range result.Blocks {
		if block.Confidence == nil || *block.Confidence <= 0 || !appMCPPDFValidBox(block.BBox.XMin, block.BBox.YMin, block.BBox.XMax, block.BBox.YMax) {
			t.Fatalf("rotated OCR block lacks recognized-box confidence: %#v", block)
		}
	}
}

// A scan with a small typed stamp has native words, yet its scanned text is
// read too, and the stamp (seen by both readers) appears once.
func TestAppMCPPDFSparseTextPageOCRIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	result, err := appMCPPDFExtract(context.Background(), appDir, appMCPTestPDFFixture(t, "scanned_hello_world_stamped.pdf"))
	text := strings.ToUpper(joinPDFBlockValues(result.Blocks))
	if err != nil || !result.Complete || !strings.Contains(text, "HELLO") || !strings.Contains(text, "WORLD") || !strings.Contains(text, "RECEIVED") || strings.Count(text, "STAMP") != 1 {
		t.Fatalf("sparse page extraction complete=%v text=%q err=%v", result.Complete, text, err)
	}
	native, ocr := 0, 0
	for _, block := range result.Blocks {
		switch {
		case block.BBoxUnit == "points" && block.Confidence == nil:
			native++
		case block.BBoxUnit == "pixels" && block.Confidence != nil:
			ocr++
		default:
			t.Fatalf("block mixes native and OCR metadata: %#v", block)
		}
	}
	if native != 3 || ocr < 2 || len(result.OCRPages) != 1 || !result.OCRPages[0] || !slices.Contains(result.Quality, "ocr") || slices.Contains(result.Quality, "native_text_only_pages") {
		t.Fatalf("native=%d ocr=%d ocrPages=%v quality=%v", native, ocr, result.OCRPages, result.Quality)
	}
	// With OCR off the page keeps only its native words and is not OCR'd.
	off, err := appMCPPDFExtractOCR(context.Background(), appDir, appMCPTestPDFFixture(t, "scanned_hello_world_stamped.pdf"), false)
	if err != nil || len(off.Blocks) != 3 || off.OCRPages[0] || slices.Contains(off.Quality, "ocr") {
		t.Fatalf("OCR off: blocks=%d ocrPages=%v quality=%v err=%v", len(off.Blocks), off.OCRPages, off.Quality, err)
	}
}

// A page scanned upside down or on its side (the direction Tesseract does not
// read by itself) comes out upright, and its boxes stay in the unturned render.
func TestAppMCPPDFOrientedScanOCRIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	for _, tc := range []struct {
		fixture  string
		rotation int
		// HELLO is the first upright line, ABC-778 the last.
		firstBeforeLast func(first, last appMCPPDFBox) bool
	}{
		{"scanned_paragraph_upside_down.pdf", 180, func(first, last appMCPPDFBox) bool { return first.YMin > last.YMin }},
		{"scanned_paragraph_rotated_90.pdf", 90, func(first, last appMCPPDFBox) bool { return first.XMin < last.XMin }},
	} {
		data := appMCPTestPDFFixture(t, tc.fixture)
		appMCPAssertPDFHasNoNativeText(t, data)
		result, err := appMCPPDFExtract(context.Background(), appDir, data)
		text := strings.ToUpper(joinPDFBlockValues(result.Blocks))
		if err != nil || !result.Complete || !strings.Contains(text, "HELLO WORLD") || !strings.Contains(text, "1234.56") || !strings.Contains(text, "ABC-778") {
			t.Fatalf("%s: complete=%v text=%q err=%v", tc.fixture, result.Complete, text, err)
		}
		if len(result.OCRRotation) != 1 || result.OCRRotation[0] != tc.rotation || !slices.Contains(result.Quality, "ocr_rotated") {
			t.Fatalf("%s: rotation=%v quality=%v, want %d", tc.fixture, result.OCRRotation, result.Quality, tc.rotation)
		}
		var first, last *appMCPPDFBlock
		for i := range result.Blocks {
			switch strings.ToUpper(result.Blocks[i].Value) {
			case "HELLO":
				first = &result.Blocks[i]
			case "ABC-778.", "ABC-778":
				last = &result.Blocks[i]
			}
		}
		if first == nil || last == nil || !tc.firstBeforeLast(first.BBox, last.BBox) {
			t.Fatalf("%s: boxes are not in the unturned render: first=%v last=%v", tc.fixture, first, last)
		}
	}
}

// A child that runs out of memory is reported as resource exhaustion, not as a
// bad file: a render far beyond the 512 MiB cap cannot allocate its bitmap.
func TestAppMCPPDFResourceExhaustionIntegration(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	data := appMCPTestPDF(t, "Hello PDF")
	dir, err := appMCPPDFCreateTempRunDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	input := filepath.Join(dir, "input.pdf")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err = appMCPPDFRun(context.Background(), appMCPPDFRenderPath, appMCPPDFRenderArgs(input, filepath.Join(dir, "page"), 1, 40000), appMCPPDFTempBytes(int64(len(data))), 1, dir)
	if !errors.Is(err, errAppMCPPDFResourceExhausted) {
		t.Fatalf("oversized render: err=%v, want resource exhaustion", err)
	}
	if got := extractTextErrorCode(err); got != "resource_exhausted" {
		t.Fatalf("step code = %q", got)
	}
	_ = appDir
}

func TestAppMCPPDFAllocationFailureMarkers(t *testing.T) {
	for _, stderr := range []string{"Out of memory", "Bogus memory allocation size", "Error in pixCreate: pixdata_malloc fail for data", "terminate called after throwing an instance of 'std::bad_alloc'", "Cannot allocate memory"} {
		if !appMCPPDFAllocationFailure(stderr) {
			t.Fatalf("%q not recognized", stderr)
		}
	}
	if appMCPPDFAllocationFailure("Syntax Error: Couldn't read xref table") {
		t.Fatal("a corrupt-file message read as exhaustion")
	}
	if extractTextErrorCode(errAppMCPPDFResourceExhausted) != "resource_exhausted" || extractTextErrorCode(ErrIngestCorrupt) != "unsupported_file" {
		t.Fatal("step error codes")
	}
}

func TestAppMCPPDFMissingProviderFailsClosed(t *testing.T) {
	appDir := appMCPPDFTestAppDir(t)
	if pdfExtractionAvailable(appDir) {
		t.Skip("PDF tools and required isolation are available; CI runs this test again with the fixed OCR binary hidden")
	}
	data := appMCPTestPDF(t, "unavailable")
	result, err := appMCPPDFExtract(context.Background(), appDir, data)
	if !errors.Is(err, errAppMCPPDFUnavailable) || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("unavailable PDF result=%#v err=%v", result, err)
	}
	sum := sha256.Sum256(data)
	if result.SHA256 != hex.EncodeToString(sum[:]) || result.ParserVersion != appMCPPDFParserVersion {
		t.Fatalf("unavailable result lost source identity: %#v", result)
	}
}

func requireAppMCPPDFIntegrationCapability(t *testing.T) string {
	t.Helper()
	appDir := appMCPPDFTestAppDir(t)
	if !pdfExtractionAvailable(appDir) {
		if os.Getenv("BENMORE_REQUIRE_PDF_INTEGRATION") == "1" {
			t.Fatal("mandatory PDF integration capability is unavailable")
		}
		t.Skip("fixed Poppler/Tesseract binaries, English data, or sandbox probe are unavailable")
	}
	return appDir
}

// appMCPPDFTestAppDir is an app directory holding the files a parser must
// never reach; the sandbox probe proves it unreadable before PDF is available.
func appMCPPDFTestAppDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, dir, "data.db", "app data")
	writeTestFile(t, dir, ".benmore/env", "APP_SECRET=1")
	return dir
}

func appMCPTestPDFFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "mcp", name))
	if err != nil {
		t.Fatalf("read PDF fixture %s: %v", name, err)
	}
	return data
}

func appMCPAssertPDFHasNoNativeText(t *testing.T, data []byte) {
	t.Helper()
	dir, err := appMCPPDFCreateTempRunDir()
	if err != nil {
		t.Fatalf("create isolated fixture directory: %v", err)
	}
	defer os.RemoveAll(dir)
	input := filepath.Join(dir, "fixture.pdf")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), appMCPPDFPageTimeout)
	defer cancel()
	out, _, err := appMCPPDFRun(ctx, appMCPPDFTextPath, appMCPPDFTextArgs(input), appMCPPDFTempBytes(int64(len(data))), appMCPPDFMaxExtractedBytes, dir)
	if err != nil {
		t.Fatalf("isolated pdftotext fixture proof: %v", err)
	}
	pages, err := appMCPPDFParseBBox(out)
	if err != nil || len(pages) != 1 || len(pages[0]) != 0 {
		t.Fatalf("fixture has native text: pages=%#v err=%v", pages, err)
	}
}

func TestAppMCPPDFExtractionFailsClosedWithoutIsolation(t *testing.T) {
	appDir := appMCPPDFTestAppDir(t)
	if appMCPPDFIsolationAvailable(appDir) {
		t.Skip("PDF sandbox is available")
	}
	data := appMCPTestPDF(t, "blocked")
	result, err := appMCPPDFExtract(context.Background(), appDir, data)
	if !errors.Is(err, errAppMCPPDFUnavailable) {
		t.Fatalf("extract without an enforced network filter = %v, want unavailable", err)
	}
	sum := sha256.Sum256(data)
	if result.SHA256 != hex.EncodeToString(sum[:]) || result.ParserVersion != appMCPPDFParserVersion || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("fail-closed result lost provenance or carried partial output: %#v", result)
	}
}

func appMCPTestPDF(t *testing.T, text string) []byte {
	t.Helper()
	content := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET", text)
	return appMCPTestPDFContent(content)
}

func appMCPTestPDFContent(content string) []byte {
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
	}
	var out strings.Builder
	out.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	for i, object := range objects {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, offset := range offsets[1:] {
		fmt.Fprintf(&out, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xref)
	return []byte(out.String())
}

func joinPDFBlockValues(blocks []appMCPPDFBlock) string {
	values := make([]string, 0, len(blocks))
	for _, block := range blocks {
		values = append(values, block.Value)
	}
	return strings.Join(values, " ")
}

// Native and OCR words of a sparse page merge without reading a stamp twice.
func TestAppMCPPDFMergeSparseOCR(t *testing.T) {
	data := []byte(`<doc><page width="200.0" height="100.0"><flow><block><line><word xMin="10" yMin="10" xMax="50" yMax="20">STAMP</word></line></block></flow></page><page><word xMin="0" yMin="0" xMax="1" yMax="1">x</word></page></doc>`)
	pages, sizes, err := appMCPPDFParseBBoxSized(data)
	if err != nil || len(pages) != 2 || sizes[0] != [2]float64{200, 100} || sizes[1] != [2]float64{} {
		t.Fatalf("pages=%v sizes=%v err=%v", pages, sizes, err)
	}
	conf := 90.0
	ocr := []appMCPPDFBlock{
		// pixels at 2x: the same STAMP box, then a word elsewhere, then one that half-overlaps.
		{Page: 1, Ref: "p1w1", BBox: appMCPPDFBox{XMin: 20, YMin: 20, XMax: 100, YMax: 40}, BBoxUnit: "pixels", Value: "STAMP", Confidence: &conf, textLine: 1, textBlock: 1},
		{Page: 1, Ref: "p1w2", BBox: appMCPPDFBox{XMin: 20, YMin: 100, XMax: 100, YMax: 120}, BBoxUnit: "pixels", Value: "HELLO", Confidence: &conf, textLine: 2, textBlock: 1},
		{Page: 1, Ref: "p1w3", BBox: appMCPPDFBox{XMin: 80, YMin: 20, XMax: 160, YMax: 40}, BBoxUnit: "pixels", Value: "EDGE", Confidence: &conf, textLine: 1, textBlock: 2},
		{Page: 1, Ref: "p1w4", BBox: appMCPPDFBox{XMin: 60, YMin: 20, XMax: 140, YMax: 40}, BBoxUnit: "pixels", Value: "HALF", Confidence: &conf, textLine: 1, textBlock: 3},
	}
	merged := appMCPPDFMergeSparseOCR(pages[0], ocr, sizes[0], 400, 200)
	if len(merged) != 3 || merged[0].Value != "STAMP" || merged[0].BBoxUnit != "points" || merged[1].Value != "HELLO" || merged[2].Value != "EDGE" {
		t.Fatalf("merged = %#v", merged)
	}
	// HALF overlaps the native box by exactly half of its area: dropped at >= 50%.
	if len(appMCPPDFMergeSparseOCR(pages[0], ocr[3:], sizes[0], 400, 200)) != 1 {
		t.Fatal("a word half inside a native box was kept")
	}
	if merged[1].Ref != "p1w2" || merged[2].Ref != "p1w3" || merged[1].textLine <= pages[0][0].textLine || merged[1].textBlock <= pages[0][0].textBlock {
		t.Fatalf("OCR refs/order continue after native: %#v", merged)
	}
	if got := appMCPPDFMergeSparseOCR(nil, ocr, [2]float64{}, 400, 200); len(got) != 4 {
		t.Fatalf("empty native page: %d words", len(got))
	}
	// A /Rotate page reports 100x200 while its words and render are landscape.
	if got := appMCPPDFMergeSparseOCR(pages[0], ocr[:1], [2]float64{100, 200}, 400, 200); len(got) != 1 {
		t.Fatalf("a page size in the unrotated frame kept a duplicate: %d words", len(got))
	}
	// No page size: nothing is dropped.
	if got := appMCPPDFMergeSparseOCR(pages[0], ocr, [2]float64{}, 400, 200); len(got) != 5 {
		t.Fatalf("unknown page size dropped words: %d", len(got))
	}
}

// Snapshots stored under an earlier parser version keep their status readable.
func TestAppMCPPDFLegacyParserSnapshotStatusStillDecodes(t *testing.T) {
	_, current, err := appMCPFileParserAndLimits("a.pdf", DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, parser := range append([]string{appMCPPDFParserVersion}, appMCPPDFLegacyParserVersions...) {
		if _, err := appMCPDecodeFileProcessingLimits(parser, string(current)); err != nil {
			t.Fatalf("%s status limits: %v", parser, err)
		}
	}
	if _, err := appMCPDecodeFileProcessingLimits("poppler-tesseract-v0", string(current)); err == nil {
		t.Fatal("an unknown parser version decoded")
	}
}

func TestAppMCPPDFOSDAndTurning(t *testing.T) {
	good := []byte("Page number: 0\nOrientation in degrees: 90\nRotate: 270\nOrientation confidence: 8.34\nScript: Latin\n")
	if rotate, confidence, ok := appMCPPDFParseOSD(good); !ok || rotate != 270 || confidence != 8.34 {
		t.Fatalf("parse OSD = %d %v %v", rotate, confidence, ok)
	}
	for _, bad := range []string{"", "Rotate: 270\n", "Rotate: 45\nOrientation confidence: 5\n", "Rotate: 90\nRotate: 90\nOrientation confidence: 5\n", "Rotate: 90\nOrientation confidence: NaN\n"} {
		if _, _, ok := appMCPPDFParseOSD([]byte(bad)); ok {
			t.Fatalf("accepted OSD output %q", bad)
		}
	}
	// A marked pixel turned and unturned lands back where it started.
	dir := t.TempDir()
	const w, h, px, py = 5, 3, 3, 0
	src := image.NewGray(image.Rect(0, 0, w, h))
	src.SetGray(px, py, color.Gray{Y: 255})
	file, err := os.Create(filepath.Join(dir, "src.png"))
	if err != nil || png.Encode(file, src) != nil || file.Close() != nil {
		t.Fatal("write source PNG")
	}
	for _, degrees := range []int{90, 180, 270} {
		dst := filepath.Join(dir, fmt.Sprintf("turned-%d.png", degrees))
		if err := appMCPPDFRotatePNG(filepath.Join(dir, "src.png"), dst, degrees, 1<<20); err != nil {
			t.Fatalf("turn %d: %v", degrees, err)
		}
		in, err := os.Open(dst)
		if err != nil {
			t.Fatal(err)
		}
		turned, err := png.Decode(in)
		in.Close()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for y := 0; y < turned.Bounds().Dy(); y++ {
			for x := 0; x < turned.Bounds().Dx(); x++ {
				if v, _, _, _ := turned.At(x, y).RGBA(); v != 0 {
					back := appMCPPDFUnturnBox(appMCPPDFBox{XMin: float64(x), YMin: float64(y), XMax: float64(x + 1), YMax: float64(y + 1)}, degrees, w, h)
					found = back == appMCPPDFBox{XMin: px, YMin: py, XMax: px + 1, YMax: py + 1}
				}
			}
		}
		if !found {
			t.Fatalf("turn %d: the marked pixel did not map back", degrees)
		}
	}
	if err := appMCPPDFRotatePNG(filepath.Join(dir, "src.png"), filepath.Join(dir, "x.png"), 45, 1<<20); err == nil {
		t.Fatal("turned by 45 degrees")
	}
}

func TestAppMCPPDFParseVersion(t *testing.T) {
	for _, tc := range []struct{ out, prefix, want string }{
		{"pdftotext version 22.12.0\nCopyright 2005-2022", "pdftotext version ", "22.12.0"},
		{"\ntesseract 5.3.0\n leptonica-1.82.0", "tesseract ", "5.3.0"},
		{"tesseract 5.3.0-rc1+git", "tesseract ", "5.3.0-rc1+git"},
		{"tesseract 5.3.0; rm -rf /", "tesseract ", ""},
		{"tesseract " + strings.Repeat("9", 40), "tesseract ", ""},
		{"nothing here", "tesseract ", ""},
	} {
		if got := appMCPPDFParseVersion(tc.out, tc.prefix); got != tc.want {
			t.Fatalf("parse %q = %q, want %q", tc.out, got, tc.want)
		}
	}
}

// ---- OCR benchmark ----
//
// TestAppMCPPDFOCRBenchmark builds scanned pages with known text (a native
// PDF page rendered by Poppler, degraded in Go, wrapped as an image-only PDF),
// runs the real extractor and scores what it returns against the text it drew.
// A score that moves past a tolerance from testdata/mcp/ocr_benchmark_baseline.json
// fails the test. Regenerate the baseline for the installed Tesseract major
// version with BENMORE_OCR_BENCH_UPDATE=1.

type ocrBenchCase struct {
	name    string
	lines   []string // the page body, one text line each
	table   bool     // lay the lines out as rows of three columns split on "|"
	stamp   []string // native text drawn over the scan (a mixed page)
	degrade func(*image.Gray, *rand.Rand) *image.Gray
}

type ocrBenchScore struct {
	CER        float64 `json:"cer"`
	WER        float64 `json:"wer"`
	DoseRecall float64 `json:"dose_recall"`
	Invented   float64 `json:"invented_rate"`
}

type ocrBenchBaseline struct {
	Aggregate ocrBenchScore            `json:"aggregate"`
	Cases     map[string]ocrBenchScore `json:"cases"`
}

var ocrBenchDoseRE = regexp.MustCompile(`(\d+(?:\.\d+)?)\s?(mg|ml|mcg)\b`)

var ocrBenchProse = []string{
	"Patient was started on metformin 500 mg twice daily after the visit.",
	"Warfarin 5 mg was held and the INR rechecked in three days.",
	"Give amoxicillin 250 mg every eight hours for ten days.",
	"The infusion ran at 0.5 mL per minute without any reaction.",
	"Atorvastatin 40 mg at night; review the lipid panel in six weeks.",
	"Lisinopril 10 mg each morning and monitor blood pressure at home.",
	"Dexamethasone 4 mg was given before the procedure as planned.",
	"Salbutamol 100 mcg per puff, two puffs when needed for wheeze.",
	"Reference number 4471 was filed on the second of March by the clinic.",
	"Insulin glargine 100 units per mL was stored in the refrigerator.",
	"The nurse recorded a weight of 82 kg and a pulse of 74 at rest.",
	"Follow up with the surgeon is booked for the fourth of April.",
}

var ocrBenchTable = []string{
	"Drug | Dose | Frequency",
	"Metformin | 500 mg | twice daily",
	"Warfarin | 5 mg | once daily",
	"Amoxicillin | 250 mg | three times daily",
	"Atorvastatin | 40 mg | at night",
	"Saline | 0.5 mL | per minute",
	"Ibuprofen | 100 mg | when needed",
	"Salbutamol | 100 mcg | two puffs",
}

func ocrBenchCases() []ocrBenchCase {
	turn := func(deg int) func(*image.Gray, *rand.Rand) *image.Gray {
		return func(g *image.Gray, _ *rand.Rand) *image.Gray { return ocrBenchTurn(g, deg) }
	}
	return []ocrBenchCase{
		{name: "clean", lines: ocrBenchProse},
		{name: "fax_noise", lines: ocrBenchProse, degrade: ocrBenchFax},
		{name: "skew", lines: ocrBenchProse, degrade: func(g *image.Gray, _ *rand.Rand) *image.Gray { return ocrBenchSkew(g, 2.5) }},
		{name: "turn90", lines: ocrBenchProse, degrade: turn(90)},
		{name: "turn180", lines: ocrBenchProse, degrade: turn(180)},
		{name: "turn270", lines: ocrBenchProse, degrade: turn(270)},
		{name: "mixed_native_and_scanned", lines: ocrBenchProse, stamp: []string{"RECEIVED 2026-11-17 REF 4471 BATCH 12"}},
		{name: "table", lines: ocrBenchTable, table: true},
		{name: "dose_strings", lines: []string{
			"Take 100 mg now.", "Then 40 mg at noon.", "Flush with 0.5 mL of saline.", "Give 250 mg by mouth.",
			"Repeat 5 mg in the evening.", "Use 100 mcg per puff.", "Stop at 0.5 mL.", "Limit is 40 mg a day.",
		}},
		{name: "dose_strings_fax", lines: []string{
			"Take 100 mg now.", "Then 40 mg at noon.", "Flush with 0.5 mL of saline.", "Give 250 mg by mouth.",
			"Repeat 5 mg in the evening.", "Use 100 mcg per puff.", "Stop at 0.5 mL.", "Limit is 40 mg a day.",
		}, degrade: ocrBenchFax},
	}
}

// ocrBenchContent is the content stream of the page body at 11 pt.
func ocrBenchContent(c ocrBenchCase) string {
	var b strings.Builder
	if !c.table {
		b.WriteString("BT /F1 11 Tf 16 TL 54 730 Td\n")
		for _, line := range c.lines {
			fmt.Fprintf(&b, "(%s) Tj T*\n", line)
		}
		b.WriteString("ET\n")
		return b.String()
	}
	b.WriteString("0.8 w\n")
	y := 730
	for i, row := range c.lines {
		for col, cell := range strings.Split(row, " | ") {
			fmt.Fprintf(&b, "BT /F1 11 Tf %d %d Td (%s) Tj ET\n", 60+col*170, y, cell)
		}
		fmt.Fprintf(&b, "54 %d m 560 %d l S\n", y-6, y-6)
		if i == 0 {
			fmt.Fprintf(&b, "54 %d m 560 %d l S\n", y+14, y+14)
		}
		y -= 26
	}
	return b.String()
}

// ocrBenchTruth is the page text in the order the extractor returns it: on a
// page that has native words, those come first and the OCR words follow.
func ocrBenchTruth(c ocrBenchCase) string {
	words := []string{}
	for _, line := range c.stamp {
		words = append(words, strings.Fields(line)...)
	}
	for _, line := range c.lines {
		words = append(words, strings.Fields(strings.ReplaceAll(line, " | ", " "))...)
	}
	return strings.ToLower(strings.Join(words, " "))
}

// ocrBenchRender renders a native PDF page to a gray image at 200 dpi with the
// extractor's own sandboxed Poppler.
func ocrBenchRender(t *testing.T, pdf []byte) *image.Gray {
	t.Helper()
	dir, err := appMCPPDFCreateTempRunDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	input := filepath.Join(dir, "page.pdf")
	if err := os.WriteFile(input, pdf, 0600); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(dir, "out")
	if _, _, err := appMCPPDFRun(context.Background(), appMCPPDFRenderPath, appMCPPDFRenderArgs(input, prefix, 1, 2200), appMCPPDFTempBytes(int64(len(pdf))), 1, dir); err != nil {
		t.Fatalf("render benchmark page: %v", err)
	}
	f, err := os.Open(prefix + ".png")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	gray := image.NewGray(image.Rect(0, 0, img.Bounds().Dx(), img.Bounds().Dy()))
	draw.Draw(gray, gray.Bounds(), img, img.Bounds().Min, draw.Src)
	return gray
}

// ocrBenchScanPDF wraps a gray image as a one-page PDF (200 dpi) and draws
// the native stamp lines, if any, over it.
func ocrBenchScanPDF(g *image.Gray, stamp []string) []byte {
	var raw bytes.Buffer
	zw := zlib.NewWriter(&raw)
	_, _ = zw.Write(g.Pix) // Pix rows are contiguous: NewGray strides by width
	_ = zw.Close()
	w, h := g.Bounds().Dx(), g.Bounds().Dy()
	pw, ph := float64(w)*72/200, float64(h)*72/200
	content := fmt.Sprintf("q %.2f 0 0 %.2f 0 0 cm /Im0 Do Q\n", pw, ph)
	if len(stamp) > 0 {
		content += "BT /F1 11 Tf 16 TL 54 40 Td\n"
		for _, line := range stamp {
			content += fmt.Sprintf("(%s) Tj T*\n", line)
		}
		content += "ET\n"
	}
	var out bytes.Buffer
	offsets := []int{}
	add := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.4\n")
	add("<< /Type /Catalog /Pages 2 0 R >>")
	add("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im0 5 0 R >> /Font << /F1 4 0 R >> >> /Contents 6 0 R >>", pw, ph))
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	offsets = append(offsets, out.Len())
	fmt.Fprintf(&out, "5 0 obj\n<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length %d >>\nstream\n", w, h, raw.Len())
	out.Write(raw.Bytes())
	out.WriteString("\nendstream\nendobj\n")
	add(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, offset := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return out.Bytes()
}

// ocrBenchTurn turns a page clockwise by 90, 180 or 270 degrees.
func ocrBenchTurn(g *image.Gray, degrees int) *image.Gray {
	w, h := g.Bounds().Dx(), g.Bounds().Dy()
	if degrees == 180 {
		out := image.NewGray(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				out.Pix[(h-1-y)*w+(w-1-x)] = g.Pix[y*w+x]
			}
		}
		return out
	}
	out := image.NewGray(image.Rect(0, 0, h, w))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if degrees == 90 {
				out.Pix[x*h+(h-1-y)] = g.Pix[y*w+x]
			} else {
				out.Pix[(w-1-x)*h+y] = g.Pix[y*w+x]
			}
		}
	}
	return out
}

// ocrBenchSkew rotates a page about its centre (nearest pixel, white fill).
func ocrBenchSkew(g *image.Gray, degrees float64) *image.Gray {
	w, h := g.Bounds().Dx(), g.Bounds().Dy()
	out := image.NewGray(image.Rect(0, 0, w, h))
	sin, cos := math.Sincos(degrees * math.Pi / 180)
	cx, cy := float64(w)/2, float64(h)/2
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			sx := cos*(float64(x)-cx) + sin*(float64(y)-cy) + cx
			sy := -sin*(float64(x)-cx) + cos*(float64(y)-cy) + cy
			ix, iy := int(sx+0.5), int(sy+0.5)
			if ix >= 0 && iy >= 0 && ix < w && iy < h {
				out.Pix[y*w+x] = g.Pix[iy*w+ix]
			} else {
				out.Pix[y*w+x] = 255
			}
		}
	}
	return out
}

// ocrBenchFax adds grain, salt and pepper, faint streaks and a hard 1-bit
// threshold, the look of a poor fax.
func ocrBenchFax(g *image.Gray, r *rand.Rand) *image.Gray {
	w, h := g.Bounds().Dx(), g.Bounds().Dy()
	out := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		streak := 0.0
		if y%197 < 2 {
			streak = 60
		}
		for x := 0; x < w; x++ {
			v := float64(g.Pix[y*w+x]) + r.NormFloat64()*28 - streak
			switch p := r.Float64(); {
			case p < 0.004:
				v = 0
			case p > 0.996:
				v = 255
			}
			if v < 150 {
				out.Pix[y*w+x] = 0
			} else {
				out.Pix[y*w+x] = 255
			}
		}
	}
	return out
}

func ocrBenchEditDistance[T comparable](a, b []T) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(min(prev[j]+1, cur[j-1]+1), prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func ocrBenchDoses(text string) []string {
	found := []string{}
	for _, m := range ocrBenchDoseRE.FindAllStringSubmatch(strings.ToLower(text), -1) {
		found = append(found, m[1]+" "+m[2])
	}
	return found
}

// ocrBenchScoreText scores extracted text against the drawn text: character
// and word error rates, the share of dose strings read back exactly, and the
// share of dose strings in the output that the page never had.
func ocrBenchScoreText(truth, got string) ocrBenchScore {
	truth = strings.Join(strings.Fields(strings.ToLower(truth)), " ")
	got = strings.Join(strings.Fields(strings.ToLower(got)), " ")
	score := ocrBenchScore{
		CER: float64(ocrBenchEditDistance([]rune(truth), []rune(got))) / float64(len([]rune(truth))),
		WER: float64(ocrBenchEditDistance(strings.Fields(truth), strings.Fields(got))) / float64(len(strings.Fields(truth))),
	}
	want := map[string]int{}
	for _, d := range ocrBenchDoses(truth) {
		want[d]++
	}
	total, matched, read := len(ocrBenchDoses(truth)), 0, 0
	for _, d := range ocrBenchDoses(got) {
		read++
		if want[d] > 0 {
			want[d]--
			matched++
		}
	}
	if total > 0 {
		score.DoseRecall = float64(matched) / float64(total)
	} else {
		score.DoseRecall = 1
	}
	if read > 0 {
		score.Invented = float64(read-matched) / float64(read)
	}
	return score
}

func ocrBenchMean(scores map[string]ocrBenchScore) ocrBenchScore {
	var sum ocrBenchScore
	for _, s := range scores {
		sum.CER += s.CER
		sum.WER += s.WER
		sum.DoseRecall += s.DoseRecall
		sum.Invented += s.Invented
	}
	n := float64(len(scores))
	return ocrBenchScore{sum.CER / n, sum.WER / n, sum.DoseRecall / n, sum.Invented / n}
}

// ocrBenchRegressed names what got worse than the baseline by more than the
// tolerance (a case may move twice as much as the aggregate).
func ocrBenchRegressed(label string, got, base ocrBenchScore, scale float64) []string {
	var out []string
	if got.CER > base.CER+0.02*scale {
		out = append(out, fmt.Sprintf("%s: CER %.4f vs baseline %.4f", label, got.CER, base.CER))
	}
	if got.WER > base.WER+0.04*scale {
		out = append(out, fmt.Sprintf("%s: WER %.4f vs baseline %.4f", label, got.WER, base.WER))
	}
	if got.DoseRecall < base.DoseRecall-0.06*scale {
		out = append(out, fmt.Sprintf("%s: dose recall %.4f vs baseline %.4f", label, got.DoseRecall, base.DoseRecall))
	}
	if got.Invented > base.Invented+0.02*scale {
		out = append(out, fmt.Sprintf("%s: invented rate %.4f vs baseline %.4f", label, got.Invented, base.Invented))
	}
	return out
}

func TestAppMCPPDFOCRBenchmark(t *testing.T) {
	appDir := requireAppMCPPDFIntegrationCapability(t)
	rng := rand.New(rand.NewSource(7))
	scores := map[string]ocrBenchScore{}
	engine := ""
	for _, c := range ocrBenchCases() {
		page := ocrBenchRender(t, appMCPTestPDFContent(ocrBenchContent(c)))
		if c.degrade != nil {
			page = c.degrade(page, rng)
		}
		result, err := appMCPPDFExtract(context.Background(), appDir, ocrBenchScanPDF(page, c.stamp))
		if err != nil || !result.Complete {
			t.Fatalf("%s: complete=%v err=%v", c.name, result.Complete, err)
		}
		engine = result.Engine.Tesseract
		scores[c.name] = ocrBenchScoreText(ocrBenchTruth(c), joinPDFBlockValues(result.Blocks))
		t.Logf("%-26s CER %.4f  WER %.4f  dose recall %.2f  invented %.2f  rotation %v", c.name, scores[c.name].CER, scores[c.name].WER, scores[c.name].DoseRecall, scores[c.name].Invented, result.OCRRotation)
	}
	current := ocrBenchBaseline{Aggregate: ocrBenchMean(scores), Cases: scores}
	t.Logf("aggregate (Tesseract %s): CER %.4f  WER %.4f  dose recall %.4f  invented %.4f", engine, current.Aggregate.CER, current.Aggregate.WER, current.Aggregate.DoseRecall, current.Aggregate.Invented)
	major, _, _ := strings.Cut(engine, ".")
	path := filepath.Join("testdata", "mcp", "ocr_benchmark_baseline.json")
	baselines := map[string]ocrBenchBaseline{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &baselines); err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
	}
	if os.Getenv("BENMORE_OCR_BENCH_UPDATE") == "1" {
		baselines["tesseract-"+major] = current
		raw, err := json.MarshalIndent(baselines, "", "  ")
		if err != nil || os.WriteFile(path, append(raw, '\n'), 0o644) != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return
	}
	base, ok := baselines["tesseract-"+major]
	if !ok {
		t.Fatalf("no baseline for Tesseract %s in %s: run with BENMORE_OCR_BENCH_UPDATE=1", engine, path)
	}
	failures := ocrBenchRegressed("aggregate", current.Aggregate, base.Aggregate, 1)
	for name, score := range scores {
		failures = append(failures, ocrBenchRegressed(name, score, base.Cases[name], 2.5)...)
	}
	slices.Sort(failures)
	if len(failures) > 0 {
		t.Fatalf("OCR quality fell past the tolerance (Tesseract %s):\n%s", engine, strings.Join(failures, "\n"))
	}
}

// The benchmark's scores and its tolerance check behave on text with a known
// answer (no OCR needed).
func TestAppMCPPDFOCRBenchmarkScoring(t *testing.T) {
	truth := "give 100 mg now then 0.5 mL later"
	if s := ocrBenchScoreText(truth, "Give 100 mg now then 0.5 mL later"); s.CER != 0 || s.WER != 0 || s.DoseRecall != 1 || s.Invented != 0 {
		t.Fatalf("perfect read scored %+v", s)
	}
	s := ocrBenchScoreText(truth, "give 400 mg now then 0.5 mL later and 9 mg")
	if s.DoseRecall != 0.5 || s.Invented < 0.66 || s.Invented > 0.67 || s.WER <= 0 || s.CER <= 0 {
		t.Fatalf("one wrong dose and one invented dose scored %+v", s)
	}
	if got := ocrBenchScoreText(truth, "give 100mg now then 0.5ml later"); got.DoseRecall != 1 {
		t.Fatalf("a dose with no space is still a dose: %+v", got)
	}
	base := ocrBenchScore{CER: 0.02, WER: 0.05, DoseRecall: 1, Invented: 0}
	if r := ocrBenchRegressed("x", ocrBenchScore{CER: 0.03, WER: 0.07, DoseRecall: 0.97, Invented: 0.01}, base, 1); len(r) != 0 {
		t.Fatalf("a move inside the tolerance failed: %v", r)
	}
	if r := ocrBenchRegressed("x", ocrBenchScore{CER: 0.2, WER: 0.5, DoseRecall: 0.5, Invented: 0.3}, base, 1); len(r) != 4 {
		t.Fatalf("a large drop reported %d of 4 metrics: %v", len(r), r)
	}
}

// The page image is written by parser children into the run directory, and
// the turn reads it in the app process: only a regular file is read (never
// through a symbolic link), its declared size is checked before any decode,
// and the turned copy is a new file of bounded size.
func TestAppMCPPDFRotatePNGReadsOnlyARegularFileAndBoundsItsWork(t *testing.T) {
	dir := t.TempDir()
	gray := image.NewGray(image.Rect(0, 0, 3, 2))
	for i := range gray.Pix {
		gray.Pix[i] = uint8(10 * (i + 1))
	}
	writePNG := func(path string) {
		t.Helper()
		f, err := os.Create(path)
		if err != nil || png.Encode(f, gray) != nil || f.Close() != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	// A PNG of the app, outside the run directory, and a link to it where the
	// page image is expected.
	outside := filepath.Join(t.TempDir(), "private-signature.png")
	writePNG(outside)
	link := filepath.Join(dir, "page-linked.png")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("no symbolic links here")
	}
	if err := appMCPPDFRotatePNG(link, filepath.Join(dir, "from-link.png"), 180, 1<<20); err == nil {
		t.Errorf("a source that is a symbolic link to a file outside the run directory was read and turned")
	}
	if _, err := os.Stat(filepath.Join(dir, "from-link.png")); err == nil {
		t.Errorf("a turned copy of the linked file was written")
	}
	// A link that names a file in the same directory is refused too, and so is
	// anything that is not a regular file.
	page := filepath.Join(dir, "page.png")
	writePNG(page)
	inner := filepath.Join(dir, "page-inner-link.png")
	if err := os.Symlink("page.png", inner); err != nil {
		t.Fatal(err)
	}
	if err := appMCPPDFRotatePNG(inner, filepath.Join(dir, "from-inner.png"), 90, 1<<20); err == nil {
		t.Errorf("a source that is a symbolic link was followed")
	}
	if err := os.Mkdir(filepath.Join(dir, "page-dir.png"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appMCPPDFRotatePNG(filepath.Join(dir, "page-dir.png"), filepath.Join(dir, "from-dir.png"), 90, 1<<20); err == nil {
		t.Errorf("a directory was accepted as the page image")
	}
	// The file itself still turns, exactly.
	turned := filepath.Join(dir, "turned.png")
	if err := appMCPPDFRotatePNG(page, turned, 90, 1<<20); err != nil {
		t.Fatalf("a regular page image: %v", err)
	}
	f, err := os.Open(turned)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(f)
	f.Close()
	if err != nil || img.Bounds().Dx() != 2 || img.Bounds().Dy() != 3 || color.GrayModel.Convert(img.At(1, 0)).(color.Gray).Y != 10 {
		t.Errorf("turned image: %v %v", err, img)
	}
	// An existing output is neither replaced nor followed, and the output is bounded.
	if err := appMCPPDFRotatePNG(page, turned, 90, 1<<20); err == nil {
		t.Errorf("an existing output file was replaced")
	}
	if err := appMCPPDFRotatePNG(page, filepath.Join(dir, "tiny.png"), 90, 10); !errors.Is(err, ErrIngestLimit) {
		t.Errorf("an output over its byte bound: %v", err)
	}
	// Declared dimensions over the turn's pixel bound are refused from the
	// header: these files hold no pixel data, so a decode would fail otherwise.
	for _, dims := range [][2]uint32{{4001, 4000}, {65535, 65535}, {1 << 31, 1}, {0xFFFFFFFF, 0xFFFFFFFF}} {
		src := filepath.Join(dir, fmt.Sprintf("declared-%d.png", dims[0]))
		if err := os.WriteFile(src, docxTestPNGHeader(dims[0], dims[1], 8, 0, 0), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := appMCPPDFRotatePNG(src, src+".out", 90, 1<<30); !errors.Is(err, ErrIngestLimit) {
			t.Errorf("declared %dx%d: %v, want a limit error before any decode", dims[0], dims[1], err)
		}
		if _, err := os.Stat(src + ".out"); err == nil {
			t.Errorf("declared %dx%d: an output was written", dims[0], dims[1])
		}
	}
}
