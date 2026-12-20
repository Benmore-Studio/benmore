//go:build !cli

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// These PDF extraction limits are a connector contract. Keep resource caps
// here rather than inheriting app-configurable ingest limits.
const (
	appMCPPDFMaxPages          = 200
	appMCPPDFMaxPixelsPerPage  = 40_000_000
	appMCPPDFPageTimeout       = 60 * time.Second
	appMCPPDFPageMemoryBytes   = 512 << 20
	appMCPPDFMaxTempBytes      = 512 << 20
	appMCPPDFTotalTimeout      = 10 * time.Minute
	appMCPPDFMaxExtractedBytes = 64 << 20
	appMCPPDFMaxBlocks         = 100_000
	appMCPPDFRenderMaxSide     = 6324 // 6324² is below 40 MP.
	// OCR renders a page at 300 dpi, grayscale: Tesseract's own sweet spot, and
	// a Letter page is 8 MP instead of 31 MP at the side cap. A page of unknown
	// size renders 3300 px on its long side (Letter/A4 at 300 dpi).
	appMCPPDFRenderDPI         = 300
	appMCPPDFRenderUnknownSide = 3300
	// Orientation: a page whose first OCR pass reads below this mean confidence
	// is checked with Tesseract's orientation detection (a page that already
	// reads well is upright). Detection is believed from this confidence up,
	// and a re-read after turning the page only replaces the first read when
	// its mean confidence is higher. A render above this many pixels is not
	// turned (the decode and the copy are held in the app process).
	appMCPPDFOrientationSkipConfidence = 80.0
	appMCPPDFOSDMinConfidence          = 1.0
	appMCPPDFMaxRotatePixels           = 16_000_000
	// A page with fewer native words than this is also OCR'd (when OCR is on):
	// a typed stamp or header on a scan is a line or two, while the thinnest
	// real text page (a short letter) carries well over 40 words.
	appMCPPDFSparsePageWords = 40
)

const (
	appMCPPDFTextPath      = "/usr/bin/pdftotext"
	appMCPPDFRenderPath    = "/usr/bin/pdftoppm"
	appMCPPDFOCRPath       = "/usr/bin/tesseract"
	appMCPPDFInfoPath      = "/usr/bin/pdfinfo"
	appMCPPDFEnglishData   = "/usr/share/tesseract-ocr/5/tessdata/eng.traineddata"
	appMCPPDFOSDData       = "/usr/share/tesseract-ocr/5/tessdata/osd.traineddata"
	appMCPPDFTempRootPath  = "/tmp/benmore-document-ingest"
	appMCPPDFParserVersion = "poppler-tesseract-v4"
	appMCPPDFWorkerMarker  = "--benmore-internal-pdf-worker"
)

// appMCPPDFLegacyParserVersions are versions of snapshots already stored: their
// processing status still reads, and a new ingest stores a snapshot under the
// current version instead of reusing them.
var appMCPPDFLegacyParserVersions = []string{"poppler-tesseract-v1", "poppler-tesseract-v2", "poppler-tesseract-v3"}

var errAppMCPPDFUnavailable = errors.New("pdf extraction tools unavailable")

// errAppMCPPDFResourceExhausted: a tool ran out of its memory or CPU limit (it
// was killed by the CPU limit or the kernel, or reported an allocation
// failure). Not a verdict on the file: another run with less load may succeed.
var errAppMCPPDFResourceExhausted = errors.New("pdf extraction exceeded its memory or CPU limits")

// appMCPPDFAllocationFailure reports tool output that names a failed
// allocation: Poppler prints "Out of memory" (and still exits 0) or, past its
// allocation guard, "Bogus memory allocation size", Leptonica "malloc fail",
// and a C++ allocation failure names bad_alloc.
func appMCPPDFAllocationFailure(stderr string) bool {
	message := strings.ToLower(stderr)
	for _, marker := range []string{"out of memory", "bogus memory allocation", "malloc fail", "bad_alloc", "cannot allocate memory"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

type appMCPPDFBox struct {
	XMin float64 `json:"x_min"`
	YMin float64 `json:"y_min"`
	XMax float64 `json:"x_max"`
	YMax float64 `json:"y_max"`
}

type appMCPPDFBlock struct {
	Page       int          `json:"page"`
	Ref        string       `json:"ref"`
	BBox       appMCPPDFBox `json:"bbox"`
	BBoxUnit   string       `json:"bbox_unit"`
	Value      string       `json:"value"`
	Confidence *float64     `json:"confidence,omitempty"`
	Quality    []string     `json:"quality,omitempty"`
	// Where the parser put the word on its page: the ordinal of its line and
	// of its block or paragraph (0 when the output names none).
	// `run: extract_text` joins words into page text with them. Unexported:
	// the connector result and stored snapshots carry words and boxes only.
	textLine, textBlock int
}

type appMCPPDFResult struct {
	Blocks        []appMCPPDFBlock `json:"blocks"`
	Complete      bool             `json:"complete"`
	ParserVersion string           `json:"parser_version"`
	SHA256        string           `json:"sha256"`
	Quality       []string         `json:"quality_flags"`
	// PageCount is read by `run: extract_text`; the connector result omits it.
	PageCount int `json:"-"`
	// OCRPages[i] is true when OCR ran on page i+1, even if it found no words
	// (handwriting, a faint fax). Read by `run: extract_text`.
	OCRPages []bool `json:"-"`
	// OCRRotation[i] is the clockwise degrees (0, 90, 180 or 270) page i+1 was
	// turned to read upright; its OCR boxes are still in the unturned render.
	OCRRotation []int `json:"-"`
	// Engine is the installed tool versions this run used. It is not part of the
	// stored snapshot (which a later run of another build may reuse).
	Engine appMCPPDFEngine `json:"-"`
}

// pdfExtractionFixedFiles are the tool binaries and trained data extraction
// reads at fixed paths (scripts/install-doc-tools.sh puts them there). A
// variable only so a test can point it at files of its own.
var pdfExtractionFixedFiles = []string{appMCPPDFTextPath, appMCPPDFRenderPath, appMCPPDFOCRPath, appMCPPDFInfoPath, appMCPPDFEnglishData, appMCPPDFOSDData}

// pdfExtractionMissingFiles returns the fixed files that are absent or
// unusable, and how many are in place. Some missing while others are in place
// is a host set up for an earlier set of files (one without the orientation
// data, say): pdfExtractionAvailable logs which are missing, so extraction
// does not go unavailable with nothing saying why.
func pdfExtractionMissingFiles() (missing []string, present int) {
	for _, path := range pdfExtractionFixedFiles {
		info, err := os.Stat(path)
		usable := err == nil && info.Mode().IsRegular() &&
			(strings.HasSuffix(path, ".traineddata") || info.Mode()&0111 != 0)
		if usable {
			present++
		} else {
			missing = append(missing, path)
		}
	}
	return missing, present
}

// pdfExtractionPartialInstall names the missing files of a host that has some
// of the document tools but not all, or "" when all or none are in place.
func pdfExtractionPartialInstall() string {
	missing, present := pdfExtractionMissingFiles()
	if len(missing) == 0 || present == 0 {
		return ""
	}
	return strings.Join(missing, ", ")
}

var pdfPartialInstallLogged sync.Once

// pdfExtractionAvailable reports whether the fixed tools are installed and a
// parser child can run confined away from appDir (see appMCPPDFIsolationAvailable).
func pdfExtractionAvailable(appDir string) bool {
	if missing, present := pdfExtractionMissingFiles(); len(missing) > 0 {
		if present > 0 {
			// Once per process: the caller only ever sees unavailable_provider.
			pdfPartialInstallLogged.Do(func() {
				log.Printf("[pdf] extraction is unavailable: %s missing while the other document tools are installed; run scripts/install-doc-tools.sh as root", strings.Join(missing, ", "))
			})
		}
		return false
	}
	return appMCPPDFIsolationAvailable(appDir)
}

func appMCPPDFTempBytes(inputBytes int64) int64 {
	if inputBytes < 0 || inputBytes >= appMCPPDFMaxTempBytes {
		return 0
	}
	return appMCPPDFMaxTempBytes - inputBytes
}

func appMCPPDFWorkerArgs(tempBytes int64, tempDir, binary string, args []string) []string {
	if tempBytes < 1 || tempBytes > appMCPPDFMaxTempBytes || tempDir == "" || (binary != appMCPPDFTextPath && binary != appMCPPDFInfoPath && binary != appMCPPDFRenderPath && binary != appMCPPDFOCRPath) {
		return nil
	}
	argv := []string{strconv.FormatInt(tempBytes, 10), tempDir, binary}
	return append(argv, args...)
}

func appMCPPDFWorkerInvocationArgs(executable string, workerArgs []string) []string {
	if strings.HasSuffix(filepath.Base(executable), ".test") {
		args := []string{"-test.run=^$", "--", appMCPPDFWorkerMarker}
		return append(args, workerArgs...)
	}
	args := []string{appMCPPDFWorkerMarker}
	return append(args, workerArgs...)
}

func appMCPPDFTextArgs(inputPath string) []string {
	return []string{"-bbox-layout", "-f", "1", "-l", strconv.Itoa(appMCPPDFMaxPages + 1), inputPath, "-"}
}

// appMCPPDFRenderSide is the long side in pixels at which a page of the given
// size in points (width, height; 0 when unknown) is rendered.
func appMCPPDFRenderSide(size [2]float64) int {
	long := math.Max(size[0], size[1])
	if !(long > 0) {
		return appMCPPDFRenderUnknownSide
	}
	return min(max(int(math.Ceil(long*appMCPPDFRenderDPI/72)), 64), appMCPPDFRenderMaxSide)
}

func appMCPPDFRenderArgs(inputPath, outputPrefix string, page, side int) []string {
	return []string{"-f", strconv.Itoa(page), "-l", strconv.Itoa(page), "-singlefile", "-gray", "-scale-to", strconv.Itoa(side), "-png", inputPath, outputPrefix}
}

func appMCPPDFOCRArgs(imagePath string) []string {
	return []string{imagePath, "stdout", "-l", "eng", "--tessdata-dir", filepath.Dir(appMCPPDFEnglishData), "-c", "tessedit_create_tsv=1"}
}

func appMCPPDFEncryptedOutput(out []byte) (bool, error) {
	var found *bool
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Encrypted:") {
			continue
		}
		if found != nil {
			return false, ErrIngestCorrupt
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "Encrypted:" {
			return false, ErrIngestCorrupt
		}
		value := strings.EqualFold(fields[1], "yes")
		if !value && !strings.EqualFold(fields[1], "no") {
			return false, ErrIngestCorrupt
		}
		found = &value
	}
	if found == nil {
		return false, ErrIngestCorrupt
	}
	return *found, nil
}

func appMCPPDFInfoArgs(inputPath string) []string { return []string{inputPath} }

func appMCPPDFCheckEncrypted(ctx context.Context, inputPath string, tempBytes int64, tempDir string) (bool, error) {
	out, _, err := appMCPPDFRun(ctx, appMCPPDFInfoPath, appMCPPDFInfoArgs(inputPath), tempBytes, 64<<10, tempDir)
	if err != nil {
		return false, err
	}
	return appMCPPDFEncryptedOutput(out)
}

func appMCPPDFRun(ctx context.Context, binary string, args []string, tempBytes int64, outputLimit int64, tempDir string) ([]byte, []byte, error) {
	if ctx == nil || ctx.Err() != nil || tempBytes < 1 || outputLimit < 1 || tempDir == "" {
		return nil, nil, errAppMCPPDFUnavailable
	}
	cmd, err := appMCPPDFRestrictedCommand(ctx, binary, args, tempBytes, tempDir)
	if err != nil {
		return nil, nil, errAppMCPPDFUnavailable
	}
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = outputLimit, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if stdout.overflow || stderr.overflow {
		return nil, nil, ErrIngestLimit
	}
	if err == nil && appMCPPDFAllocationFailure(stderr.String()) {
		return nil, nil, errAppMCPPDFResourceExhausted
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if appMCPPDFWorkerFailure(err) {
			return nil, nil, errAppMCPPDFUnavailable
		}
		if appMCPPDFResourceKill(err) || appMCPPDFAllocationFailure(stderr.String()) {
			return nil, nil, errAppMCPPDFResourceExhausted
		}
		message := strings.ToLower(stderr.String())
		if strings.Contains(message, "password") || strings.Contains(message, "encrypted") {
			return nil, stderr.Bytes(), ErrIngestEncrypted
		}
		return nil, stderr.Bytes(), fmt.Errorf("pdf tool failed")
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}

type limitedBuffer struct {
	bytes.Buffer
	max      int64
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - int64(b.Len())
	if remaining <= 0 {
		b.overflow = true
		return 0, ErrIngestLimit
	}
	if int64(len(p)) > remaining {
		n, _ := b.Buffer.Write(p[:remaining])
		b.overflow = true
		return n, ErrIngestLimit
	}
	return b.Buffer.Write(p)
}

type appMCPPDFXML struct {
	Pages [][]appMCPPDFBlock
}

func appMCPPDFParseBBox(data []byte) ([][]appMCPPDFBlock, error) {
	pages, _, err := appMCPPDFParseBBoxSized(data)
	return pages, err
}

// appMCPPDFParseBBoxSized also returns each page's width and height in points
// (0 when the page names none).
func appMCPPDFParseBBoxSized(data []byte) ([][]appMCPPDFBlock, [][2]float64, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true
	var pages [][]appMCPPDFBlock
	var sizes [][2]float64
	page := 0
	word := false
	var current appMCPPDFBlock
	var text strings.Builder
	count := 0
	// `pdftotext -bbox-layout` nests words as flow > block > line > word.
	lineSeq, blockSeq := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, ErrIngestCorrupt
		}
		switch token := token.(type) {
		case xml.StartElement:
			switch token.Name.Local {
			case "page":
				page++
				if page > appMCPPDFMaxPages+1 {
					return nil, nil, ErrIngestLimit
				}
				pages = append(pages, nil)
				var size [2]float64
				for _, attr := range token.Attr {
					switch attr.Name.Local {
					case "width":
						size[0], _ = strconv.ParseFloat(attr.Value, 64)
					case "height":
						size[1], _ = strconv.ParseFloat(attr.Value, 64)
					}
				}
				if !(size[0] > 0 && size[1] > 0) || math.IsInf(size[0], 0) || math.IsInf(size[1], 0) {
					size = [2]float64{}
				}
				sizes = append(sizes, size)
				lineSeq, blockSeq = 0, 0
			case "block":
				blockSeq++
			case "line":
				lineSeq++
			case "word":
				if page == 0 || word {
					return nil, nil, ErrIngestCorrupt
				}
				var coords [4]float64
				seen := [4]bool{}
				for _, attr := range token.Attr {
					idx := -1
					switch attr.Name.Local {
					case "xMin":
						idx = 0
					case "yMin":
						idx = 1
					case "xMax":
						idx = 2
					case "yMax":
						idx = 3
					}
					if idx < 0 {
						continue
					}
					if seen[idx] {
						return nil, nil, ErrIngestCorrupt
					}
					seen[idx] = true
					coords[idx], err = strconv.ParseFloat(attr.Value, 64)
					if err != nil {
						return nil, nil, ErrIngestCorrupt
					}
				}
				for _, required := range seen {
					if !required {
						return nil, nil, ErrIngestCorrupt
					}
				}
				if !appMCPPDFValidBox(coords[0], coords[1], coords[2], coords[3]) {
					return nil, nil, ErrIngestCorrupt
				}
				current = appMCPPDFBlock{Page: page, Ref: fmt.Sprintf("p%dw%d", page, len(pages[page-1])+1), BBox: appMCPPDFBox{XMin: coords[0], YMin: coords[1], XMax: coords[2], YMax: coords[3]}, BBoxUnit: "points", textLine: lineSeq, textBlock: blockSeq}
				text.Reset()
				word = true
			}
		case xml.CharData:
			if word {
				_, _ = text.Write(token)
			}
		case xml.EndElement:
			if token.Name.Local == "word" {
				if !word {
					return nil, nil, ErrIngestCorrupt
				}
				current.Value = strings.TrimSpace(text.String())
				word = false
				if current.Value != "" {
					count++
					if count > appMCPPDFMaxBlocks {
						return nil, nil, ErrIngestLimit
					}
					pages[page-1] = append(pages[page-1], current)
				}
			}
		}
	}
	if page == 0 || word {
		return nil, nil, ErrIngestCorrupt
	}
	return pages, sizes, nil
}

func appMCPPDFNativePageQuality(blocks []appMCPPDFBlock) []string {
	if len(blocks) == 0 {
		return nil
	}
	return []string{"native_text_only_pages"}
}

// appMCPPDFEngine names the installed Poppler and Tesseract versions
// ("" when unknown), read once per process.
type appMCPPDFEngine struct{ Pdftotext, Tesseract string }

var appMCPPDFEngineCache struct {
	sync.Mutex
	value appMCPPDFEngine
	known bool
}

// appMCPPDFEngineVersions runs `pdftotext -v` and `tesseract --version` in the
// sandbox the first time it is asked and remembers a complete answer. Any
// failure leaves the versions unknown for this run and is tried again next time.
func appMCPPDFEngineVersions(ctx context.Context, dir string, tempBytes int64) appMCPPDFEngine {
	appMCPPDFEngineCache.Lock()
	defer appMCPPDFEngineCache.Unlock()
	if appMCPPDFEngineCache.known {
		return appMCPPDFEngineCache.value
	}
	read := func(binary string, args ...string) string {
		pageCtx, cancel := context.WithTimeout(ctx, appMCPPDFPageTimeout)
		defer cancel()
		stdout, stderr, _ := appMCPPDFRun(pageCtx, binary, args, tempBytes, 64<<10, dir)
		return string(stdout) + "\n" + string(stderr)
	}
	value := appMCPPDFEngine{
		Pdftotext: appMCPPDFParseVersion(read(appMCPPDFTextPath, "-v"), "pdftotext version "),
		Tesseract: appMCPPDFParseVersion(read(appMCPPDFOCRPath, "--version"), "tesseract "),
	}
	if value.Pdftotext != "" && value.Tesseract != "" {
		appMCPPDFEngineCache.value, appMCPPDFEngineCache.known = value, true
	}
	return value
}

// appMCPPDFParseVersion returns the version token after prefix on the first
// line that starts with it: at most 32 characters of letters, digits and
// ".+-_", nothing else, so tool text never reaches an output.
func appMCPPDFParseVersion(output, prefix string) string {
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), prefix)
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 || len(fields[0]) > 32 || strings.Trim(fields[0], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.+-_") != "" {
			return ""
		}
		return fields[0]
	}
	return ""
}

func appMCPPDFFailureResult(result appMCPPDFResult) appMCPPDFResult {
	return appMCPPDFResult{ParserVersion: result.ParserVersion, SHA256: result.SHA256}
}

func appMCPPDFValidBox(xMin, yMin, xMax, yMax float64) bool {
	return !math.IsNaN(xMin) && !math.IsNaN(yMin) && !math.IsNaN(xMax) && !math.IsNaN(yMax) && !math.IsInf(xMin, 0) && !math.IsInf(yMin, 0) && !math.IsInf(xMax, 0) && !math.IsInf(yMax, 0) && xMin >= 0 && yMin >= 0 && xMax >= xMin && yMax >= yMin
}

func appMCPPDFParseTSV(data []byte, page int) ([]appMCPPDFBlock, error) {
	if page < 1 || page > appMCPPDFMaxPages || len(data) > appMCPPDFMaxExtractedBytes {
		return nil, ErrIngestLimit
	}
	lines := bytes.Split(data, []byte{'\n'})
	if len(lines) == 0 || string(lines[0]) != "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext" {
		return nil, ErrIngestCorrupt
	}
	blocks := make([]appMCPPDFBlock, 0)
	// A word row names its block, paragraph and line (columns 3 to 5); the
	// numbers restart inside each parent, so a change of any of them counts.
	lineSeq, blockSeq := 0, 0
	lineKey, blockKey := "", ""
	for _, line := range lines[1:] {
		if len(line) == 0 {
			continue
		}
		fields := strings.SplitN(string(line), "\t", 12)
		if len(fields) != 12 {
			return nil, ErrIngestCorrupt
		}
		if fields[0] != "5" {
			continue
		}
		pageNum, err := strconv.Atoi(fields[1])
		if err != nil || pageNum != 1 {
			return nil, ErrIngestCorrupt
		}
		value := strings.TrimSpace(fields[11])
		if value == "" {
			continue
		}
		coords := [4]int{}
		for i, idx := range []int{6, 7, 8, 9} {
			v, err := strconv.Atoi(fields[idx])
			if err != nil || v < 0 {
				return nil, ErrIngestCorrupt
			}
			coords[i] = v
		}
		confidence, err := strconv.ParseFloat(fields[10], 64)
		maxInt := int(^uint(0) >> 1)
		if err != nil || math.IsNaN(confidence) || math.IsInf(confidence, 0) || confidence < 0 || confidence > 100 || coords[2] == 0 || coords[3] == 0 || coords[0] > maxInt-coords[2] || coords[1] > maxInt-coords[3] {
			return nil, ErrIngestCorrupt
		}
		c := confidence
		if key := fields[2] + "\t" + fields[3]; blockSeq == 0 || key != blockKey {
			blockSeq, blockKey = blockSeq+1, key
		}
		if key := blockKey + "\t" + fields[4]; lineSeq == 0 || key != lineKey {
			lineSeq, lineKey = lineSeq+1, key
		}
		blocks = append(blocks, appMCPPDFBlock{Page: page, Ref: fmt.Sprintf("p%dw%d", page, len(blocks)+1), BBox: appMCPPDFBox{XMin: float64(coords[0]), YMin: float64(coords[1]), XMax: float64(coords[0] + coords[2]), YMax: float64(coords[1] + coords[3])}, BBoxUnit: "pixels", Value: value, Confidence: &c, Quality: []string{"ocr"}, textLine: lineSeq, textBlock: blockSeq})
		if len(blocks) > appMCPPDFMaxBlocks {
			return nil, ErrIngestLimit
		}
	}
	return blocks, nil
}

func appMCPPDFPNGDimensions(r io.Reader) (int64, int64, error) {
	header := make([]byte, 24)
	if _, err := io.ReadFull(r, header); err != nil || !bytes.Equal(header[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) || string(header[12:16]) != "IHDR" {
		return 0, 0, ErrIngestCorrupt
	}
	w, h := int64(binaryBigEndianUint32(header[16:20])), int64(binaryBigEndianUint32(header[20:24]))
	if w < 1 || h < 1 || w > appMCPPDFMaxPixelsPerPage || h > appMCPPDFMaxPixelsPerPage || w > appMCPPDFMaxPixelsPerPage/h {
		return 0, 0, ErrIngestLimit
	}
	return w, h, nil
}

func binaryBigEndianUint32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func appMCPPDFExtract(ctx context.Context, appDir string, data []byte) (appMCPPDFResult, error) {
	return appMCPPDFExtractOCR(ctx, appDir, data, true)
}

// appMCPPDFExtractOCR is appMCPPDFExtract with OCR switchable: with ocr false
// a page with no native text is skipped (flagged native_text_only_pages) and
// the result is not Complete.
func appMCPPDFExtractOCR(ctx context.Context, appDir string, data []byte, ocr bool) (appMCPPDFResult, error) {
	result := appMCPPDFResult{ParserVersion: appMCPPDFParserVersion, Complete: false}
	if !bytes.HasPrefix(data, []byte("%PDF-")) || len(data) == 0 {
		return result, ErrIngestUnsupported
	}
	sum := sha256.Sum256(data)
	result.SHA256 = hex.EncodeToString(sum[:])
	failureResult := func() appMCPPDFResult { return appMCPPDFFailureResult(result) }
	if int64(len(data)) >= appMCPPDFMaxTempBytes || !pdfExtractionAvailable(appDir) {
		return failureResult(), errAppMCPPDFUnavailable
	}
	dir, err := appMCPPDFCreateTempRunDir()
	if err != nil {
		return result, errAppMCPPDFUnavailable
	}
	defer os.RemoveAll(dir)
	inputPath := filepath.Join(dir, "input.pdf")
	if err := os.WriteFile(inputPath, data, 0600); err != nil {
		return result, errAppMCPPDFUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, appMCPPDFTotalTimeout)
	defer cancel()
	checkCtx, checkCancel := context.WithTimeout(ctx, appMCPPDFPageTimeout)
	encrypted, err := appMCPPDFCheckEncrypted(checkCtx, inputPath, appMCPPDFTempBytes(int64(len(data))), dir)
	checkCancel()
	if err != nil {
		return result, err
	}
	if encrypted {
		return result, ErrIngestEncrypted
	}
	result.Engine = appMCPPDFEngineVersions(ctx, dir, appMCPPDFTempBytes(int64(len(data))))
	pageCtx, pageCancel := context.WithTimeout(ctx, appMCPPDFPageTimeout)
	bbox, _, err := appMCPPDFRun(pageCtx, appMCPPDFTextPath, appMCPPDFTextArgs(inputPath), appMCPPDFTempBytes(int64(len(data))), appMCPPDFMaxExtractedBytes, dir)
	pageCancel()
	if err != nil {
		return result, err
	}
	pages, sizes, err := appMCPPDFParseBBoxSized(bbox)
	if err != nil {
		return result, err
	}
	if len(pages) > appMCPPDFMaxPages {
		return result, ErrIngestLimit
	}
	result.PageCount = len(pages)
	result.OCRPages = make([]bool, len(pages))
	result.OCRRotation = make([]int, len(pages))
	extractedBytes := int64(0)
	skippedPages := false
	for pageIdx, blocks := range pages {
		if ctx.Err() != nil {
			return failureResult(), ctx.Err()
		}
		if len(blocks) == 0 && !ocr {
			skippedPages = true
			if !slices.Contains(result.Quality, "native_text_only_pages") {
				result.Quality = append(result.Quality, "native_text_only_pages")
			}
			continue
		}
		if ocr && len(blocks) < appMCPPDFSparsePageWords {
			read, err := appMCPPDFOCRPage(ctx, dir, inputPath, pageIdx+1, sizes[pageIdx], appMCPPDFTempBytes(int64(len(data))), appMCPPDFMaxExtractedBytes-extractedBytes)
			if err != nil {
				return failureResult(), err
			}
			blocks = appMCPPDFMergeSparseOCR(blocks, read.blocks, sizes[pageIdx], read.width, read.height)
			result.OCRPages[pageIdx], result.OCRRotation[pageIdx] = true, read.rotation
			if read.rotation != 0 && !slices.Contains(result.Quality, "ocr_rotated") {
				result.Quality = append(result.Quality, "ocr_rotated")
			}
			if !slices.Contains(result.Quality, "ocr") {
				result.Quality = append(result.Quality, "ocr")
			}
		} else {
			for _, quality := range appMCPPDFNativePageQuality(blocks) {
				if !slices.Contains(result.Quality, quality) {
					result.Quality = append(result.Quality, quality)
				}
			}
		}
		for _, block := range blocks {
			extractedBytes += int64(len(block.Value))
			if extractedBytes > appMCPPDFMaxExtractedBytes {
				return failureResult(), ErrIngestLimit
			}
		}
		result.Blocks = append(result.Blocks, blocks...)
		if len(result.Blocks) > appMCPPDFMaxBlocks {
			return failureResult(), ErrIngestLimit
		}
	}
	result.Complete = !skippedPages
	return result, nil
}

type appMCPPDFPageRead struct {
	blocks        []appMCPPDFBlock
	width, height int64 // the unturned render, which the boxes are pixels of
	rotation      int
}

// appMCPPDFOCRPage rasterizes one page and returns the words Tesseract reads
// (pixel boxes). A page that reads poorly is checked for a quarter-turn
// orientation; when turning it upright reads better, that read is kept and
// its boxes are mapped back to the unturned render.
func appMCPPDFOCRPage(ctx context.Context, dir, inputPath string, page int, size [2]float64, tempBytes, remaining int64) (appMCPPDFPageRead, error) {
	prefix := filepath.Join(dir, "page")
	pageCtx, pageCancel := context.WithTimeout(ctx, appMCPPDFPageTimeout)
	_, _, err := appMCPPDFRun(pageCtx, appMCPPDFRenderPath, appMCPPDFRenderArgs(inputPath, prefix, page, appMCPPDFRenderSide(size)), tempBytes, 1, dir)
	pageCancel()
	if err != nil {
		return appMCPPDFPageRead{}, err
	}
	imagePath := prefix + ".png"
	defer os.Remove(imagePath)
	imageFile, openErr := os.Open(imagePath)
	if openErr != nil {
		return appMCPPDFPageRead{}, ErrIngestCorrupt
	}
	pngW, pngH, sizeErr := appMCPPDFPNGDimensions(imageFile)
	stat, statErr := imageFile.Stat()
	closeErr := imageFile.Close()
	if sizeErr != nil || statErr != nil || closeErr != nil || stat.Size() > tempBytes || remaining <= 0 {
		return appMCPPDFPageRead{}, ErrIngestLimit
	}
	blocks, err := appMCPPDFOCRImage(ctx, dir, imagePath, page, tempBytes, remaining)
	if err != nil {
		return appMCPPDFPageRead{}, err
	}
	read := appMCPPDFPageRead{blocks: blocks, width: pngW, height: pngH}
	if appMCPPDFMeanConfidence(blocks) >= appMCPPDFOrientationSkipConfidence || pngW*pngH > appMCPPDFMaxRotatePixels {
		return read, nil
	}
	rotation, err := appMCPPDFDetectRotation(ctx, dir, imagePath, tempBytes)
	if err != nil || rotation == 0 {
		return read, err
	}
	turnedPath := prefix + "-turned.png"
	defer os.Remove(turnedPath)
	if appMCPPDFRotatePNG(imagePath, turnedPath, rotation, tempBytes) != nil {
		return read, nil // an image this code does not turn keeps its first read
	}
	turned, err := appMCPPDFOCRImage(ctx, dir, turnedPath, page, tempBytes, remaining)
	if err != nil {
		return appMCPPDFPageRead{}, err
	}
	if appMCPPDFMeanConfidence(turned) > appMCPPDFMeanConfidence(blocks) {
		for i := range turned {
			turned[i].BBox = appMCPPDFUnturnBox(turned[i].BBox, rotation, pngW, pngH)
		}
		read.blocks, read.rotation = turned, rotation
	}
	return read, nil
}

func appMCPPDFOCRImage(ctx context.Context, dir, imagePath string, page int, tempBytes, remaining int64) ([]appMCPPDFBlock, error) {
	pageCtx, pageCancel := context.WithTimeout(ctx, appMCPPDFPageTimeout)
	tsv, _, err := appMCPPDFRun(pageCtx, appMCPPDFOCRPath, appMCPPDFOCRArgs(imagePath), tempBytes, remaining, dir)
	pageCancel()
	if err != nil {
		return nil, err
	}
	return appMCPPDFParseTSV(tsv, page)
}

// appMCPPDFMeanConfidence is the mean word confidence (0 with no words).
func appMCPPDFMeanConfidence(blocks []appMCPPDFBlock) float64 {
	sum, n := 0.0, 0
	for _, b := range blocks {
		if b.Confidence != nil {
			sum += *b.Confidence
			n++
		}
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

func appMCPPDFOSDArgs(imagePath string) []string {
	return []string{imagePath, "stdout", "--psm", "0", "--tessdata-dir", filepath.Dir(appMCPPDFOSDData)}
}

// appMCPPDFDetectRotation returns the clockwise quarter-turn degrees that make
// the page upright, or 0 when detection fails or is not confident (a page too
// short on text for detection makes Tesseract exit non-zero: that is no
// answer, not an error). Only a cancelled context or an unavailable sandbox
// stops extraction.
func appMCPPDFDetectRotation(ctx context.Context, dir, imagePath string, tempBytes int64) (int, error) {
	pageCtx, pageCancel := context.WithTimeout(ctx, appMCPPDFPageTimeout)
	out, _, err := appMCPPDFRun(pageCtx, appMCPPDFOCRPath, appMCPPDFOSDArgs(imagePath), tempBytes, 4<<10, dir)
	pageCancel()
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, errAppMCPPDFUnavailable) || errors.Is(err, context.DeadlineExceeded) {
			return 0, err
		}
		return 0, nil
	}
	rotate, confidence, ok := appMCPPDFParseOSD(out)
	if !ok || confidence < appMCPPDFOSDMinConfidence {
		return 0, nil
	}
	return rotate, nil
}

// appMCPPDFParseOSD reads `Rotate:` and `Orientation confidence:` from
// `tesseract --psm 0` output.
func appMCPPDFParseOSD(out []byte) (rotate int, confidence float64, ok bool) {
	rotated, confident := false, false
	for _, line := range strings.Split(string(out), "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		value = strings.TrimSpace(value)
		switch {
		case found && key == "Rotate":
			n, err := strconv.Atoi(value)
			if err != nil || rotated || n < 0 || n >= 360 || n%90 != 0 {
				return 0, 0, false
			}
			rotate, rotated = n, true
		case found && key == "Orientation confidence":
			c, err := strconv.ParseFloat(value, 64)
			if err != nil || confident || math.IsNaN(c) || math.IsInf(c, 0) || c < 0 {
				return 0, 0, false
			}
			confidence, confident = c, true
		}
	}
	return rotate, confidence, rotated && confident
}

// appMCPPDFRotatePNG writes src turned clockwise by degrees (90, 180 or 270)
// to dst, as 8-bit grayscale (the render already is).
//
// src lies in the run directory, which the parser children write, and it is
// read here in the app process: it is opened without following a symbolic
// link and must be a regular file, so a child could never point the page
// image at a file of the app and have a turned copy handed back to a parser.
// The sandbox already denies the children links there (Landlock handles
// MAKE_SYM and REFER and grants neither); this open does not depend on it.
func appMCPPDFRotatePNG(src, dst string, degrees int, maxBytes int64) error {
	f, err := openNoFollow(src, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		f.Close()
		return ErrIngestUnsupported
	}
	w, h, err := appMCPPDFPNGDimensions(f)
	if err == nil && w*h > appMCPPDFMaxRotatePixels {
		err = ErrIngestLimit
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	var img image.Image
	if err == nil {
		img, err = png.Decode(f)
	}
	f.Close()
	if err != nil {
		return err
	}
	if degrees%90 != 0 || degrees < 90 || degrees > 270 {
		return ErrIngestUnsupported
	}
	b := img.Bounds()
	gray, ok := img.(*image.Gray)
	if !ok || gray.Rect.Min != (image.Point{}) {
		gray = image.NewGray(image.Rect(0, 0, b.Dx(), b.Dy()))
		draw.Draw(gray, gray.Bounds(), img, b.Min, draw.Src)
	}
	sw, sh := b.Dx(), b.Dy()
	var out *image.Gray
	if degrees == 180 {
		out = image.NewGray(image.Rect(0, 0, sw, sh))
	} else {
		out = image.NewGray(image.Rect(0, 0, sh, sw))
	}
	for y := 0; y < sh; y++ {
		row := gray.Pix[y*gray.Stride : y*gray.Stride+sw]
		for x, v := range row {
			var nx, ny int
			switch degrees {
			case 90:
				nx, ny = sh-1-y, x
			case 180:
				nx, ny = sw-1-x, sh-1-y
			default:
				nx, ny = y, sw-1-x
			}
			out.Pix[ny*out.Stride+nx] = v
		}
	}
	file, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	err = encoder.Encode(file, out)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		if stat, statErr := os.Stat(dst); statErr != nil || stat.Size() > maxBytes {
			err = ErrIngestLimit
		}
	}
	return err
}

// appMCPPDFUnturnBox maps a box read on the page turned clockwise by degrees
// back to the unturned render (width x height pixels).
func appMCPPDFUnturnBox(box appMCPPDFBox, degrees int, width, height int64) appMCPPDFBox {
	w, h := float64(width), float64(height)
	switch degrees {
	case 90: // a point (x, y) turns to (h - y, x)
		return appMCPPDFBox{XMin: box.YMin, YMin: h - box.XMax, XMax: box.YMax, YMax: h - box.XMin}
	case 180:
		return appMCPPDFBox{XMin: w - box.XMax, YMin: h - box.YMax, XMax: w - box.XMin, YMax: h - box.YMin}
	case 270: // a point (x, y) turns to (y, w - x)
		return appMCPPDFBox{XMin: w - box.YMax, YMin: box.XMin, XMax: w - box.YMin, YMax: box.XMax}
	}
	return box
}

// appMCPPDFMergeSparseOCR adds a sparse page's OCR words to its native words:
// every native word stays, and an OCR word is dropped when it lies at least
// half inside one native word box (the same text read twice). OCR boxes are
// pixels and native boxes points, so the pixel box is scaled by the page size
// first; with no page size nothing is dropped. The page size is turned to the
// render's orientation first. Reading order is the native
// words, then the OCR words, so the OCR line and block numbers continue after
// the native ones and the two never share a line.
func appMCPPDFMergeSparseOCR(native, ocr []appMCPPDFBlock, size [2]float64, pngW, pngH int64) []appMCPPDFBlock {
	if len(native) == 0 {
		return ocr
	}
	maxLine, maxBlock := 0, 0
	for _, w := range native {
		maxLine, maxBlock = max(maxLine, w.textLine), max(maxBlock, w.textBlock)
	}
	// A page with /Rotate 90 or 270 reports its unrotated size while its words
	// and the render are in the rotated frame: match the render's orientation.
	if (size[0] > size[1]) != (pngW > pngH) && size[0] != size[1] {
		size[0], size[1] = size[1], size[0]
	}
	merged := slices.Clone(native)
	for _, w := range ocr {
		if size[0] > 0 && size[1] > 0 && appMCPPDFOverlapsNative(w.BBox, native, size[0]/float64(pngW), size[1]/float64(pngH)) {
			continue
		}
		w.textLine += maxLine
		w.textBlock += maxBlock
		w.Ref = fmt.Sprintf("p%dw%d", w.Page, len(merged)+1)
		merged = append(merged, w)
	}
	return merged
}

func appMCPPDFOverlapsNative(box appMCPPDFBox, native []appMCPPDFBlock, sx, sy float64) bool {
	x0, y0, x1, y1 := box.XMin*sx, box.YMin*sy, box.XMax*sx, box.YMax*sy
	area := (x1 - x0) * (y1 - y0)
	for _, n := range native {
		w := math.Min(x1, n.BBox.XMax) - math.Max(x0, n.BBox.XMin)
		h := math.Min(y1, n.BBox.YMax) - math.Max(y0, n.BBox.YMin)
		if w > 0 && h > 0 && w*h >= area/2 {
			return true
		}
	}
	return false
}
