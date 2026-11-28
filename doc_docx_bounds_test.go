//go:build !cli

package main

// Memory bounds of the Word reader behind `run: convert_to_pdf`: it runs in
// the app process, so what a document makes it hold is the unit's memory.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const docxTestMiB = 1 << 20

// docxHeapRise runs fn under the hosted app unit's Go memory limit
// (GOMEMLIMIT=358MiB, scripts/benmore-app@.service) and returns how far the
// heap in use rose above its level before fn. The collector runs at every 10%
// of growth while fn runs, so the figure is what fn keeps reachable, not what
// the collector has not freed yet.
func docxHeapRise(t *testing.T, fn func()) uint64 {
	t.Helper()
	prevLimit := debug.SetMemoryLimit(358 << 20)
	prevGC := debug.SetGCPercent(10)
	defer debug.SetMemoryLimit(prevLimit)
	defer debug.SetGCPercent(prevGC)
	runtime.GC()
	debug.FreeOSMemory()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			time.Sleep(500 * time.Microsecond)
		}
	}()
	fn()
	close(stop)
	<-done
	if p := peak.Load(); p > base.HeapInuse {
		return p - base.HeapInuse
	}
	return 0
}

// docxTestPadding is an XML comment of incompressible text: it keeps a part of
// repeated markup under the package's 200:1 compression limit.
func docxTestPadding(t *testing.T, hexBytes int) string {
	t.Helper()
	raw := make([]byte, hexBytes/2)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return "<!--" + hex.EncodeToString(raw) + "-->"
}

func docxLimitName(err error) string {
	var limit *IngestLimitError
	if errors.As(err, &limit) {
		return limit.Limit
	}
	return ""
}

// The paragraph-bomb of the 2026-11-28 review: one bold, italic, underlined
// run holding 4.9 million empty <w:t/> (6 bytes each in the part).
func docxTestEmptyTextBomb(t *testing.T) []byte {
	t.Helper()
	body := docxTestPadding(t, 600_000) + `<w:p><w:r><w:rPr><w:b/><w:i/><w:u/></w:rPr>` + strings.Repeat(`<w:t/>`, 4_900_000) + `</w:r></w:p>`
	return prefixedDOCX(t, body, "")
}

// A numbering part of 1.45 million list definitions (57 MiB declared).
func docxTestNumberingBomb(t *testing.T, body string) []byte {
	t.Helper()
	var numbering strings.Builder
	numbering.WriteString(`<w:numbering xmlns:w="` + testWordNS + `">`)
	for i := 0; i < 1_450_000; i++ {
		fmt.Fprintf(&numbering, `<w:abstractNum w:abstractNumId="%d"/>`, i)
	}
	numbering.WriteString(`</w:numbering>`)
	rels := `<Relationship Id="rIdNum" Type="` + ooxmlWordRelBase + `numbering" Target="numbering.xml"/>`
	return prefixedDOCX(t, body, rels, ingEntry{"word/numbering.xml", numbering.String()})
}

// docxTestSparsePNG is a 16-bit RGBA PNG of zeros: about 100 KiB in the
// package, width*height*8 bytes once decoded.
func docxTestSparsePNG(t *testing.T, width, height int) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, image.NewNRGBA64(image.Rect(0, 0, width, height))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func docxTestImageDocument(t *testing.T, images ...[]byte) []byte {
	t.Helper()
	var rels, body strings.Builder
	extras := make([]ingEntry, 0, len(images))
	for i, img := range images {
		ext := "png"
		if bytes.HasPrefix(img, []byte{0xFF, 0xD8}) {
			ext = "jpeg"
		}
		fmt.Fprintf(&rels, `<Relationship Id="rIdImg%d" Type="%simage" Target="media/i%d.%s"/>`, i, ooxmlWordRelBase, i, ext)
		fmt.Fprintf(&body, `<w:p><w:r><w:drawing><a:blip r:embed="rIdImg%d"/></w:drawing></w:r></w:p>`, i)
		extras = append(extras, ingEntry{fmt.Sprintf("word/media/i%d.%s", i, ext), string(img)})
	}
	return prefixedDOCX(t, body.String(), rels.String(), extras...)
}

// Markup still in the open paragraph counts against the markup cap: 4 MiB of
// quotes in one paragraph is 20 MiB once escaped, and the cap is 8 MiB.
func TestDOCXToHTMLCapsMarkupWhileTheParagraphIsOpen(t *testing.T) {
	run := `<w:r><w:t>` + strings.Repeat(`"`, 256<<10) + `</w:t></w:r>`
	docx := prefixedDOCX(t, docxTestPadding(t, 200_000)+`<w:p>`+strings.Repeat(run, 16)+`</w:p>`, "")
	_, err := docxToHTML(docx, DefaultIngestLimits())
	var limit *IngestLimitError
	if !errors.As(err, &limit) || limit.Limit != "MaxHTMLBytes" {
		t.Fatalf("a paragraph of 20 MiB of markup: %v, want the markup cap", err)
	}
	if over := limit.Got - limit.Max; over > docxTestMiB {
		t.Errorf("the markup cap (%d MiB) refused the paragraph only after %d MiB of markup was built", limit.Max/docxTestMiB, limit.Got/docxTestMiB)
	}
}

// Every <w:t> counts against the cell limit, so a run of empty text elements
// cannot multiply into markup.
func TestDOCXToHTMLCountsTextElementsAgainstTheCellLimit(t *testing.T) {
	docx := docxTestEmptyTextBomb(t)
	var err error
	rise := docxHeapRise(t, func() { _, err = docxToHTML(docx, DefaultIngestLimits()) })
	t.Logf("upload %.2f MiB: %v; heap rose %d MiB", float64(len(docx))/docxTestMiB, err, rise/docxTestMiB)
	if docxLimitName(err) != "MaxCells" {
		t.Errorf("4.9 million empty <w:t/>: %v, want the cell limit", err)
	}
	if rise > 32*docxTestMiB {
		t.Errorf("a %.2f MiB .docx made the reader hold %d MiB", float64(len(docx))/docxTestMiB, rise/docxTestMiB)
	}
	// A document just under the limit still converts: 99,000 runs of text in
	// 900 paragraphs. Every run holds its own number: 99,000 identical runs
	// are a part of 2.7 MiB that deflate packs 154:1 with one Go release and
	// 319:1 with another, past the package's 200:1 compression limit, which
	// is another limit than the one this test is about.
	var body strings.Builder
	run := 0
	for p := 0; p < 900; p++ {
		body.WriteString(`<w:p>`)
		for r := 0; r < 110; r++ {
			fmt.Fprintf(&body, `<w:r><w:t>word%d </w:t></w:r>`, run*7919%1000003)
			run++
		}
		body.WriteString(`</w:p>`)
	}
	out, err := docxToHTML(prefixedDOCX(t, body.String(), ""), DefaultIngestLimits())
	if err != nil || strings.Count(string(out), "word") != 99_000 {
		t.Errorf("99,000 runs in 900 paragraphs: %v (%d bytes)", err, len(out))
	}
}

// List definitions are counted: a numbering part cannot be a table of millions.
func TestDOCXToHTMLLimitsNumberingDefinitions(t *testing.T) {
	docx := docxTestNumberingBomb(t, `<w:p><w:r><w:t>hello</w:t></w:r></w:p>`)
	var err error
	rise := docxHeapRise(t, func() { _, err = docxToHTML(docx, DefaultIngestLimits()) })
	t.Logf("upload %.2f MiB: %v; heap rose %d MiB", float64(len(docx))/docxTestMiB, err, rise/docxTestMiB)
	if docxLimitName(err) != "MaxNumberingDefinitions" {
		t.Errorf("1.45 million list definitions: %v, want a limit error", err)
	}
	if rise > 32*docxTestMiB {
		t.Errorf("the reader held %d MiB for the numbering part of a one-word document", rise/docxTestMiB)
	}
	// 1,500 nine-level lists, as a long contract carries, still classify.
	var numbering strings.Builder
	numbering.WriteString(`<w:numbering xmlns:w="` + testWordNS + `">`)
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&numbering, `<w:abstractNum w:abstractNumId="%d">`, i)
		for lvl := 0; lvl < 9; lvl++ {
			fmt.Fprintf(&numbering, `<w:lvl w:ilvl="%d"><w:numFmt w:val="decimal"/></w:lvl>`, lvl)
		}
		numbering.WriteString(`</w:abstractNum>`)
	}
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&numbering, `<w:num w:numId="%d"><w:abstractNumId w:val="%d"/></w:num>`, i+1, i)
	}
	numbering.WriteString(`</w:numbering>`)
	rels := `<Relationship Id="rIdNum" Type="` + ooxmlWordRelBase + `numbering" Target="numbering.xml"/>`
	body := `<w:p><w:pPr><w:numPr><w:ilvl w:val="8"/><w:numId w:val="1500"/></w:numPr></w:pPr><w:r><w:t>last list</w:t></w:r></w:p>`
	out, err := docxToHTML(prefixedDOCX(t, body, rels, ingEntry{"word/numbering.xml", numbering.String()}), DefaultIngestLimits())
	if err != nil || !strings.Contains(string(out), "<ol><li") {
		t.Errorf("1,500 lists: %v\n%.300s", err, out)
	}
	// An id no list can have names no list, and holds no memory.
	long := `<w:numbering xmlns:w="` + testWordNS + `"><w:abstractNum w:abstractNumId="` + strings.Repeat("9", 4096) + `"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/></w:lvl></w:abstractNum>` +
		`<w:num w:numId="1"><w:abstractNumId w:val="` + strings.Repeat("9", 4096) + `"/></w:num></w:numbering>`
	body = `<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>item</w:t></w:r></w:p>`
	out, err = docxToHTML(prefixedDOCX(t, body, rels, ingEntry{"word/numbering.xml", long}), DefaultIngestLimits())
	if err != nil || !strings.Contains(string(out), "<ul><li") {
		t.Errorf("a list with an implausible id should print as a bulleted list: %v\n%.300s", err, out)
	}
}

// docxTestJPEGHeader is a JPEG that holds only its frame header: enough for
// the declared size and layout, nothing to decode.
func docxTestJPEGHeader(progressive bool, width, height int, sampling ...byte) []byte {
	marker := byte(0xC0)
	if progressive {
		marker = 0xC2
	}
	b := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0xFF, marker}
	b = binary.BigEndian.AppendUint16(b, uint16(8+3*len(sampling)))
	b = append(b, 8)
	b = binary.BigEndian.AppendUint16(b, uint16(height))
	b = binary.BigEndian.AppendUint16(b, uint16(width))
	b = append(b, byte(len(sampling)))
	for i, hv := range sampling {
		b = append(b, byte(i+1), hv, 0)
	}
	return b
}

// What decoding an image takes is computed from its header, for the colour
// model and layout it declares.
func TestDOCXImageDecodeBytesFollowTheDeclaredLayout(t *testing.T) {
	encode := func(img image.Image) []byte {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	r := image.Rect(0, 0, 64, 32)
	interlaced := docxTestPNGHeader(64, 32, 8, 6, 1)
	cases := []struct {
		name string
		raw  []byte
		want int64
	}{
		{"8-bit RGBA PNG", encode(image.NewNRGBA(r)), 64 * 32 * 4},
		{"16-bit RGBA PNG", encode(image.NewNRGBA64(r)), 64 * 32 * 8},
		{"8-bit gray PNG", encode(image.NewGray(r)), 64 * 32},
		{"16-bit gray PNG", encode(image.NewGray16(r)), 64 * 32 * 2},
		{"paletted PNG", encode(image.NewPaletted(r, color.Palette{color.Black, color.White})), 64 * 32},
		{"interlaced 8-bit RGBA PNG", interlaced, 64 * 32 * 6},
		{"baseline JPEG 4:2:0", docxTestJPEGHeader(false, 64, 32, 0x22, 0x11, 0x11), 64*32 + 2*32*16},
		{"baseline JPEG 4:4:4", docxTestJPEGHeader(false, 64, 32, 0x11, 0x11, 0x11), 3 * 64 * 32},
		{"baseline gray JPEG", docxTestJPEGHeader(false, 64, 32, 0x11), 64 * 32},
		{"progressive JPEG 4:2:0", docxTestJPEGHeader(true, 64, 32, 0x22, 0x11, 0x11), 5 * (64*32 + 2*32*16)},
		{"progressive JPEG 4:4:4", docxTestJPEGHeader(true, 64, 32, 0x11, 0x11, 0x11), 5 * 3 * 64 * 32},
		{"JPEG rounded up to whole blocks", docxTestJPEGHeader(false, 17, 9, 0x11), 24 * 16},
	}
	for _, tc := range cases {
		cfg, format, err := image.DecodeConfig(bytes.NewReader(tc.raw))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := docxImageDecodeBytes(tc.raw, cfg, format); got != tc.want {
			t.Errorf("%s: %d bytes, want %d", tc.name, got, tc.want)
		}
	}
}

// docxTestPNGHeader is a PNG signature and IHDR declaring width x height.
func docxTestPNGHeader(width, height uint32, bitDepth, colorType, interlace byte) []byte {
	chunk := []byte("IHDR")
	chunk = binary.BigEndian.AppendUint32(chunk, width)
	chunk = binary.BigEndian.AppendUint32(chunk, height)
	chunk = append(chunk, bitDepth, colorType, 0, 0, interlace)
	b := []byte{137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13}
	b = append(b, chunk...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(chunk))
}

// An image is bounded by the bytes it decodes to, before it is decoded: a
// 16-bit RGBA image of 12.58 megapixels is 96 MiB and is left out, and the
// same pixels at 8 bits (48 MiB) still print.
func TestDOCXToHTMLBoundsAnImageByItsDecodedBytes(t *testing.T) {
	deep := docxTestImageDocument(t, docxTestSparsePNG(t, 4096, 3071))
	var out []byte
	var err error
	rise := docxHeapRise(t, func() { out, err = docxToHTML(deep, DefaultIngestLimits()) })
	t.Logf("upload %d bytes: %v; HTML %d bytes; heap rose %d MiB", len(deep), err, len(out), rise/docxTestMiB)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "<img") {
		t.Errorf("an image that decodes to 96 MiB was decoded and printed")
	}
	if rise > 16*docxTestMiB {
		t.Errorf("a %d KiB .docx with one image made the reader hold %d MiB", len(deep)>>10, rise/docxTestMiB)
	}
	// Progressive JPEGs keep four more bytes a sample while they decode.
	progressive := docxTestJPEGHeader(true, 4000, 3000, 0x11, 0x11, 0x11)
	if cfg, format, err := image.DecodeConfig(bytes.NewReader(progressive)); err != nil || docxImageDecodeBytes(progressive, cfg, format) <= docxMaxImageDecodeBytes {
		t.Errorf("a 12 megapixel progressive JPEG is under the decode bound (%v)", err)
	}
	var flat bytes.Buffer
	if err := png.Encode(&flat, image.NewNRGBA(image.Rect(0, 0, 4096, 3072))); err != nil {
		t.Fatal(err)
	}
	out, err = docxToHTML(docxTestImageDocument(t, flat.Bytes()), DefaultIngestLimits())
	if err != nil || strings.Count(string(out), `<img alt="" src="data:image/png;base64,`) != 1 {
		t.Errorf("a 12.58 megapixel 8-bit image (the documented size) no longer prints: %v", err)
	}
}

// Relationship and content-type tables, one XML token and the archive's own
// directory are bounded for the conversion too: each could hold tens to
// hundreds of MiB before any limit of the document was reached.
func TestDOCXToHTMLBoundsPackageTablesTokensAndTheArchiveDirectory(t *testing.T) {
	word := `<w:p><w:r><w:t>hello</w:t></w:r></w:p>`
	var rels strings.Builder
	for i := 0; i < 600_000; i++ {
		fmt.Fprintf(&rels, `<Relationship Id="r%d" Type="t" Target="http://x.test/" TargetMode="External"/>`, i)
	}
	// A central directory of 400,000 records and no entries behind them.
	var dir bytes.Buffer
	for i := 0; i < 400_000; i++ {
		dir.Write([]byte{'P', 'K', 1, 2})
		dir.Write(make([]byte, 24))
		dir.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // name length 1
		dir.WriteByte('a' + byte(i%26))
	}
	directory := dir.Len()
	dir.Write([]byte{'P', 'K', 5, 6, 0, 0, 0, 0})
	_ = binary.Write(&dir, binary.LittleEndian, uint16(400_000%65536))
	_ = binary.Write(&dir, binary.LittleEndian, uint16(400_000%65536))
	_ = binary.Write(&dir, binary.LittleEndian, uint32(directory))
	_ = binary.Write(&dir, binary.LittleEndian, uint32(0))
	dir.Write([]byte{0, 0})
	cases := []struct {
		name string
		docx []byte
		want error
	}{
		{"600,000 relationships", prefixedDOCX(t, word, rels.String()), ErrIngestLimit},
		{"one comment of 48 MiB", prefixedDOCX(t, docxTestPadding(t, 600_000)+`<!--`+strings.Repeat("x", 48<<20)+`-->`+word, ""), ErrIngestLimit},
		{"one text node of 48 MiB outside any paragraph", prefixedDOCX(t, docxTestPadding(t, 600_000)+strings.Repeat("x", 48<<20)+word, ""), ErrIngestLimit},
		{"an archive directory of 400,000 records", dir.Bytes(), ErrIngestLimit},
	}
	rels.Reset()
	for _, tc := range cases {
		if int64(len(tc.docx)) > DefaultIngestLimits().MaxFileBytes {
			t.Fatalf("%s: the file is %d bytes, over the upload limit", tc.name, len(tc.docx))
		}
		var err error
		rise := docxHeapRise(t, func() { _, err = docxToHTML(tc.docx, DefaultIngestLimits()) })
		t.Logf("%s (upload %.2f MiB): %v; heap rose %d MiB", tc.name, float64(len(tc.docx))/docxTestMiB, err, rise/docxTestMiB)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if rise > 32*docxTestMiB {
			t.Errorf("%s: the reader held %d MiB", tc.name, rise/docxTestMiB)
		}
	}
}

// docxTestPhoto is a JPEG with the detail of a photograph (it does not
// compress to nothing when it is stored again as PNG).
func docxTestPhoto(t *testing.T, width, height int, seed uint32) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	state := seed | 1
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			state = state*1664525 + 1013904223
			noise := uint8(state >> 27) // 0..31
			i := img.PixOffset(x, y)
			img.Pix[i] = uint8(x*255/width)/2 + noise
			img.Pix[i+1] = uint8(y*255/height)/2 + noise
			img.Pix[i+2] = uint8((x+y)*255/(width+height))/2 + noise
			img.Pix[i+3] = 255
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A large ordinary document still converts, inside the ceiling: 150 pages of
// text in 3,000 paragraphs of five runs, a table of 3,000 cells, 50 lists,
// four photographs and a full-page scan.
func TestDOCXToHTMLConvertsALargeOrdinaryDocument(t *testing.T) {
	var body, rels strings.Builder
	sentence := "The supplier shall deliver the goods described in Schedule 2 within thirty days of the order date. "
	for p := 0; p < 3000; p++ {
		body.WriteString(`<w:p>`)
		if p%60 == 0 {
			body.WriteString(`<w:pPr><w:pStyle w:val="Heading2"/></w:pPr>`)
		} else if p%7 == 0 {
			fmt.Fprintf(&body, `<w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="%d"/></w:numPr></w:pPr>`, p%50+1)
		}
		for r := 0; r < 5; r++ {
			format := ""
			if r == 2 {
				format = `<w:rPr><w:b/></w:rPr>`
			}
			fmt.Fprintf(&body, `<w:r>%s<w:t xml:space="preserve">%d.%d %s</w:t></w:r>`, format, p, r, sentence)
		}
		body.WriteString(`</w:p>`)
	}
	body.WriteString(`<w:tbl>`)
	for row := 0; row < 60; row++ {
		body.WriteString(`<w:tr>`)
		for col := 0; col < 50; col++ {
			fmt.Fprintf(&body, `<w:tc><w:p><w:r><w:t>r%dc%d</w:t></w:r></w:p></w:tc>`, row, col)
		}
		body.WriteString(`</w:tr>`)
	}
	body.WriteString(`</w:tbl>`)
	var numbering strings.Builder
	numbering.WriteString(`<w:numbering xmlns:w="` + testWordNS + `">`)
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&numbering, `<w:abstractNum w:abstractNumId="%d">`, i)
		for lvl := 0; lvl < 9; lvl++ {
			fmt.Fprintf(&numbering, `<w:lvl w:ilvl="%d"><w:numFmt w:val="decimal"/></w:lvl>`, lvl)
		}
		numbering.WriteString(`</w:abstractNum>`)
	}
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&numbering, `<w:num w:numId="%d"><w:abstractNumId w:val="%d"/></w:num>`, i+1, i)
	}
	numbering.WriteString(`</w:numbering>`)
	extras := []ingEntry{{"word/numbering.xml", numbering.String()}}
	rels.WriteString(`<Relationship Id="rIdNum" Type="` + ooxmlWordRelBase + `numbering" Target="numbering.xml"/>`)
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&rels, `<Relationship Id="rIdPhoto%d" Type="%simage" Target="media/photo%d.jpeg"/>`, i, ooxmlWordRelBase, i)
		fmt.Fprintf(&body, `<w:p><w:r><w:drawing><wp:inline><wp:extent cx="5715000" cy="4286250"/><a:graphic><a:graphicData><a:blip r:embed="rIdPhoto%d"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`, i)
		extras = append(extras, ingEntry{fmt.Sprintf("word/media/photo%d.jpeg", i), string(docxTestPhoto(t, 1600, 1200, uint32(i+1)))})
	}
	// An A4 page scanned at 300 dpi in colour: 8.7 megapixels, 33 MiB decoded.
	var scan bytes.Buffer
	page := image.NewRGBA(image.Rect(0, 0, 2480, 3508))
	for i := range page.Pix {
		page.Pix[i] = 0xF8
	}
	if err := png.Encode(&scan, page); err != nil {
		t.Fatal(err)
	}
	page = nil
	rels.WriteString(`<Relationship Id="rIdScan" Type="` + ooxmlWordRelBase + `image" Target="media/scan.png"/>`)
	body.WriteString(`<w:p><w:r><w:drawing><wp:inline><wp:extent cx="5943600" cy="8407400"/><a:graphic><a:graphicData><a:blip r:embed="rIdScan"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`)
	extras = append(extras, ingEntry{"word/media/scan.png", scan.String()})
	docx := prefixedDOCX(t, body.String(), rels.String(), extras...)
	body.Reset()
	scan.Reset()
	extras = nil

	var out []byte
	var err error
	rise := docxHeapRise(t, func() { out, err = docxToHTML(docx, DefaultIngestLimits()) })
	t.Logf("upload %.2f MiB -> %.2f MiB of HTML; heap rose %d MiB (ceiling %d MiB)", float64(len(docx))/docxTestMiB, float64(len(out))/docxTestMiB, rise/docxTestMiB, docxConversionHeapCeiling/docxTestMiB)
	if err != nil {
		t.Fatalf("a large ordinary document was refused: %v", err)
	}
	doc := string(out)
	for what, want := range map[string]int{"<td>": 3000, "<tr>": 60, `<img alt="" src="data:image/png;base64,`: 5, "<h2>": 50, "<b>": 3000, "Schedule 2": 15000, ` width="600">`: 4, ` width="624">`: 1} {
		if got := strings.Count(doc, what); got != want {
			t.Errorf("%q appears %d times, want %d", what, got, want)
		}
	}
	if !strings.Contains(doc, "<ol><li") || !strings.Contains(doc, "2999.4 The supplier") || !strings.Contains(doc, "<td><p>r59c49</p></td>") {
		t.Errorf("the document lost a list, its last paragraph or its last cell")
	}
	if rise > docxConversionHeapCeiling {
		t.Errorf("an ordinary document made the reader hold %d MiB, over the %d MiB ceiling", rise/docxTestMiB, docxConversionHeapCeiling/docxTestMiB)
	}
}

// The ceiling one conversion may hold in the app process, on the documents
// built to break it: the four of the 2026-11-28 review, and one that is at
// every limit at once.
func TestDOCXConversionStaysUnderItsMemoryCeiling(t *testing.T) {
	deep := docxTestSparsePNG(t, 4096, 3071)
	cases := map[string]func() []byte{
		"4.9 million empty text elements in one paragraph": func() []byte { return docxTestEmptyTextBomb(t) },
		"1.45 million list definitions":                    func() []byte { return docxTestNumberingBomb(t, `<w:p><w:r><w:t>hello</w:t></w:r></w:p>`) },
		"list definitions, empty text elements and 8 MiB of quotes together": func() []byte {
			body := docxTestPadding(t, 900_000) + `<w:p><w:r><w:rPr><w:b/><w:i/><w:u/></w:rPr>` + strings.Repeat(`<w:t/>`, 4_900_000-2) + `<w:t>` + strings.Repeat(`"`, docxMaxTextBytes) + `</w:t></w:r></w:p>`
			return docxTestNumberingBomb(t, body)
		},
		"four 16-bit images of 12.58 megapixels": func() []byte { return docxTestImageDocument(t, deep, deep, deep, deep) },
		"every limit at once": func() []byte {
			// Text at 7.5 MiB first, so its markup is held while the images decode;
			// three images of noise (each fills its 8 MiB part and stores again at
			// about the same size, so together they fill the 32 MiB of image data);
			// one image that decodes to the 48 MiB bound; 18,000 list definitions.
			var rels, body strings.Builder
			body.WriteString(docxTestPadding(t, 200_000))
			for i := 0; i < 15; i++ {
				body.WriteString(`<w:p><w:r><w:t>` + strings.Repeat("x", 512<<10) + `</w:t></w:r></w:p>`)
			}
			images := make([][]byte, 0, 4)
			for i := 0; i < 3; i++ {
				noise := image.NewNRGBA(image.Rect(0, 0, 1448, 1440))
				if _, err := rand.Read(noise.Pix); err != nil {
					t.Fatal(err)
				}
				var buf bytes.Buffer
				enc := png.Encoder{CompressionLevel: png.NoCompression}
				if err := enc.Encode(&buf, noise); err != nil {
					t.Fatal(err)
				}
				if buf.Len() > docxMaxImageBytes {
					t.Fatalf("noise image is %d bytes", buf.Len())
				}
				images = append(images, buf.Bytes())
			}
			var flat bytes.Buffer
			if err := png.Encode(&flat, image.NewNRGBA(image.Rect(0, 0, 4096, 3072))); err != nil {
				t.Fatal(err)
			}
			images = append(images, flat.Bytes())
			extras := []ingEntry{}
			for i, img := range images {
				fmt.Fprintf(&rels, `<Relationship Id="rIdImg%d" Type="%simage" Target="media/i%d.png"/>`, i, ooxmlWordRelBase, i)
				fmt.Fprintf(&body, `<w:p><w:r><w:drawing><a:blip r:embed="rIdImg%d"/></w:drawing></w:r></w:p>`, i)
				extras = append(extras, ingEntry{fmt.Sprintf("word/media/i%d.png", i), string(img)})
			}
			var numbering strings.Builder
			numbering.WriteString(`<w:numbering xmlns:w="` + testWordNS + `">`)
			for i := 0; i < 9_000; i++ {
				fmt.Fprintf(&numbering, `<w:abstractNum w:abstractNumId="%d"/><w:num w:numId="%d"><w:abstractNumId w:val="%d"/></w:num>`, i, i, i)
			}
			numbering.WriteString(`</w:numbering>`)
			rels.WriteString(`<Relationship Id="rIdNum" Type="` + ooxmlWordRelBase + `numbering" Target="numbering.xml"/>`)
			extras = append(extras, ingEntry{"word/numbering.xml", numbering.String()})
			return prefixedDOCX(t, body.String(), rels.String(), extras...)
		},
	}
	for name, build := range cases {
		docx := build()
		if int64(len(docx)) > DefaultIngestLimits().MaxFileBytes {
			t.Fatalf("%s: the file is %d bytes, over the upload limit", name, len(docx))
		}
		var out []byte
		var err error
		rise := docxHeapRise(t, func() { out, err = docxToHTML(docx, DefaultIngestLimits()) })
		// The source is held by the caller for the whole parse and is part of
		// what the conversion holds.
		held := rise + uint64(len(docx))
		t.Logf("%s: upload %.2f MiB, %v, %.1f MiB of HTML; held %d MiB with the source (ceiling %d MiB)", name, float64(len(docx))/docxTestMiB, err, float64(len(out))/docxTestMiB, held/docxTestMiB, docxConversionHeapCeiling/docxTestMiB)
		if held > docxConversionHeapCeiling {
			t.Errorf("%s: the conversion held %d MiB, over its %d MiB ceiling", name, held/docxTestMiB, docxConversionHeapCeiling/docxTestMiB)
		}
	}
}
