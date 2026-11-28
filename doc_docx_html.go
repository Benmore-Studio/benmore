//go:build !cli

package main

// DOCX to a self-contained HTML document for printing (`run: convert_to_pdf`).
//
// The walk reads the same validated package as the text ingest (archive,
// content-type, relationship and decompression limits) but is a sibling of it,
// not a user: it keeps headings, bold/italic/underline, lists, tables, page
// breaks and embedded PNG/JPEG images, and skips everything else (styles,
// headers and footers, text boxes, tracked deletions, fields' instructions,
// links' targets). The HTML it returns holds no script, no external URL and no
// fetchable reference: every text value is escaped, and an image is a data: URI
// built from bytes this code decoded as PNG or JPEG itself.

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/jpeg" // registers the JPEG decoder for image.Decode
	"image/png"
	"io"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	docxMaxTextBytes   = 8 << 20  // text printed from one document
	docxMaxImageBytes  = 8 << 20  // one embedded image
	docxMaxImagePixels = 12 << 20 // decoded size of one embedded image
	// docxMaxImageDecodeBytes is the memory one embedded image may take while
	// it is decoded (docxImageDecodeBytes): 12 megapixels at 8 bits a channel.
	docxMaxImageDecodeBytes = 48 << 20
	// docxImageCollectBytes: after an image that took this much to decode, its
	// pixels are collected before the walk goes on (docxImageDataURI).
	docxImageCollectBytes = 16 << 20
	docxMaxImagesPixels   = 50 << 20 // decoded size of all distinct embedded images
	docxMaxHTMLBytes      = 8 << 20  // the HTML without its image data, the open paragraph included
	docxMaxPageBreaks     = 200      // the PDF is capped at 200 pages
	docxMaxImageHTMLBytes = 32 << 20 // all image data URIs in the HTML, repeats included
	// docxMaxXMLTokenBytes bounds one XML token of any part (a text node, a
	// comment, a tag with its attributes): the decoder holds a token whole.
	// Tighter than the text ingest's ingestMaxXMLTokenBytes: this reader's
	// memory is summed into docxConversionHeapCeiling.
	docxMaxXMLTokenBytes = 1 << 20
	// docxMaxNumberingDefs bounds the list definitions of numbering.xml
	// (abstractNum, lvl and num elements together: about 1,800 nine-level lists).
	docxMaxNumberingDefs = 20_000
	// docxMaxPackageRecords bounds the relationships of one part and the
	// content-type records of the package (and ingestPkgRecordBytes times as
	// many bytes of their text). Tighter than ingestMaxPackageRecords.
	docxMaxPackageRecords = 10_000
	// docxMaxNumberingIDBytes: a list or level id is a small decimal number.
	docxMaxNumberingIDBytes = 16
	docxTextPieceBytes      = 64 << 10
	docxImageDataPrefix     = "data:image/png;base64,"
	docxMarkupCompatNS      = "http://schemas.openxmlformats.org/markup-compatibility/2006"
	docxWordDrawingNS       = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
	docxEMUPerCSSPixel      = 9525
	docxMaxImageCSSPixels   = 4000
)

// docxConversionHeapCeiling is what one `run: convert_to_pdf` may keep
// reachable in the app process, which has no memory of its own: the Word
// reader and the storage code run inside the app's unit. The limits above and
// the order of work in execStepConvertToPDF keep the largest moment under it:
//
//	source file, held while it is read                25 MiB (MaxFileBytes)
//	XML reader: one token and its copy, inflate         3 MiB (docxMaxXMLTokenBytes)
//	list definitions, relationships, content types      6 MiB (docxMaxNumberingDefs, docxMaxPackageRecords)
//	markup of the document                              8 MiB (docxMaxHTMLBytes)
//	image data already stored again                    32 MiB (docxMaxImageHTMLBytes)
//	the image being decoded: its part and its pixels   56 MiB (8 + docxMaxImageDecodeBytes)
//	                                                  130 MiB
//
// The finished document is one more copy of markup and image data (40 MiB)
// beside the pieces it is built from and the source: 25 + 40 + 40 = 105 MiB.
// After the parse the source is dropped, and the render holds the document
// (40 MiB) while it reads Chrome's PDF (20 MiB at most, pdfStampMaxInputBytes);
// the request to the PDF worker and the read-back after the save are each one
// more copy of the PDF: 60 MiB at most. 144 MiB leaves a tenth above the
// largest sum for allocator rounding and for what the collector has not yet
// freed. TestDOCXConversionStaysUnderItsMemoryCeiling parses the documents
// built to break each limit and asserts the bound.
//
// Against the units (scripts/benmore-app@.service, benmore-dev@.service): the
// Go memory limit is 358 MiB in production (70% of MemoryHigh=512M) and 340 to
// 345 MiB in dev (90% of MemoryHigh=384M), so a conversion at every limit
// leaves 214 MiB (production) and 196 MiB (dev) of the Go limit for everything
// else the app holds, and 624 MiB and 368 MiB under MemoryMax (768M, 512M) for
// the app and the Chrome that prints the document, which runs in the same
// unit. Before these bounds a 0.4 MiB document made the reader hold 350 to
// 410 MiB, more than the Go limit by itself. The app's one file-work slot
// (appMCPAcquireFileWork) keeps a second conversion, an extraction's parser
// child (512 MiB address space) and a connector file ingest out of that time.
const docxConversionHeapCeiling = 144 << 20

const docxPrintCSS = `@page{size:A4;margin:20mm}
body{font-family:Georgia,"Times New Roman",serif;font-size:11pt;line-height:1.4;color:#000;margin:0}
p{margin:0 0 .6em;min-height:1em}
h1,h2,h3,h4,h5,h6{font-family:Helvetica,Arial,sans-serif;margin:.8em 0 .4em;line-height:1.2}
h1{font-size:20pt}h2{font-size:16pt}h3{font-size:14pt}h4{font-size:12pt}h5,h6{font-size:11pt}
h1.title{font-size:26pt;text-align:center}
ul,ol{margin:0 0 .6em;padding-left:1.6em}
table{border-collapse:collapse;width:100%;margin:.5em 0}
td{border:1px solid #888;padding:3px 6px;vertical-align:top}
img{max-width:100%;height:auto}
.pb{break-after:page;height:0}
`

// docxNumbering maps a list's numId to its levels: true when the level is a
// bullet, false when it is numbered.
type docxNumbering map[string]map[string]bool

func docxIsWord(n xml.Name, local string) bool { return n.Space == ooxmlWordNS && n.Local == local }

// docxOn reads a Word on/off property: present means on unless val says off.
func docxOn(t xml.StartElement) bool {
	switch strings.ToLower(ooxmlAttrNS(t, ooxmlWordNS, "val")) {
	case "0", "false", "off", "none":
		return false
	}
	return true
}

// docxParseNumbering reads numbering.xml: which levels of which lists are
// bullets. A list it cannot classify prints as a bulleted list. Every
// definition (abstractNum, lvl, num) counts against docxMaxNumberingDefs, and
// an id longer than a number is not kept, so the part cannot become a table of
// millions of entries or of long keys.
func docxParseNumbering(pkg *ingestPkg, part string) (docxNumbering, error) {
	abstract := map[string]map[string]bool{}
	nums := map[string]string{}
	err := pkg.withPart(part, func(r io.Reader) error {
		x := newIngestXML(r, pkg.lim, "numbering")
		var stack []xml.Name
		var abstractID, level, numID string
		defs := 0
		id := func(t xml.StartElement, name string) string {
			if v := ooxmlAttrNS(t, ooxmlWordNS, name); len(v) <= docxMaxNumberingIDBytes {
				return v
			}
			return ""
		}
		for {
			tok, err := x.next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				stack = append(stack, t.Name)
				if t.Name.Space != ooxmlWordNS {
					continue
				}
				switch t.Name.Local {
				case "abstractNum", "lvl", "num":
					if defs++; defs > docxMaxNumberingDefs {
						return ingestLimit("MaxNumberingDefinitions", docxMaxNumberingDefs, int64(defs))
					}
				}
				switch t.Name.Local {
				case "abstractNum":
					abstractID = id(t, "abstractNumId")
					if abstractID != "" && abstract[abstractID] == nil {
						abstract[abstractID] = map[string]bool{}
					}
				case "lvl":
					level = id(t, "ilvl")
				case "numFmt":
					if abstractID != "" && level != "" && len(stack) >= 2 && docxIsWord(stack[len(stack)-2], "lvl") {
						abstract[abstractID][level] = ooxmlAttrNS(t, ooxmlWordNS, "val") == "bullet"
					}
				case "num":
					numID = id(t, "numId")
				case "abstractNumId":
					if numID != "" && len(stack) >= 2 && docxIsWord(stack[len(stack)-2], "num") {
						if ref := id(t, "val"); ref != "" {
							nums[numID] = ref
						}
					}
				}
			case xml.EndElement:
				if len(stack) > 0 {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					switch {
					case docxIsWord(top, "abstractNum"):
						abstractID = ""
					case docxIsWord(top, "lvl"):
						level = ""
					case docxIsWord(top, "num"):
						numID = ""
					}
				}
			}
		}
	})
	if err != nil {
		return nil, err
	}
	out := docxNumbering{}
	for id, abs := range nums {
		if levels, ok := abstract[abs]; ok {
			out[id] = levels
		}
	}
	return out, nil
}

// docxText is markup held in pieces. Small writes collect in a builder that is
// closed at docxTextPieceBytes; a long string (half a piece or more: a piece
// of an image's data, a closed piece of a paragraph) is kept by reference. Nothing is doubled as it grows or copied when a paragraph
// moves into the document, so what the walk holds is what it has written.
type docxText struct {
	pieces []string
	cur    strings.Builder
	size   int
}

func (b *docxText) WriteString(s string) {
	b.size += len(s)
	if len(s) >= docxTextPieceBytes/2 {
		b.closePiece()
		b.pieces = append(b.pieces, s)
		return
	}
	if b.cur.Len()+len(s) > docxTextPieceBytes {
		b.closePiece()
	}
	b.cur.WriteString(s)
}

func (b *docxText) closePiece() {
	if b.cur.Len() > 0 {
		b.pieces = append(b.pieces, b.cur.String())
		b.cur = strings.Builder{}
	}
}

func (b *docxText) Len() int { return b.size }

// moveTo appends everything written to dst and empties b.
func (b *docxText) moveTo(dst *docxText) {
	b.closePiece()
	for i, piece := range b.pieces {
		dst.WriteString(piece)
		b.pieces[i] = ""
	}
	b.pieces, b.size = nil, 0
}

type docxParagraph struct {
	body            docxText
	style           string
	numID           string
	level           int
	pageBreakBefore bool
	broke           bool // a page break was written inside it
}

// docxWriter builds the HTML body.
type docxWriter struct {
	out        docxText
	list       string // "ul" or "ol" while a list is open
	textBytes  int
	imageHTML  int // image data counted against docxMaxImageHTMLBytes
	imageBytes int // image data written (in out or in the open paragraph)
	pageBreaks int
	pixels     int
}

func (w *docxWriter) closeList() {
	if w.list != "" {
		w.out.WriteString("</" + w.list + ">")
		w.list = ""
	}
}

// docxHeadingTag is the heading a paragraph style names (Heading1-6, Title).
func docxHeadingTag(style string) (tag, class string) {
	s := strings.ToLower(strings.ReplaceAll(style, " ", ""))
	if s == "title" {
		return "h1", ` class="title"`
	}
	if len(s) == 8 && strings.HasPrefix(s, "heading") && s[7] >= '1' && s[7] <= '6' {
		return "h" + s[7:], ""
	}
	return "", ""
}

// flush writes the paragraph so far as one block and empties it.
func (w *docxWriter) flush(p *docxParagraph, numbering docxNumbering) {
	empty := p.body.Len() == 0
	if tag, class := docxHeadingTag(p.style); tag != "" {
		w.closeList()
		if !empty {
			w.out.WriteString("<" + tag + class + ">")
			p.body.moveTo(&w.out)
			w.out.WriteString("</" + tag + ">")
		}
		return
	}
	kind := ""
	if p.numID != "" && p.numID != "0" {
		kind = "ul"
		if levels, ok := numbering[p.numID]; ok {
			if bullet, known := levels[strconv.Itoa(p.level)]; known && !bullet {
				kind = "ol"
			}
		}
	}
	switch style := strings.ToLower(p.style); {
	case kind != "":
	case strings.HasPrefix(style, "listbullet"):
		kind = "ul"
	case strings.HasPrefix(style, "listnumber"):
		kind = "ol"
	}
	if kind == "" {
		w.closeList()
		w.out.WriteString("<p>")
		if empty {
			w.out.WriteString("<br>")
		}
		p.body.moveTo(&w.out)
		w.out.WriteString("</p>")
		return
	}
	if w.list != kind {
		w.closeList()
		w.out.WriteString("<" + kind + ">")
		w.list = kind
	}
	w.out.WriteString(fmt.Sprintf(`<li style="margin-left:%dem">`, min(p.level, 8)*2))
	p.body.moveTo(&w.out)
	w.out.WriteString("</li>")
}

// docxImage is one embedded image stored again as a PNG data URI, in pieces.
type docxImage struct {
	pieces []string
	size   int
	width  int // pixels
}

var errDocxImageDataFull = errors.New("image data budget spent")

// docxImageData collects a data URI in pieces of docxTextPieceBytes and stops
// at max bytes, so an image over the budget is abandoned while it is written,
// not after it has been built.
type docxImageData struct {
	docxImage
	max int
	buf []byte
}

func (d *docxImageData) Write(p []byte) (int, error) {
	if d.size+len(p) > d.max {
		return 0, errDocxImageDataFull
	}
	d.size += len(p)
	n := len(p)
	for len(p) > 0 {
		if d.buf == nil {
			d.buf = make([]byte, 0, docxTextPieceBytes)
		}
		k := copy(d.buf[len(d.buf):cap(d.buf)], p)
		d.buf, p = d.buf[:len(d.buf)+k], p[k:]
		if len(d.buf) == cap(d.buf) {
			d.closePiece()
		}
	}
	return n, nil
}

func (d *docxImageData) closePiece() {
	if len(d.buf) > 0 {
		d.pieces = append(d.pieces, string(d.buf))
		d.buf = d.buf[:0]
	}
}

// docxImageDataURI decodes bytes as a PNG or JPEG of bounded size and returns
// a data: URI of the decoded pixels written again as a PNG, so nothing of the
// original file (trailing data, metadata, a polyglot) reaches the renderer. It
// returns no image for anything else, and the pixels it decoded. The bounds
// are checked on the header, before anything is decoded: the pixel count, and
// the bytes the decode takes for the declared colour model and layout
// (docxImageDecodeBytes). The URI may be at most budget bytes long; full
// reports an image that would be longer.
func docxImageDataURI(raw []byte, pixelsLeft, budget int) (img docxImage, pixels int, full bool) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || (format != "png" && format != "jpeg") || cfg.Width < 1 || cfg.Height < 1 ||
		cfg.Width > docxMaxImagePixels/cfg.Height || cfg.Width*cfg.Height > pixelsLeft {
		return docxImage{}, 0, false
	}
	need := docxImageDecodeBytes(raw, cfg, format)
	if need > docxMaxImageDecodeBytes {
		return docxImage{}, 0, false
	}
	decoded, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return docxImage{}, 0, false
	}
	pixels = cfg.Width * cfg.Height
	out := &docxImageData{max: budget}
	if _, err := out.Write([]byte(docxImageDataPrefix)); err != nil {
		return docxImage{}, pixels, true
	}
	b64 := base64.NewEncoder(base64.StdEncoding, out)
	err = png.Encode(b64, decoded)
	if err == nil {
		err = b64.Close()
	}
	if need >= docxImageCollectBytes {
		// The decoded pixels are garbage from here, and the collector would keep
		// them until the heap has grown past them again: beside the next image
		// or the finished document. Collect now, so two large buffers are never
		// held at once (the bound docxConversionHeapCeiling states).
		decoded = nil
		runtime.GC()
	}
	if err != nil {
		return docxImage{}, pixels, errors.Is(err, errDocxImageDataFull)
	}
	out.closePiece()
	out.width = cfg.Width
	return out.docxImage, pixels, false
}

// docxEscapeText writes text to dst as escaped HTML, a slice at a time, and
// stops once the markup written reaches its cap: a character can become five
// bytes, and the cap must hold before the text is built, not after.
func docxEscapeText(dst *docxText, text []byte, markup func() int) error {
	const slice = 32 << 10
	for len(text) > 0 {
		n := min(len(text), slice)
		for n < len(text) && n > slice-utf8.UTFMax && !utf8.RuneStart(text[n]) {
			n-- // never cut inside a character
		}
		dst.WriteString(html.EscapeString(strings.ToValidUTF8(string(text[:n]), "�")))
		text = text[n:]
		if size := markup(); size > docxMaxHTMLBytes {
			return ingestLimit("MaxHTMLBytes", docxMaxHTMLBytes, int64(size))
		}
	}
	return nil
}

// docxToHTML turns a DOCX into one HTML document for printing. Errors wrap the
// ingest sentinels (ErrIngestCorrupt, ErrIngestUnsupported, ErrIngestEncrypted,
// ErrIngestLimit, ErrIngestTooLarge). What it may hold while it runs is bounded
// by docxConversionHeapCeiling.
func docxToHTML(data []byte, limits IngestLimits) ([]byte, error) {
	lim := limits.normalize()
	size := int64(len(data))
	if size > lim.MaxFileBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds %d", ErrIngestTooLarge, size, lim.MaxFileBytes)
	}
	reader := bytes.NewReader(data)
	if err := ingestSniffOLE(reader, size); err != nil {
		return nil, err
	}
	if err := ingestZipDirectoryGuard(reader, size, lim); err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(reader, size)
	if err != nil {
		return nil, fmt.Errorf("%w: not a ZIP/OOXML package: %v", ErrIngestCorrupt, err)
	}
	if err := ooxmlValidateArchive(zr); err != nil {
		return nil, err
	}
	pkg, err := newIngestPkg(zr, lim)
	if err != nil {
		return nil, err
	}
	pkg.maxTokenBytes, pkg.maxRecords = docxMaxXMLTokenBytes, docxMaxPackageRecords
	main, _, _, err := ooxmlMainPart(pkg, ooxmlWordMainCT)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(main, "word/") {
		return nil, fmt.Errorf("%w: Word main part is outside word/", ErrIngestUnsupported)
	}
	rels, err := ooxmlParseRels(pkg, relsPathFor(main))
	if err != nil {
		return nil, err
	}
	numbering := docxNumbering{}
	for _, rel := range rels {
		if rel.Type == ooxmlWordRelBase+"numbering" && !rel.External {
			target, err := ooxmlResolve(main, rel.Target)
			if err != nil {
				return nil, err
			}
			if pkg.has(target) {
				if numbering, err = docxParseNumbering(pkg, target); err != nil {
					return nil, err
				}
			}
		}
	}

	w := &docxWriter{}
	acc := &ingestAcc{lim: lim}
	images := map[string]docxImage{} // relationship id -> data URI (empty when not usable)
	imagesFull := false
	imageURI := func(id string) (docxImage, error) {
		if img, ok := images[id]; ok {
			return img, nil
		}
		var img docxImage
		if rel, ok := rels[id]; ok && rel.Type == ooxmlWordRelBase+"image" && !rel.External {
			if target, err := ooxmlResolve(main, rel.Target); err == nil && pkg.has(target) {
				var raw []byte
				err := pkg.withPart(target, func(r io.Reader) (err error) {
					raw, err = io.ReadAll(io.LimitReader(r, docxMaxImageBytes+1))
					return err
				})
				switch {
				case errors.Is(err, ErrIngestLimit):
					// The package-wide inflate budget is spent: the whole file is refused.
					return docxImage{}, err
				case err == nil && len(raw) <= docxMaxImageBytes:
					var pixels int
					var full bool
					img, pixels, full = docxImageDataURI(raw, docxMaxImagesPixels-w.pixels, docxMaxImageHTMLBytes-w.imageHTML)
					w.pixels += pixels
					imagesFull = imagesFull || full
				}
			}
		}
		images[id] = img
		return img, nil
	}

	err = pkg.withPart(main, func(r io.Reader) error {
		x := newIngestXML(r, lim, "document")
		var (
			stack                   []xml.Name
			para                    *docxParagraph
			skip                    int
			bold, italic, underline bool
			extentX                 int64
			inText, rootSeen        bool
		)
		// markup is the HTML written so far without its image data: the
		// document's and the open paragraph's.
		markup := func() int {
			n := w.out.Len() - w.imageBytes
			if para != nil {
				n += para.body.Len()
			}
			return n
		}
		closeText := func() {
			if !inText {
				return
			}
			inText = false
			if para == nil {
				return
			}
			if underline {
				para.body.WriteString("</u>")
			}
			if italic {
				para.body.WriteString("</i>")
			}
			if bold {
				para.body.WriteString("</b>")
			}
		}
		pageBreak := func() error {
			if w.pageBreaks++; w.pageBreaks > docxMaxPageBreaks {
				return ingestLimit("MaxPageBreaks", docxMaxPageBreaks, int64(w.pageBreaks))
			}
			w.closeList()
			w.out.WriteString(`<div class="pb"></div>`)
			return nil
		}
		for {
			tok, err := x.next()
			if err == io.EOF {
				if !rootSeen || len(stack) != 0 || para != nil {
					return fmt.Errorf("%w: incomplete OOXML story", ErrIngestCorrupt)
				}
				return nil
			}
			if err != nil {
				return err
			}
			// Checked at every token, the open paragraph included: a paragraph
			// reaches the document only when it ends.
			if size := markup(); size > docxMaxHTMLBytes {
				return ingestLimit("MaxHTMLBytes", docxMaxHTMLBytes, int64(size))
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if len(t.Name.Space) > ooxmlMaxNamespaceBytes || len(t.Name.Local) > ooxmlMaxLocalNameBytes {
					return fmt.Errorf("%w: element name or namespace is implausibly long", ErrIngestCorrupt)
				}
				if len(stack) == 0 {
					rootSeen = true
					if t.Name.Space != ooxmlWordNS {
						return fmt.Errorf("%w: OOXML story namespace mismatch", ErrIngestCorrupt)
					}
				}
				parent, grand := xml.Name{}, xml.Name{}
				if n := len(stack); n > 0 {
					parent = stack[n-1]
					if n > 1 {
						grand = stack[n-2]
					}
				}
				stack = append(stack, t.Name)
				if skip > 0 {
					skip++
					continue
				}
				if inText {
					// w:t holds text only: an element inside it is malformed, and the
					// run's tags close here instead of leaking into what follows.
					closeText()
				}
				// Text boxes, alternate content (its fallback repeats the choice),
				// tracked deletions and moved-away text are skipped as a subtree.
				if (t.Name.Space == docxMarkupCompatNS && t.Name.Local == "AlternateContent") ||
					docxIsWord(t.Name, "txbxContent") || docxIsWord(t.Name, "del") || docxIsWord(t.Name, "moveFrom") {
					skip = 1
					continue
				}
				switch {
				case docxIsWord(t.Name, "p"):
					if para != nil {
						return fmt.Errorf("%w: nested paragraph", ErrIngestCorrupt)
					}
					if err := acc.countCell(); err != nil {
						return err
					}
					para = &docxParagraph{}
				case docxIsWord(t.Name, "tbl"), docxIsWord(t.Name, "tr"), docxIsWord(t.Name, "tc"):
					// Every structural tag counts against the cell limit, so a part of
					// empty rows and cells cannot multiply into a large document.
					if err := acc.countCell(); err != nil {
						return err
					}
					if para != nil && para.body.Len() > 0 {
						w.flush(para, numbering)
						para.broke = true
					}
					switch t.Name.Local {
					case "tbl":
						w.closeList()
						w.out.WriteString("<table>")
					case "tr":
						w.out.WriteString("<tr>")
					default:
						w.out.WriteString("<td>")
					}
				case para == nil:
				case docxIsWord(t.Name, "pStyle") && docxIsWord(parent, "pPr"):
					para.style = ooxmlAttrNS(t, ooxmlWordNS, "val")
				case docxIsWord(t.Name, "pageBreakBefore") && docxIsWord(parent, "pPr"):
					para.pageBreakBefore = docxOn(t)
				case docxIsWord(t.Name, "numId") && docxIsWord(parent, "numPr"):
					para.numID = ooxmlAttrNS(t, ooxmlWordNS, "val")
				case docxIsWord(t.Name, "ilvl") && docxIsWord(parent, "numPr"):
					if n, err := strconv.Atoi(ooxmlAttrNS(t, ooxmlWordNS, "val")); err == nil && n >= 0 {
						para.level = n
					}
				case docxIsWord(t.Name, "r"):
					bold, italic, underline = false, false, false
				case docxIsWord(parent, "rPr") && docxIsWord(grand, "r"):
					switch {
					case docxIsWord(t.Name, "b"):
						bold = docxOn(t)
					case docxIsWord(t.Name, "i"):
						italic = docxOn(t)
					case docxIsWord(t.Name, "u"):
						underline = docxOn(t)
					}
				case docxIsWord(t.Name, "t") && docxIsWord(parent, "r"):
					// A text element writes up to 21 bytes of tags with no text at
					// all, so it counts like every other element that writes markup.
					if err := acc.countCell(); err != nil {
						return err
					}
					inText = true
					if bold {
						para.body.WriteString("<b>")
					}
					if italic {
						para.body.WriteString("<i>")
					}
					if underline {
						para.body.WriteString("<u>")
					}
				case docxIsWord(t.Name, "tab") && docxIsWord(parent, "r"):
					if err := acc.countCell(); err != nil {
						return err
					}
					para.body.WriteString("&emsp;")
				case (docxIsWord(t.Name, "cr") || docxIsWord(t.Name, "br")) && docxIsWord(parent, "r"):
					if err := acc.countCell(); err != nil {
						return err
					}
					if docxIsWord(t.Name, "br") && ooxmlAttrNS(t, ooxmlWordNS, "type") == "page" {
						if para.body.Len() > 0 {
							w.flush(para, numbering)
						}
						if err := pageBreak(); err != nil {
							return err
						}
						para.broke = true
					} else {
						para.body.WriteString("<br>")
					}
				case docxIsWord(t.Name, "drawing"):
					// The extent belongs to this drawing: one that gives none
					// must not take the size of the drawing before it.
					extentX = 0
				case t.Name.Space == docxWordDrawingNS && t.Name.Local == "extent":
					extentX, _ = strconv.ParseInt(ooxmlAttr(t, "cx"), 10, 64)
				case t.Name.Space == ooxmlDrawingNS && t.Name.Local == "blip":
					id := ooxmlAttrNS(t, ooxmlOfficeRelNS, "embed")
					if id == "" || imagesFull {
						continue
					}
					img, err := imageURI(id)
					if err != nil {
						return err
					}
					if img.size == 0 {
						continue
					}
					if err := acc.countCell(); err != nil {
						return err
					}
					if w.imageHTML += img.size; w.imageHTML > docxMaxImageHTMLBytes {
						imagesFull = true
						continue
					}
					para.body.WriteString(`<img alt="" src="`)
					for _, piece := range img.pieces {
						para.body.WriteString(piece)
					}
					w.imageBytes += img.size
					// The drawing's own extent, else the image's own pixel width.
					px := extentX / docxEMUPerCSSPixel
					if px < 1 || px > docxMaxImageCSSPixels {
						px = int64(img.width)
					}
					if px >= 1 && px <= docxMaxImageCSSPixels {
						para.body.WriteString(fmt.Sprintf(`" width="%d">`, px))
					} else {
						para.body.WriteString(`">`)
					}
				}
			case xml.CharData:
				if skip > 0 || para == nil || !inText {
					continue
				}
				if len(stack) == 0 || !docxIsWord(stack[len(stack)-1], "t") {
					continue
				}
				if w.textBytes += len(t); w.textBytes > docxMaxTextBytes {
					return ingestLimit("MaxExtractedBytes", docxMaxTextBytes, int64(w.textBytes))
				}
				if err := docxEscapeText(&para.body, t, markup); err != nil {
					return err
				}
			case xml.EndElement:
				if len(stack) == 0 || stack[len(stack)-1] != t.Name {
					return fmt.Errorf("%w: OOXML element stack mismatch", ErrIngestCorrupt)
				}
				stack = stack[:len(stack)-1]
				if skip > 0 {
					skip--
					continue
				}
				switch {
				case docxIsWord(t.Name, "t"):
					closeText()
				case docxIsWord(t.Name, "p") && para != nil:
					if para.pageBreakBefore && !para.broke {
						if err := pageBreak(); err != nil {
							return err
						}
					}
					if para.body.Len() > 0 || !para.broke {
						w.flush(para, numbering)
					}
					para = nil
				case docxIsWord(t.Name, "tc"):
					w.closeList()
					w.out.WriteString("</td>")
				case docxIsWord(t.Name, "tr"):
					w.out.WriteString("</tr>")
				case docxIsWord(t.Name, "tbl"):
					w.out.WriteString("</table>")
				}
			}
		}
	})
	if err != nil {
		return nil, err
	}
	w.closeList()
	w.out.closePiece()
	// One allocation of the exact size: the pieces are copied once.
	const head = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Document</title><style>` + docxPrintCSS + `</style></head><body>`
	const tail = `</body></html>`
	doc := make([]byte, 0, len(head)+w.out.Len()+len(tail))
	doc = append(doc, head...)
	for _, piece := range w.out.pieces {
		doc = append(doc, piece...)
	}
	return append(doc, tail...), nil
}
