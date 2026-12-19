//go:build !cli

package main

// The text ingest (the connector's file tools read .docx, .xlsx and .pptx
// with it) runs in the app process like the Word conversion does. These are
// the structures that can make a small upload hold tens to hundreds of MiB
// before any documented limit is reached: tables of relationship and
// content-type records, one XML token (the decoder holds it whole) and the
// archive's own directory, which archive/zip reads before any entry limit
// applies.

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// ingestTestZipDirectory is an archive that is only a central directory of
// records, with no entries behind them.
func ingestTestZipDirectory(records int) []byte {
	var dir bytes.Buffer
	for i := 0; i < records; i++ {
		dir.Write([]byte{'P', 'K', 1, 2})
		dir.Write(make([]byte, 24))
		dir.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // name length 1
		dir.WriteByte('a' + byte(i%26))
	}
	size := dir.Len()
	dir.Write([]byte{'P', 'K', 5, 6, 0, 0, 0, 0})
	_ = binary.Write(&dir, binary.LittleEndian, uint16(records%65536))
	_ = binary.Write(&dir, binary.LittleEndian, uint16(records%65536))
	_ = binary.Write(&dir, binary.LittleEndian, uint32(size))
	_ = binary.Write(&dir, binary.LittleEndian, uint32(0))
	dir.Write([]byte{0, 0})
	return dir.Bytes()
}

func ingestTestRelationships(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `<Relationship Id="x%d" Type="t" Target="http://x.test/" TargetMode="External"/>`, i)
	}
	return b.String()
}

type ingestStructureCase struct {
	name    string
	format  string // docx, xlsx or pptx
	refused bool   // false: the structure is read, inside the memory bound
	build   func(t *testing.T) []byte
}

func ingestStructureCases() []ingestStructureCase {
	const token = 48 << 20
	word := `<p><r><t>hello</t></r></p>`
	sheetRel := `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>`
	rootRel := func(target string) string {
		return `<Relationship Id="root" Type="` + ooxmlOfficeDocumentRel + `" Target="` + target + `"/>`
	}
	relsPart := func(body string) string {
		return `<Relationships xmlns="` + ooxmlRelationshipsNS + `">` + body + `</Relationships>`
	}
	presentation := `<p:presentation xmlns:p="` + ooxmlPresentationNS + `"></p:presentation>`
	replace := func(t *testing.T, data []byte, name, body string) []byte {
		t.Helper()
		return ooxmlAppendEntryReplacing(t, data, name, body)
	}
	return []ingestStructureCase{
		{"600,000 relationships of the main part", "docx", true, func(t *testing.T) []byte { return testDOCX(t, word, ingestTestRelationships(600_000), "") }},
		{"600,000 relationships of the package", "docx", true, func(t *testing.T) []byte {
			return replace(t, testDOCX(t, word, "", ""), "_rels/.rels", relsPart(rootRel("word/document.xml")+ingestTestRelationships(600_000)))
		}},
		{"1.2 million content-type records", "docx", true, func(t *testing.T) []byte {
			var extras strings.Builder
			for i := 0; i < 1_200_000; i++ {
				fmt.Fprintf(&extras, `<Override PartName="/p/%d.xml" ContentType="t"/>`, i)
			}
			return testDOCX(t, word, "", extras.String())
		}},
		{"one comment of 48 MiB", "docx", true, func(t *testing.T) []byte {
			return testDOCX(t, docxTestPadding(t, 600_000)+`<!--`+strings.Repeat("x", token)+`-->`+word, "", "")
		}},
		{"one text node of 48 MiB outside any paragraph", "docx", true, func(t *testing.T) []byte {
			return testDOCX(t, docxTestPadding(t, 600_000)+strings.Repeat("x", token)+word, "", "")
		}},
		{"an archive directory of 400,000 records", "docx", true, func(*testing.T) []byte { return ingestTestZipDirectory(400_000) }},
		{"4.9 million empty text elements in one paragraph (read: they hold nothing)", "docx", false, func(t *testing.T) []byte {
			return testDOCX(t, docxTestPadding(t, 600_000)+`<p><r>`+strings.Repeat(`<t/>`, 4_900_000)+`</r></p>`, "", "")
		}},
		{"600,000 relationships of the workbook", "xlsx", true, func(t *testing.T) []byte {
			return replace(t, ingOne(`<row r="1"><c r="A1"><v>1</v></c></row>`).build(t), "xl/_rels/workbook.xml.rels", relsPart(sheetRel+ingestTestRelationships(600_000)))
		}},
		{"600,000 relationships of the package", "xlsx", true, func(t *testing.T) []byte {
			return replace(t, ingOne(`<row r="1"><c r="A1"><v>1</v></c></row>`).build(t), "_rels/.rels", relsPart(rootRel("xl/workbook.xml")+ingestTestRelationships(600_000)))
		}},
		{"one comment of 48 MiB in a sheet", "xlsx", true, func(t *testing.T) []byte {
			return ingOne(docxTestPadding(t, 600_000) + `<!--` + strings.Repeat("x", token) + `-->` + `<row r="1"><c r="A1"><v>1</v></c></row>`).build(t)
		}},
		{"1.3 million number formats", "xlsx", true, func(t *testing.T) []byte {
			var styles strings.Builder
			styles.WriteString(`<styleSheet ` + ingNS + `><numFmts>`)
			for i := 0; i < 1_300_000; i++ {
				fmt.Fprintf(&styles, `<numFmt numFmtId="%d" formatCode="0.00"/>`, 200+i)
			}
			styles.WriteString(`</numFmts></styleSheet>`)
			wb := ingOne(`<row r="1"><c r="A1"><v>1</v></c></row>`)
			wb.styles = styles.String()
			return wb.build(t)
		}},
		{"4.9 million cell formats", "xlsx", true, func(t *testing.T) []byte {
			wb := ingOne(`<row r="1"><c r="A1"><v>1</v></c></row>`)
			wb.styles = `<styleSheet ` + ingNS + `>` + docxTestPadding(t, 600_000) + `<cellXfs>` + strings.Repeat(`<xf/>`, 4_900_000) + `</cellXfs></styleSheet>`
			return wb.build(t)
		}},
		{"an archive directory of 400,000 records", "xlsx", true, func(*testing.T) []byte { return ingestTestZipDirectory(400_000) }},
		{"600,000 relationships of the presentation", "pptx", true, func(t *testing.T) []byte { return testPPTX(t, presentation, ingestTestRelationships(600_000)) }},
		{"one comment of 48 MiB", "pptx", true, func(t *testing.T) []byte {
			return testPPTX(t, `<p:presentation xmlns:p="`+ooxmlPresentationNS+`">`+docxTestPadding(t, 600_000)+`<!--`+strings.Repeat("x", token)+`--></p:presentation>`, "")
		}},
		{"an archive directory of 400,000 records", "pptx", true, func(*testing.T) []byte { return ingestTestZipDirectory(400_000) }},
	}
}

// ooxmlAppendEntryReplacing rebuilds an archive with one entry's body replaced.
func ooxmlAppendEntryReplacing(t *testing.T, data []byte, name, body string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var entries []ingEntry
	replaced := false
	for _, file := range zr.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, readErr := io.ReadAll(rc)
		if closeErr := rc.Close(); readErr != nil || closeErr != nil {
			t.Fatalf("read test ZIP entry: %v", errors.Join(readErr, closeErr))
		}
		entry := ingEntry{file.Name, string(b)}
		if entry.name == name {
			entry.body, replaced = body, true
		}
		entries = append(entries, entry)
	}
	if !replaced {
		t.Fatalf("archive has no entry %q", name)
	}
	return ooxmlTestZip(t, entries...)
}

// ingestTestDeck is a presentation package with a content type for every slide.
func ingestTestDeck(t *testing.T, presentation, presentationRels string, slides []ingEntry) []byte {
	t.Helper()
	ct := `<Types xmlns="` + ooxmlContentTypesNS + `"><Override PartName="/ppt/presentation.xml" ContentType="` + ooxmlPresentationMainCT + `"/>`
	for _, slide := range slides {
		ct += `<Override PartName="/` + slide.name + `" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`
	}
	ct += `</Types>`
	entries := []ingEntry{
		{"[Content_Types].xml", ct},
		{"_rels/.rels", `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="root" Type="` + ooxmlOfficeDocumentRel + `" Target="ppt/presentation.xml"/></Relationships>`},
		{"ppt/presentation.xml", presentation},
		{"ppt/_rels/presentation.xml.rels", `<Relationships xmlns="` + ooxmlRelationshipsNS + `">` + presentationRels + `</Relationships>`},
	}
	return ooxmlTestZip(t, append(entries, slides...)...)
}

func ingestStructureRun(format string, data []byte) (IngestResult, error) {
	r, size := bytes.NewReader(data), int64(len(data))
	switch format {
	case "xlsx":
		return IngestXLSX(r, size, DefaultIngestLimits())
	case "pptx":
		return IngestPPTX(r, size, DefaultIngestLimits())
	}
	return IngestDOCX(r, size, DefaultIngestLimits())
}

// Every structure built to hold memory is refused with the ingest's limit
// error, the code other over-limit input gets, and what the reader held on the
// way stays far under what the Word conversion may hold
// (docxConversionHeapCeiling), source included.
func TestTextIngestRefusesStructuresBuiltToHoldMemory(t *testing.T) {
	for _, tc := range ingestStructureCases() {
		data := tc.build(t)
		if int64(len(data)) > DefaultIngestLimits().MaxFileBytes {
			t.Fatalf("%s %s: the file is %d bytes, over the upload limit", tc.format, tc.name, len(data))
		}
		var res IngestResult
		var err error
		rise := docxHeapRise(t, func() { res, err = ingestStructureRun(tc.format, data) })
		held := rise + uint64(len(data))
		t.Logf("%s, %s (upload %.2f MiB): %v; heap rose %d MiB, %d MiB with the source", tc.format, tc.name, float64(len(data))/docxTestMiB, err, rise/docxTestMiB, held/docxTestMiB)
		// A structure is either refused with the limit error or read; nothing
		// else, and never with part of its content.
		if err != nil && (!errors.Is(err, ErrIngestLimit) || res.Complete || len(res.Blocks) != 0) {
			t.Errorf("%s, %s: %v with %d blocks (complete=%v), want a limit error and no content", tc.format, tc.name, err, len(res.Blocks), res.Complete)
		}
		if tc.refused != (err != nil) {
			t.Errorf("%s, %s: refused=%v, want %v (%v)", tc.format, tc.name, err != nil, tc.refused, err)
		}
		if held > docxConversionHeapCeiling {
			t.Errorf("%s, %s: the ingest held %d MiB, over the %d MiB the conversion may hold", tc.format, tc.name, held/docxTestMiB, docxConversionHeapCeiling/docxTestMiB)
		} else if rise > 64*docxTestMiB {
			// 64 MiB: under what any of these structures holds when it is read
			// unguarded (75 to 152 MiB), and above what a token at its 8 MiB
			// bound costs, which is 28 MiB in a plain build and 40 MiB with the
			// race detector.
			t.Errorf("%s, %s: the reader held %d MiB before it refused the file", tc.format, tc.name, rise/docxTestMiB)
		}
	}
}

// Large ordinary files still ingest: a long Word document with a table of
// 3,000 cells and 300 hyperlinks, a workbook of 60,000 cells with 200 number
// formats, and a deck of 100 slides.
func TestTextIngestStillReadsLargeOrdinaryFiles(t *testing.T) {
	var body, rels strings.Builder
	for p := 0; p < 3000; p++ {
		fmt.Fprintf(&body, `<p><r><t>%d The supplier shall deliver the goods described in Schedule 2 within thirty days.</t></r></p>`, p)
	}
	body.WriteString(`<tbl>`)
	for row := 0; row < 60; row++ {
		body.WriteString(`<tr>`)
		for col := 0; col < 50; col++ {
			fmt.Fprintf(&body, `<tc><p><r><t>r%dc%d</t></r></p></tc>`, row, col)
		}
		body.WriteString(`</tr>`)
	}
	body.WriteString(`</tbl>`)
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&rels, `<Relationship Id="link%d" Type="%shyperlink" Target="https://example.test/%d" TargetMode="External"/>`, i, ooxmlWordRelBase, i)
	}
	docx := testDOCX(t, body.String(), rels.String(), "")
	res, err := IngestDOCX(bytes.NewReader(docx), int64(len(docx)), DefaultIngestLimits())
	if err != nil || !res.Complete || len(res.Blocks) < 6000 {
		t.Errorf("a long Word document: %v, complete=%v, %d blocks (want 6000 or more)", err, res.Complete, len(res.Blocks))
	}

	var rows, styles strings.Builder
	for r := 1; r <= 2000; r++ {
		fmt.Fprintf(&rows, `<row r="%d">`, r)
		for c := 0; c < 30; c++ {
			fmt.Fprintf(&rows, `<c r="%s%d" s="%d"><v>%d</v></c>`, ingestTestColumn(c), r, c%200, r*c)
		}
		rows.WriteString(`</row>`)
	}
	styles.WriteString(`<styleSheet ` + ingNS + `><numFmts>`)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&styles, `<numFmt numFmtId="%d" formatCode="0.00"/>`, 200+i)
	}
	styles.WriteString(`</numFmts><cellXfs>`)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&styles, `<xf numFmtId="%d"/>`, 200+i)
	}
	styles.WriteString(`</cellXfs></styleSheet>`)
	wb := ingOne(rows.String())
	wb.styles = styles.String()
	xlsx := wb.build(t)
	res, err = IngestXLSX(bytes.NewReader(xlsx), int64(len(xlsx)), DefaultIngestLimits())
	if err != nil || !res.Complete || len(res.Blocks) != 60_000 {
		t.Errorf("a workbook of 60,000 cells: %v, complete=%v, %d blocks", err, res.Complete, len(res.Blocks))
	}

	var slideIDs, slideRels strings.Builder
	var slides []ingEntry
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&slideIDs, `<p:sldId id="%d" r:id="s%d"/>`, 255+i, i)
		fmt.Fprintf(&slideRels, `<Relationship Id="s%d" Type="%sslide" Target="slides/slide%d.xml"/>`, i, ooxmlOfficeRelNS+"/", i)
		slides = append(slides, ingEntry{fmt.Sprintf("ppt/slides/slide%d.xml", i),
			fmt.Sprintf(`<sld xmlns="%s" xmlns:a="%s"><cSld><spTree><sp><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>Slide %d</a:t></a:r></a:p></txBody></sp></spTree></cSld></sld>`, testPptNS, testDrawNS, i)})
	}
	deck := `<p:presentation xmlns:p="` + ooxmlPresentationNS + `" xmlns:r="` + ooxmlOfficeRelNS + `"><p:sldIdLst>` + slideIDs.String() + `</p:sldIdLst></p:presentation>`
	pptx := ingestTestDeck(t, deck, slideRels.String(), slides)
	res, err = IngestPPTX(bytes.NewReader(pptx), int64(len(pptx)), DefaultIngestLimits())
	if err != nil || !res.Complete || len(res.Blocks) < 100 {
		t.Errorf("a deck of 100 slides: %v, complete=%v, %d blocks", err, res.Complete, len(res.Blocks))
	}
}

func ingestTestColumn(c int) string {
	if c < 26 {
		return string(rune('A' + c))
	}
	return "A" + string(rune('A'+c-26))
}
