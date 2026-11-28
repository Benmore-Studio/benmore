//go:build !cli && !windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testWordNS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
	testRelNS  = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	testPptNS  = "http://schemas.openxmlformats.org/presentationml/2006/main"
	testDrawNS = "http://schemas.openxmlformats.org/drawingml/2006/main"
)

func ooxmlTestZip(t *testing.T, entries ...ingEntry) []byte {
	t.Helper()
	return ingZip(t, entries...)
}

func ooxmlAppendEntry(t *testing.T, data []byte, entry ingEntry) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]ingEntry, 0, len(zr.File)+1)
	for _, file := range zr.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, readErr := io.ReadAll(rc)
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read test ZIP entry: %v", errors.Join(readErr, closeErr))
		}
		entries = append(entries, ingEntry{file.Name, string(b)})
	}
	entries = append(entries, entry)
	return ooxmlTestZip(t, entries...)
}

func testDOCX(t *testing.T, body, relationships, extras string) []byte {
	t.Helper()
	ct := `<Types xmlns="` + ooxmlContentTypesNS + `"><Override PartName="/word/document.xml" ContentType="` + ooxmlWordMainCT + `"/>` + extras + `</Types>`
	rootRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="rId1" Type="` + ooxmlOfficeDocumentRel + `" Target="word/document.xml"/></Relationships>`
	docRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `">` + relationships + `</Relationships>`
	document := `<document xmlns="` + testWordNS + `"><body>` + body + `</body></document>`
	return ooxmlTestZip(t,
		ingEntry{"[Content_Types].xml", ct},
		ingEntry{"_rels/.rels", rootRels},
		ingEntry{"word/document.xml", document},
		ingEntry{"word/_rels/document.xml.rels", docRels},
	)
}

func testPPTX(t *testing.T, presentation, presentationRels string, entries ...ingEntry) []byte {
	t.Helper()
	ct := `<Types xmlns="` + ooxmlContentTypesNS + `"><Override PartName="/ppt/presentation.xml" ContentType="` + ooxmlPresentationMainCT + `"/>` +
		`<Override PartName="/ppt/slides/slide7.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>` +
		`<Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`
	for _, e := range entries {
		if strings.HasSuffix(e.name, ".xml") && strings.Contains(e.name, "notesSlides/") {
			ct += `<Override PartName="/` + e.name + `" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>`
		}
	}
	ct += `</Types>`
	rootRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="root" Type="` + ooxmlOfficeDocumentRel + `" Target="ppt/presentation.xml"/></Relationships>`
	entries = append([]ingEntry{
		{"[Content_Types].xml", ct},
		{"_rels/.rels", rootRels},
		{"ppt/presentation.xml", presentation},
		{"ppt/_rels/presentation.xml.rels", `<Relationships xmlns="` + ooxmlRelationshipsNS + `">` + presentationRels + `</Relationships>`},
	}, entries...)
	return ooxmlTestZip(t, entries...)
}

func ooxmlCorruptCRC(data []byte, name string) []byte {
	out := append([]byte(nil), data...)
	for i := 0; i+46 <= len(out); i++ {
		if !bytes.Equal(out[i:i+4], []byte{'P', 'K', 1, 2}) {
			continue
		}
		nameLen := int(binary.LittleEndian.Uint16(out[i+28 : i+30]))
		extraLen := int(binary.LittleEndian.Uint16(out[i+30 : i+32]))
		commentLen := int(binary.LittleEndian.Uint16(out[i+32 : i+34]))
		end := i + 46 + nameLen + extraLen + commentLen
		if end > len(out) {
			return out
		}
		if string(out[i+46:i+46+nameLen]) == name {
			out[i+16] ^= 0xff
			return out
		}
		i = end - 1
	}
	return out
}

func ooxmlMarkEncrypted(data []byte) []byte {
	out := append([]byte(nil), data...)
	for i := 0; i+30 <= len(out); i++ {
		if bytes.Equal(out[i:i+4], []byte{'P', 'K', 3, 4}) {
			flags := binary.LittleEndian.Uint16(out[i+6:i+8]) | 1
			binary.LittleEndian.PutUint16(out[i+6:i+8], flags)
		} else if i+10 <= len(out) && bytes.Equal(out[i:i+4], []byte{'P', 'K', 1, 2}) {
			flags := binary.LittleEndian.Uint16(out[i+8:i+10]) | 1
			binary.LittleEndian.PutUint16(out[i+8:i+10], flags)
		}
	}
	return out
}

func ooxmlAddSymlink(t *testing.T, data []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		w, err := zw.CreateHeader(&f.FileHeader)
		if err != nil {
			_ = rc.Close()
			t.Fatal(err)
		}
		if _, err := io.Copy(w, rc); err != nil {
			_ = rc.Close()
			t.Fatal(err)
		}
		if err := rc.Close(); err != nil {
			t.Fatal(err)
		}
	}
	header := &zip.FileHeader{Name: "word/linked.xml", Method: zip.Store}
	header.SetMode(os.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("document.xml"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestIngestDOCXTextScopeAndSeparateAnnotationParts(t *testing.T) {
	t.Parallel()
	body := `<p><r><t xml:space="preserve">North </t></r><r><t>Star</t><tab/><t>☀</t><br/><t>Power</t></r></p>` +
		`<tbl><tr><tc><p><r><t>Table</t></r></p><p><r><t>cell</t></r></p></tc><tc><p/></tc></tr></tbl>`
	rels := `<Relationship Id="header" Type="` + ooxmlWordRelBase + `header" Target="header1.xml"/>` +
		`<Relationship Id="notes" Type="` + ooxmlWordRelBase + `footnotes" Target="footnotes.xml"/>` +
		`<Relationship Id="comments" Type="` + ooxmlWordRelBase + `comments" Target="comments.xml"/>`
	data := testDOCX(t, body, rels,
		`<Override PartName="/word/header1.xml" ContentType="`+ooxmlWordCTBase+`header+xml"/>`+
			`<Override PartName="/word/footnotes.xml" ContentType="`+ooxmlWordCTBase+`footnotes+xml"/>`+
			`<Override PartName="/word/comments.xml" ContentType="`+ooxmlWordCTBase+`comments+xml"/>`)
	data = append([]byte(nil), data...)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var extra []ingEntry
	for _, f := range zr.File {
		rc, _ := f.Open()
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(rc)
		_ = rc.Close()
		extra = append(extra, ingEntry{f.Name, b.String()})
	}
	for i := range extra {
		switch extra[i].name {
		case "word/header1.xml":
			extra[i].body = `<hdr xmlns="` + testWordNS + `"><p><r><t>Header only</t></r></p></hdr>`
		case "word/footnotes.xml":
			extra[i].body = `<footnotes xmlns="` + testWordNS + `" xmlns:w="` + testWordNS + `"><footnote w:id="7"><p><r><t>Footnote separate</t></r></p></footnote></footnotes>`
		case "word/comments.xml":
			extra[i].body = `<comments xmlns="` + testWordNS + `" xmlns:w="` + testWordNS + `"><comment w:id="3"><p><r><t>Reviewer note</t></r></p></comment></comments>`
		}
	}
	extra = append(extra,
		ingEntry{"word/header1.xml", `<hdr xmlns="` + testWordNS + `"><p><r><t>Header only</t></r></p></hdr>`},
		ingEntry{"word/footnotes.xml", `<footnotes xmlns="` + testWordNS + `" xmlns:w="` + testWordNS + `"><footnote w:id="7"><p><r><t>Footnote separate</t></r></p></footnote></footnotes>`},
		ingEntry{"word/comments.xml", `<comments xmlns="` + testWordNS + `" xmlns:w="` + testWordNS + `"><comment w:id="3"><p><r><t>Reviewer note</t></r></p></comment></comments>`},
	)
	data = ooxmlTestZip(t, extra...)
	res, err := IngestDOCX(bytes.NewReader(data), int64(len(data)), DefaultIngestLimits())
	if err != nil || !res.Complete || res.ParserVersion != IngestOOXMLTextParserVersion || res.Format != IngestFormatDOCX {
		t.Fatalf("DOCX result complete=%v version=%q format=%q err=%v", res.Complete, res.ParserVersion, res.Format, err)
	}
	if !VerifySpan(res, "word/document.xml", "body/p[1]", "North Star\t☀\nPower") {
		t.Fatalf("body paragraph not preserved exactly: %+v", res.Blocks)
	}
	if !VerifySpan(res, "word/document.xml", "body/table[1]/row[1]/cell[1]/p[2]", "cell") {
		t.Fatalf("table cell paragraph reference not stable: %+v", res.Blocks)
	}
	if !VerifySpan(res, "word/footnotes.xml", "body/footnote[id=7]/p[1]", "Footnote separate") || !VerifySpan(res, "word/comments.xml", "body/comment[id=3]/p[1]", "Reviewer note") {
		t.Fatalf("annotation stories were not kept separate: %+v", res.Blocks)
	}
	if len(res.Sheets) != 4 || !strings.Contains(strings.Join(res.Quality, ","), QualityTextOnly) || !strings.Contains(strings.Join(res.Quality, ","), QualityLayoutNotReconstructed) {
		t.Fatalf("story/limitation metadata = %+v %+v", res.Sheets, res.Quality)
	}
}

func TestOOXMLImageOnlyDOCXRetainsEmptyBlockAndReportsNoExtractableText(t *testing.T) {
	t.Parallel()
	data := testDOCX(t, `<p><r><drawing><inline/></drawing></r></p>`, "", "")
	result, err := IngestDOCX(bytes.NewReader(data), int64(len(data)), DefaultIngestLimits())
	if err != nil || !result.Complete || len(result.Blocks) != 1 || result.Blocks[0].Value != "" {
		t.Fatalf("image-only paragraph structure: complete=%v blocks=%d err=%v", result.Complete, len(result.Blocks), err)
	}
	flags := strings.Join(result.Quality, ",")
	if !strings.Contains(flags, QualityNoExtractableText) || !strings.Contains(flags, QualityImagesNotExtracted) {
		t.Fatalf("image-only quality flags: %v", result.Quality)
	}
}

func TestOOXMLExternalTextRelationshipsFailClosedButExternalHyperlinksAreFlagged(t *testing.T) {
	t.Parallel()
	docx := testDOCX(t, `<p><r><t>visible text</t></r></p>`, `<Relationship Id="external-header" Type="`+ooxmlWordRelBase+`header" Target="https://example.invalid/header.xml" TargetMode="External"/>`, "")
	result, err := IngestDOCX(bytes.NewReader(docx), int64(len(docx)), DefaultIngestLimits())
	if !errors.Is(err, ErrIngestUnsupported) || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("external Word text relationship did not fail closed: complete=%v blocks=%d err=%v", result.Complete, len(result.Blocks), err)
	}
	hyperlink := testDOCX(t, `<p><r><t>visible hyperlink text</t></r></p>`, `<Relationship Id="link" Type="`+ooxmlWordRelBase+`hyperlink" Target="https://example.invalid/" TargetMode="External"/>`, "")
	result, err = IngestDOCX(bytes.NewReader(hyperlink), int64(len(hyperlink)), DefaultIngestLimits())
	if err != nil || !result.Complete || !strings.Contains(strings.Join(result.Quality, ","), QualityExternalLinksNotFetch) {
		t.Fatalf("ordinary external hyperlink was not retained as a flag: complete=%v quality=%v err=%v", result.Complete, result.Quality, err)
	}
	pres := `<presentation xmlns="` + testPptNS + `" xmlns:r="` + testRelNS + `"><sldIdLst><sldId id="1" r:id="slide"/></sldIdLst></presentation>`
	rels := `<Relationship Id="slide" Type="` + ooxmlOfficeRelNS + `/slide" Target="slides/slide7.xml"/>`
	slide := `<sld xmlns="` + testPptNS + `" xmlns:a="` + testDrawNS + `"><cSld><spTree><sp><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>visible text</a:t></a:r></a:p></txBody></sp></spTree></cSld></sld>`
	externalNotes := `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="notes" Type="` + ooxmlOfficeRelNS + `/notesSlide" Target="https://example.invalid/notes.xml" TargetMode="External"/></Relationships>`
	pptx := testPPTX(t, pres, rels, ingEntry{"ppt/slides/slide7.xml", slide}, ingEntry{"ppt/slides/_rels/slide7.xml.rels", externalNotes})
	presentation, err := IngestPPTX(bytes.NewReader(pptx), int64(len(pptx)), DefaultIngestLimits())
	if !errors.Is(err, ErrIngestUnsupported) || presentation.Complete || len(presentation.Blocks) != 0 {
		t.Fatalf("external PPTX notes relationship did not fail closed: complete=%v blocks=%d err=%v", presentation.Complete, len(presentation.Blocks), err)
	}
}

func TestIngestPPTXUsesPresentationOrderAndCapturesHiddenAndNotes(t *testing.T) {
	t.Parallel()
	pres := `<presentation xmlns="` + testPptNS + `" xmlns:r="` + testRelNS + `"><sldIdLst><sldId id="300" r:id="rIdFirst"/><sldId id="301" r:id="rIdHidden"/></sldIdLst></presentation>`
	rels := `<Relationship Id="rIdHidden" Type="` + ooxmlOfficeRelNS + `/slide" Target="slides/slide2.xml"/><Relationship Id="rIdFirst" Type="` + ooxmlOfficeRelNS + `/slide" Target="slides/slide7.xml"/>`
	slide7 := `<sld xmlns="` + testPptNS + `" xmlns:a="` + testDrawNS + `" show="1"><cSld><spTree><sp><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>first in presentation order</a:t></a:r></a:p></txBody></sp><graphicFrame><graphic><graphicData><a:tbl><a:tr><a:tc><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>table text</a:t></a:r></a:p></txBody></a:tc></a:tr></a:tbl></graphicData></graphic></graphicFrame></spTree></cSld></sld>`
	slide2 := `<sld xmlns="` + testPptNS + `" xmlns:a="` + testDrawNS + `" show="0"><cSld><spTree><sp><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>hidden second</a:t></a:r></a:p></txBody></sp></spTree></cSld></sld>`
	slideRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="notes" Type="` + ooxmlOfficeRelNS + `/notesSlide" Target="../notesSlides/notesSlide5.xml"/></Relationships>`
	notes := `<notes xmlns="` + testPptNS + `" xmlns:a="` + testDrawNS + `"><cSld><spTree><sp><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>speaker notes</a:t></a:r></a:p></txBody></sp></spTree></cSld></notes>`
	data := testPPTX(t, pres, rels,
		ingEntry{"ppt/slides/slide7.xml", slide7}, ingEntry{"ppt/slides/slide2.xml", slide2},
		ingEntry{"ppt/slides/_rels/slide7.xml.rels", slideRels}, ingEntry{"ppt/notesSlides/notesSlide5.xml", notes})
	res, err := IngestPPTX(bytes.NewReader(data), int64(len(data)), DefaultIngestLimits())
	if err != nil || !res.Complete || res.Format != IngestFormatPPTX || res.ParserVersion != IngestOOXMLTextParserVersion {
		t.Fatalf("PPTX result complete=%v version=%q format=%q err=%v", res.Complete, res.ParserVersion, res.Format, err)
	}
	if !VerifySpan(res, "slide:1", "ppt/slides/slide7.xml#shape[1]/p[1]", "first in presentation order") || !VerifySpan(res, "slide:1", "ppt/slides/slide7.xml#shape[2]/table/row[1]/cell[1]/p[1]", "table text") {
		t.Fatalf("PPTX slide order or text references differ: %+v", res.Blocks)
	}
	if !VerifySpan(res, "slide:1:notes", "ppt/notesSlides/notesSlide5.xml#shape[1]/p[1]", "speaker notes") || !VerifySpan(res, "slide:2", "ppt/slides/slide2.xml#shape[1]/p[1]", "hidden second") {
		t.Fatalf("notes or hidden slide text missing: %+v", res.Blocks)
	}
	if len(res.Sheets) != 3 || res.Sheets[2].State != "hidden" || !strings.Contains(strings.Join(res.Blocks[3].Quality, ","), QualityHiddenSlide) {
		t.Fatalf("hidden slide identity is not exposed: %+v %+v", res.Sheets, res.Blocks)
	}
}

func TestOOXMLParserRejectsAmbiguousOrUnsupportedPackagesWithoutPartialBlocks(t *testing.T) {
	t.Parallel()
	base := testDOCX(t, `<p><r><t>before</t></r></p><p><r><t>after</t></r></p>`, "", "")
	mutate := func(name, value string) []byte {
		zr, err := zip.NewReader(bytes.NewReader(base), int64(len(base)))
		if err != nil {
			t.Fatal(err)
		}
		entries := []ingEntry{}
		for _, f := range zr.File {
			rc, _ := f.Open()
			b := new(bytes.Buffer)
			_, _ = b.ReadFrom(rc)
			_ = rc.Close()
			content := b.String()
			if f.Name == name {
				content = value
			}
			entries = append(entries, ingEntry{f.Name, content})
		}
		return ooxmlTestZip(t, entries...)
	}
	cases := []struct {
		name string
		data []byte
		err  error
	}{
		{"tracked insertion", mutate("word/document.xml", `<document xmlns="`+testWordNS+`"><body><p><r><t>before</t></r></p><ins><p/></ins></body></document>`), ErrIngestUnsupported},
		{"cross-paragraph field", mutate("word/document.xml", `<document xmlns="`+testWordNS+`"><body><p><r><fldChar w:fldCharType="begin" xmlns:w="`+testWordNS+`"/></r></p><p><r><fldChar w:fldCharType="separate" xmlns:w="`+testWordNS+`"/><t>cached</t><fldChar w:fldCharType="end" xmlns:w="`+testWordNS+`"/></r></p></body></document>`), ErrIngestUnsupported},
		{"altChunk", mutate("word/document.xml", `<document xmlns="`+testWordNS+`"><body><altChunk/></body></document>`), ErrIngestUnsupported},
		{"alternate content", mutate("word/document.xml", `<document xmlns="`+testWordNS+`" xmlns:mc="urn:spoof"><body><mc:AlternateContent/></body></document>`), ErrIngestUnsupported},
		{"namespace spoof", mutate("word/document.xml", `<document xmlns="urn:spoof"><body><p><r><t>spoofed</t></r></p></body></document>`), ErrIngestCorrupt},
		{"duplicate external relationship id", mutate("word/_rels/document.xml.rels", `<Relationships xmlns="`+ooxmlRelationshipsNS+`"><Relationship Id="x" Type="`+ooxmlWordRelBase+`hyperlink" Target="https://example.invalid" TargetMode="External"/><Relationship Id="x" Type="`+ooxmlWordRelBase+`hyperlink" Target="https://example.invalid" TargetMode="External"/></Relationships>`), ErrIngestCorrupt},
		{"unsafe relationship target", mutate("word/_rels/document.xml.rels", `<Relationships xmlns="`+ooxmlRelationshipsNS+`"><Relationship Id="x" Type="`+ooxmlWordRelBase+`header" Target="https://example.invalid/a.xml"/></Relationships>`), ErrIngestCorrupt},
		{"macro content type", mutate("[Content_Types].xml", `<Types xmlns="`+ooxmlContentTypesNS+`"><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>`), ErrIngestUnsupported},
		{"encrypted package entry", ooxmlMarkEncrypted(base), ErrIngestEncrypted},
		{"encrypted OLE wrapper", ingOLE("EncryptedPackage"), ErrIngestEncrypted},
		{"corrupt XML CRC", ooxmlCorruptCRC(base, "word/document.xml"), ErrIngestCorrupt},
		{"truncated XML tail", mutate("word/document.xml", `<document xmlns="`+testWordNS+`"><body><p><r><t>tail`), ErrIngestCorrupt},
	}
	for _, tc := range cases {
		res, err := IngestDOCX(bytes.NewReader(tc.data), int64(len(tc.data)), DefaultIngestLimits())
		if !errors.Is(err, tc.err) || res.Complete || len(res.Blocks) != 0 {
			t.Errorf("%s: complete=%v blocks=%d err=%v", tc.name, res.Complete, len(res.Blocks), err)
		}
	}
	macroPart := append([]ingEntry{}, func() []ingEntry {
		zr, err := zip.NewReader(bytes.NewReader(base), int64(len(base)))
		if err != nil {
			t.Fatal(err)
		}
		entries := []ingEntry{}
		for _, f := range zr.File {
			rc, _ := f.Open()
			b := new(bytes.Buffer)
			_, _ = b.ReadFrom(rc)
			_ = rc.Close()
			entries = append(entries, ingEntry{f.Name, b.String()})
		}
		return entries
	}()...)
	macroPart = append(macroPart, ingEntry{"word/vbaProject.bin", "not code"})
	macroArchive := ooxmlTestZip(t, macroPart...)
	if res, err := IngestDOCX(bytes.NewReader(macroArchive), int64(len(macroArchive)), DefaultIngestLimits()); !errors.Is(err, ErrIngestUnsupported) || res.Complete || len(res.Blocks) != 0 {
		t.Fatalf("macro part was accepted or returned partial text: %+v err=%v", res, err)
	}
	symlink := ooxmlAddSymlink(t, base)
	if res, err := IngestDOCX(bytes.NewReader(symlink), int64(len(symlink)), DefaultIngestLimits()); !errors.Is(err, ErrIngestUnsupported) || res.Complete || len(res.Blocks) != 0 {
		t.Fatalf("symlink package entry was accepted: %+v err=%v", res, err)
	}
	duplicatePath := append([]ingEntry{}, func() []ingEntry {
		zr, err := zip.NewReader(bytes.NewReader(base), int64(len(base)))
		if err != nil {
			t.Fatal(err)
		}
		entries := []ingEntry{}
		for _, f := range zr.File {
			rc, _ := f.Open()
			b := new(bytes.Buffer)
			_, _ = b.ReadFrom(rc)
			_ = rc.Close()
			entries = append(entries, ingEntry{f.Name, b.String()})
		}
		return entries
	}()...)
	duplicatePath = append(duplicatePath, ingEntry{"WORD/document.xml", `<document/>`})
	duplicateArchive := ooxmlTestZip(t, duplicatePath...)
	if res, err := IngestDOCX(bytes.NewReader(duplicateArchive), int64(len(duplicateArchive)), DefaultIngestLimits()); !errors.Is(err, ErrIngestCorrupt) || res.Complete || len(res.Blocks) != 0 {
		t.Fatalf("case-ambiguous package entry was accepted: %+v err=%v", res, err)
	}
	limits := DefaultIngestLimits()
	limits.MaxCells = 1
	res, err := IngestDOCX(bytes.NewReader(base), int64(len(base)), limits)
	var limitErr *IngestLimitError
	if !errors.As(err, &limitErr) || limitErr.Limit != "MaxCells" || res.Complete || len(res.Blocks) != 0 {
		t.Fatalf("paragraph count limit returned partial blocks: %+v err=%v", res, err)
	}
	tooSmall := DefaultIngestLimits()
	tooSmall.MaxFileBytes = int64(len(base) - 1)
	if result, parseErr := IngestDOCX(bytes.NewReader(base), int64(len(base)), tooSmall); !errors.Is(parseErr, ErrIngestTooLarge) || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("file size limit returned partial blocks: complete=%v blocks=%d err=%v", result.Complete, len(result.Blocks), parseErr)
	}
	for _, tc := range []struct {
		name   string
		limits IngestLimits
		want   string
	}{
		{"entry bytes", IngestLimits{MaxEntryBytes: 20}, "MaxEntryBytes"},
		{"decompressed bytes", IngestLimits{MaxDecompressedBytes: 100}, "MaxDecompressedBytes"},
		{"ZIP entries", IngestLimits{MaxZipEntries: 2}, "MaxZipEntries"},
		{"XML depth", IngestLimits{MaxXMLDepth: 3}, "MaxXMLDepth"},
		{"XML tokens", IngestLimits{MaxXMLTokens: 5}, "MaxXMLTokens"},
		{"field bytes", IngestLimits{MaxFieldBytes: 3}, "MaxFieldBytes"},
		{"extracted bytes", IngestLimits{MaxExtractedBytes: 4}, "MaxExtractedBytes"},
	} {
		result, parseErr := IngestDOCX(bytes.NewReader(base), int64(len(base)), tc.limits)
		var got *IngestLimitError
		if !errors.As(parseErr, &got) || got.Limit != tc.want || result.Complete || len(result.Blocks) != 0 {
			t.Errorf("%s: complete=%v blocks=%d err=%v, want %s", tc.name, result.Complete, len(result.Blocks), parseErr, tc.want)
		}
	}
	withHeader := testDOCX(t,
		`<p><r><t>body</t></r></p>`,
		`<Relationship Id="h" Type="`+ooxmlWordRelBase+`header" Target="header1.xml"/>`,
		`<Override PartName="/word/header1.xml" ContentType="`+ooxmlWordCTBase+`header+xml"/>`,
	)
	withHeader = ooxmlAppendEntry(t, withHeader, ingEntry{"word/header1.xml", `<hdr xmlns="` + testWordNS + `"><p><r><t>header</t></r></p></hdr>`})
	maxStories := DefaultIngestLimits()
	maxStories.MaxSheets = 1
	if result, parseErr := IngestDOCX(bytes.NewReader(withHeader), int64(len(withHeader)), maxStories); !errors.As(parseErr, &limitErr) || limitErr.Limit != "MaxSheets" || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("story limit returned partial blocks: complete=%v blocks=%d err=%v", result.Complete, len(result.Blocks), parseErr)
	}
	largeText := strings.Repeat("x", 1<<20)
	compressed := testDOCX(t, `<p><r><t>`+largeText+`</t></r></p>`, "", "")
	ratioLimit := DefaultIngestLimits()
	ratioLimit.MaxCompressionRatio = 2
	if result, parseErr := IngestDOCX(bytes.NewReader(compressed), int64(len(compressed)), ratioLimit); !errors.As(parseErr, &limitErr) || limitErr.Limit != "MaxCompressionRatio" || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("compression ratio limit returned partial blocks: complete=%v blocks=%d err=%v", result.Complete, len(result.Blocks), parseErr)
	}
}

func TestOOXMLWordFieldKeepsOnlyCachedTextAndMarksItUnevaluated(t *testing.T) {
	t.Parallel()
	data := testDOCX(t, `<p><r><fldChar w:fldCharType="begin" xmlns:w="`+testWordNS+`"/><instrText>DATE</instrText><fldChar w:fldCharType="separate" xmlns:w="`+testWordNS+`"/><t>cached date</t><fldChar w:fldCharType="end" xmlns:w="`+testWordNS+`"/></r></p>`, "", "")
	result, err := IngestDOCX(bytes.NewReader(data), int64(len(data)), DefaultIngestLimits())
	if err != nil || !result.Complete || len(result.Blocks) != 1 || result.Blocks[0].Value != "cached date" || !strings.Contains(strings.Join(result.Blocks[0].Quality, ","), "field_cached_text_unevaluated") || !strings.Contains(strings.Join(result.Quality, ","), QualityFieldsUnevaluated) {
		t.Fatalf("cached Word field handling: complete=%v blocks=%d err=%v", result.Complete, len(result.Blocks), err)
	}
}

func TestOOXMLParserIdentityAndHistoricalStatusLimits(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"a.docx", "b.PPTX"} {
		parser, encoded, err := appMCPFileParserAndLimits(file, DefaultIngestLimits())
		if err != nil || parser != IngestOOXMLTextParserVersion {
			t.Fatalf("%s parser identity=%q err=%v", file, parser, err)
		}
		if _, err := appMCPDecodeFileProcessingLimits(parser, string(encoded)); err != nil {
			t.Fatalf("OOXML limits decode: %v", err)
		}
	}
	oldParser, oldLimits, err := appMCPFileParserAndLimits("legacy.csv", DefaultIngestLimits())
	if err != nil || oldParser != IngestParserVersion {
		t.Fatalf("historical parser identity: %q %v", oldParser, err)
	}
	if _, err := appMCPDecodeFileProcessingLimits(oldParser, string(oldLimits)); err != nil {
		t.Fatalf("historical parser status no longer decodes: %v", err)
	}
}

func TestOOXMLNativeFileHandlerIngestVerifyReuseAndStatus(t *testing.T) {
	app, pair := appMCPFileRuntimeFixture(t)
	base := testDOCX(t, `<p><r><t>Exact source text</t></r></p>`, "", "")
	writeTestFile(t, app.Dir, "uploads/private/source.docx", string(base))
	if _, err := app.DB.Exec(`UPDATE notes SET file_path=? WHERE id=1`, "uploads/private/source.docx"); err != nil {
		t.Fatal(err)
	}
	generation := snapshotAppMCPGeneration(app)
	input := map[string]any{"file_ref": "uploads/private/source.docx", "record_id": "1"}
	first, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "ingest_file", input)
	if err != nil {
		t.Fatalf("native DOCX ingest: %v", err)
	}
	data, ok := first.Data.(map[string]any)
	if !ok || data["complete"] != true {
		t.Fatalf("native DOCX projection: %#v", first.Data)
	}
	blocks, ok := data["blocks"].([]any)
	if !ok || len(blocks) != 1 {
		t.Fatalf("native DOCX blocks: %#v", data["blocks"])
	}
	block, ok := blocks[0].(map[string]any)
	if !ok || block["sheet"] != "word/document.xml" || block["ref"] != "body/p[1]" || block["value"] != "Exact source text" {
		t.Fatalf("native DOCX source block: %#v", blocks[0])
	}
	second, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "ingest_file", input)
	if err != nil || first.ProcessingID != second.ProcessingID {
		t.Fatalf("identical source did not reuse immutable snapshot: ids=%q,%q err=%v", first.ProcessingID, second.ProcessingID, err)
	}
	verifyInput := map[string]any{"file_ref": "uploads/private/source.docx", "record_id": "1", "processing_id": first.ProcessingID, "sheet": "word/document.xml", "ref": "body/p[1]", "expected": "Exact source text"}
	verified, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "verify_file", verifyInput)
	if err != nil || verified.Data.(map[string]any)["valid"] != true {
		t.Fatalf("native DOCX verify: %#v %v", verified, err)
	}
	var userID int64
	if err := app.DB.QueryRow(`SELECT user_id FROM _benmore_mcp_grants WHERE id=?`, pair.GrantID).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	grant, err := readAppMCPAccessGrant(context.Background(), app, func() string { h, _ := appMCPCredentialHash(pair.AccessToken, "access"); return h }(), grantFixtureResource, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, err := appMCPReadFileProcessingStatus(context.Background(), app, first.ProcessingID, userID, grant.UserCreated, grant.Tenant, "notes", "1", "uploads/private/source.docx")
	if err != nil || status["parser_version"] != IngestOOXMLTextParserVersion {
		t.Fatalf("native status: %#v err=%v", status, err)
	}
	limits, ok := status["limits"].(map[string]any)
	if !ok || limits["MaxFileBytes"] != json.Number("26214400") || limits["MaxXMLTokens"] != json.Number("10000000") {
		t.Fatalf("status limits projection: %#v", status["limits"])
	}
	if encoded, err := json.Marshal(status); err != nil || !strings.Contains(string(encoded), "doc-ooxml-text/1") {
		t.Fatalf("bounded status encoding: %s err=%v", encoded, err)
	}
	pptx := testPPTX(t,
		`<presentation xmlns="`+testPptNS+`" xmlns:r="`+testRelNS+`"><sldIdLst><sldId id="256" r:id="slide"/></sldIdLst></presentation>`,
		`<Relationship Id="slide" Type="`+ooxmlOfficeRelNS+`/slide" Target="slides/slide7.xml"/>`,
		ingEntry{"ppt/slides/slide7.xml", `<sld xmlns="` + testPptNS + `" xmlns:a="` + testDrawNS + `"><cSld><spTree><sp><txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>Native presentation text</a:t></a:r></a:p></txBody></sp></spTree></cSld></sld>`},
	)
	writeTestFile(t, app.Dir, "uploads/private/source.pptx", string(pptx))
	if _, err := app.DB.Exec(`UPDATE notes SET file_path=? WHERE id=1`, "uploads/private/source.pptx"); err != nil {
		t.Fatal(err)
	}
	pptxInput := map[string]any{"file_ref": "uploads/private/source.pptx", "record_id": "1"}
	pptxResult, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "ingest_file", pptxInput)
	if err != nil {
		t.Fatalf("native PPTX ingest: %v", err)
	}
	pptxData, ok := pptxResult.Data.(map[string]any)
	if !ok || pptxData["complete"] != true {
		t.Fatalf("native PPTX result: %#v", pptxResult.Data)
	}
	pptxBlocks, ok := pptxData["blocks"].([]any)
	if !ok || len(pptxBlocks) != 1 {
		t.Fatalf("native PPTX blocks: %#v", pptxData["blocks"])
	}
	pptxBlock, ok := pptxBlocks[0].(map[string]any)
	if !ok || pptxBlock["sheet"] != "slide:1" || pptxBlock["value"] != "Native presentation text" {
		t.Fatalf("native PPTX block: %#v", pptxBlocks[0])
	}
	verified, err = runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "verify_file", map[string]any{"file_ref": "uploads/private/source.pptx", "record_id": "1", "processing_id": pptxResult.ProcessingID, "sheet": "slide:1", "ref": "ppt/slides/slide7.xml#shape[1]/p[1]", "expected": "Native presentation text"})
	if err != nil || verified.Data.(map[string]any)["valid"] != true {
		t.Fatalf("native PPTX verify: %#v %v", verified, err)
	}
}

func TestOOXMLApprovedLocalOfficeDocumentsNativeHandler(t *testing.T) {
	paths := []string{}
	paths = append(paths, filepath.SplitList(os.Getenv("BENMORE_OOXML_FIXTURE_DOCX_PATHS"))...)
	if pptx := os.Getenv("BENMORE_OOXML_FIXTURE_PPTX_PATH"); pptx != "" {
		paths = append(paths, pptx)
	}
	if len(paths) == 0 {
		t.Skip("approved local Office fixtures were not configured")
	}
	for index, sourcePath := range paths {
		ext := strings.ToLower(filepath.Ext(sourcePath))
		if ext != ".docx" && ext != ".pptx" {
			t.Fatalf("approved fixture %d has unsupported extension", index)
		}
		original, err := os.ReadFile(sourcePath)
		if err != nil || len(original) == 0 {
			t.Fatalf("approved fixture %d could not be read", index)
		}
		app, pair := appMCPFileRuntimeFixture(t)
		logical := "uploads/private/approved" + ext
		writeTestFile(t, app.Dir, logical, string(original))
		if _, err := app.DB.Exec(`UPDATE notes SET file_path=? WHERE id=1`, logical); err != nil {
			t.Fatalf("approved fixture %d could not be attached", index)
		}
		generation := snapshotAppMCPGeneration(app)
		input := map[string]any{"file_ref": logical, "record_id": "1", "per_page": json.Number("3")}
		ingested, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "ingest_file", input)
		if err != nil {
			var resultErr *appMCPResultError
			code := "unknown"
			if errors.As(err, &resultErr) {
				code = resultErr.Code
			}
			t.Fatalf("approved fixture %d native ingest failed (%s)", index, code)
		}
		data, ok := ingested.Data.(map[string]any)
		if !ok || data["complete"] != true {
			t.Fatalf("approved fixture %d did not produce a complete text-only snapshot", index)
		}
		blocks, ok := data["blocks"].([]any)
		if !ok || len(blocks) == 0 {
			t.Fatalf("approved fixture %d produced no paged source blocks", index)
		}
		var selected map[string]any
		for _, value := range blocks {
			candidate, ok := value.(map[string]any)
			if ok && candidate["sheet"] != "" && candidate["ref"] != "" {
				selected = candidate
				break
			}
		}
		if selected == nil {
			t.Fatalf("approved fixture %d did not expose stable source coordinates", index)
		}
		verify := map[string]any{
			"file_ref": logical, "record_id": "1", "processing_id": ingested.ProcessingID,
			"sheet": selected["sheet"], "ref": selected["ref"], "expected": selected["value"],
		}
		verified, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "verify_file", verify)
		verifiedData, valid := map[string]any(nil), false
		if err == nil {
			verifiedData, valid = verified.Data.(map[string]any)
		}
		if !valid || verifiedData["valid"] != true {
			t.Fatalf("approved fixture %d exact-span verification failed", index)
		}
		hash, err := appMCPCredentialHash(pair.AccessToken, "access")
		if err != nil {
			t.Fatalf("approved fixture %d authority lookup failed", index)
		}
		grant, err := readAppMCPAccessGrant(context.Background(), app, hash, grantFixtureResource, time.Now())
		if err != nil {
			t.Fatalf("approved fixture %d grant lookup failed", index)
		}
		status, err := appMCPReadFileProcessingStatus(context.Background(), app, ingested.ProcessingID, grant.UserID, grant.UserCreated, grant.Tenant, "notes", "1", logical)
		if err != nil || status["parser_version"] != IngestOOXMLTextParserVersion || status["complete"] != true {
			t.Fatalf("approved fixture %d status did not preserve parser provenance", index)
		}
		// The immutable snapshot must continue to verify its original evidence even
		// after the bytes at the authorized path have changed.
		writeTestFile(t, app.Dir, logical, "changed-after-capture")
		verified, err = runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "verify_file", verify)
		verifiedData, valid = map[string]any(nil), false
		if err == nil {
			verifiedData, valid = verified.Data.(map[string]any)
		}
		if !valid || verifiedData["valid"] != true {
			t.Fatalf("approved fixture %d historical snapshot changed with source bytes", index)
		}
		if _, err := app.DB.Exec(`UPDATE _benmore_mcp_grants SET revoked=1 WHERE id=?`, grant.ID); err != nil {
			t.Fatalf("approved fixture %d grant revocation failed", index)
		}
		if _, err := runAppMCPFileTool(context.Background(), app, generation, pair.AccessToken, grantFixtureResource, "verify_file", verify); err == nil {
			t.Fatalf("approved fixture %d retained access after grant revocation", index)
		}
	}
}

func TestOOXMLApprovedUnsupportedSalesProcessFailsClosed(t *testing.T) {
	path := os.Getenv("BENMORE_OOXML_NEGATIVE_DOCX_PATH")
	if path == "" {
		t.Skip("approved known-unsupported DOCX fixture was not configured")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		t.Fatal("approved known-unsupported DOCX fixture could not be read")
	}
	result, parseErr := IngestDOCX(bytes.NewReader(data), int64(len(data)), DefaultIngestLimits())
	if !errors.Is(parseErr, ErrIngestUnsupported) || result.Complete || len(result.Blocks) != 0 {
		t.Fatalf("known unsupported feature did not fail closed with the unsupported classification: complete=%v blocks=%d unsupported=%v corrupt=%v", result.Complete, len(result.Blocks), errors.Is(parseErr, ErrIngestUnsupported), errors.Is(parseErr, ErrIngestCorrupt))
	}
	app, pair := appMCPFileRuntimeFixture(t)
	logical := "uploads/private/approved-sales-process.docx"
	writeTestFile(t, app.Dir, logical, string(data))
	if _, err := app.DB.Exec(`UPDATE notes SET file_path=? WHERE id=1`, logical); err != nil {
		t.Fatal("could not attach known unsupported fixture")
	}
	_, handlerErr := runAppMCPFileTool(context.Background(), app, snapshotAppMCPGeneration(app), pair.AccessToken, grantFixtureResource, "ingest_file", map[string]any{"file_ref": logical, "record_id": "1"})
	var failure *appMCPResultError
	if !errors.As(handlerErr, &failure) || failure.Code != "incomplete_result" {
		t.Fatal("native handler did not report the unsupported document as incomplete")
	}
	var completeSnapshots int
	if err := app.DB.QueryRow(`SELECT COUNT(*) FROM _benmore_mcp_file_processings WHERE parser_version=? AND complete=1`, IngestOOXMLTextParserVersion).Scan(&completeSnapshots); err != nil || completeSnapshots != 0 {
		t.Fatalf("unsupported document published a complete snapshot: count=%d", completeSnapshots)
	}
}

func TestOOXMLPPTXDispatchRejectsMIMEExtensionMismatch(t *testing.T) {
	t.Parallel()
	data := testPPTX(t, `<presentation xmlns="`+testPptNS+`"/>`, "")
	if _, err := appMCPParsePrivateUpload("uploads/private/file.docx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", data, DefaultIngestLimits()); !errors.Is(err, ErrIngestUnsupported) {
		t.Fatalf("MIME/extension mismatch accepted: %v", err)
	}
	if _, err := appMCPParsePrivateUpload("uploads/private/file.pptx", "application/zip", data, DefaultIngestLimits()); !errors.Is(err, ErrIngestUnsupported) {
		t.Fatalf("generic ZIP MIME was accepted: %v", err)
	}
}

func ExampleIngestOOXMLTextParserVersion() {
	fmt.Println(IngestOOXMLTextParserVersion)
	// Output: doc-ooxml-text/1
}

// prefixedDOCX is a DOCX whose parts use the w:/r:/wp:/a: prefixes Word writes.
func prefixedDOCX(t *testing.T, body, relationships string, extras ...ingEntry) []byte {
	t.Helper()
	ct := `<Types xmlns="` + ooxmlContentTypesNS + `"><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="` + ooxmlWordMainCT + `"/><Override PartName="/word/numbering.xml" ContentType="` + ooxmlWordCTBase + `numbering+xml"/></Types>`
	rootRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="rId1" Type="` + ooxmlOfficeDocumentRel + `" Target="word/document.xml"/></Relationships>`
	docRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `">` + relationships + `</Relationships>`
	document := `<w:document xmlns:w="` + testWordNS + `" xmlns:r="` + testRelNS + `" xmlns:wp="` + docxWordDrawingNS + `" xmlns:a="` + testDrawNS + `"><w:body>` + body + `</w:body></w:document>`
	entries := []ingEntry{
		{"[Content_Types].xml", ct}, {"_rels/.rels", rootRels},
		{"word/document.xml", document}, {"word/_rels/document.xml.rels", docRels},
	}
	return ooxmlTestZip(t, append(entries, extras...)...)
}

const docxTestNumbering = `<w:numbering xmlns:w="` + testWordNS + `">` +
	`<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/></w:lvl></w:abstractNum>` +
	`<w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/></w:lvl></w:abstractNum>` +
	`<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num><w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num></w:numbering>`

func docxTestPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const docxTestBody = `<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Chapter</w:t></w:r></w:p>` +
	`<w:p><w:r><w:rPr><w:b/><w:i w:val="0"/></w:rPr><w:t>Bold</w:t></w:r><w:r><w:rPr><w:u w:val="single"/></w:rPr><w:t xml:space="preserve"> under &lt;script&gt;alert(1)&lt;/script&gt;</w:t></w:r></w:p>` +
	`<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>first</w:t></w:r></w:p>` +
	`<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="2"/></w:numPr></w:pPr><w:r><w:t>dot</w:t></w:r></w:p>` +
	`<w:tbl><w:tr><w:tc><w:p><w:r><w:t>cell &amp; one</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>two</w:t></w:r></w:p></w:tc></w:tr></w:tbl>` +
	`<w:p><w:del><w:r><w:t>deleted</w:t></w:r></w:del><w:r><w:t>kept</w:t></w:r><w:r><w:br w:type="page"/></w:r></w:p>` +
	`<w:p><w:r><w:txbxContent><w:p><w:r><w:t>boxed</w:t></w:r></w:p></w:txbxContent></w:r></w:p>` +
	`<w:p><w:r><w:drawing><wp:inline><wp:extent cx="952500" cy="635000"/><a:graphic><a:graphicData><a:blip r:embed="rIdImg"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>` +
	`<w:p><w:r><w:drawing><a:blip r:embed="rIdExternal"/></w:drawing></w:r></w:p>`

func docxTestPackage(t *testing.T) []byte {
	t.Helper()
	rels := `<Relationship Id="rIdImg" Type="` + ooxmlWordRelBase + `image" Target="media/a.png"/>` +
		`<Relationship Id="rIdExternal" Type="` + ooxmlWordRelBase + `image" Target="http://example.test/x.png" TargetMode="External"/>` +
		`<Relationship Id="rIdNum" Type="` + ooxmlWordRelBase + `numbering" Target="numbering.xml"/>`
	return prefixedDOCX(t, docxTestBody, rels,
		ingEntry{"word/numbering.xml", docxTestNumbering},
		ingEntry{"word/media/a.png", string(docxTestPNG(t))})
}

func TestDOCXToHTMLKeepsStructureEscapesTextAndHoldsNoFetchableReference(t *testing.T) {
	got, err := docxToHTML(docxTestPackage(t), DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc := string(got)
	for _, want := range []string{
		"<h1>Chapter</h1>", "<b>Bold</b>", "<u> under &lt;script&gt;alert(1)&lt;/script&gt;</u>",
		"<ol><li", ">first</li></ol>", "<ul><li", ">dot</li></ul>",
		"<table><tr><td><p>cell &amp; one</p></td><td><p>two</p></td></tr></table>",
		"<p>kept</p>", `<div class="pb"></div>`, `<img alt="" src="data:image/png;base64,`, ` width="100">`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("HTML lacks %q:\n%s", want, doc)
		}
	}
	for _, banned := range []string{"<script", "deleted", "boxed", "http://", "https://", "<i>", "href", "<link", "<iframe"} {
		if strings.Contains(doc, banned) {
			t.Errorf("HTML holds %q:\n%s", banned, doc)
		}
	}
	if n := strings.Count(doc, "<img"); n != 1 {
		t.Errorf("expected only the embedded image, got %d img tags", n)
	}
	if _, err := docxToHTML([]byte("not a package"), DefaultIngestLimits()); !errors.Is(err, ErrIngestCorrupt) {
		t.Errorf("a non-package input: %v", err)
	}
}

func TestDOCXExportRoundTripKeepsTextAndOrder(t *testing.T) {
	pages := []string{"Invoice 7\nTotal < 10 & \"paid\"\n\nSecond block", "", "Page three \u00e9\u4e2d"}
	data, err := buildDOCX(pages)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := buildDOCX(pages)
	if !bytes.Equal(data, again) {
		t.Error("the same text must give the same DOCX bytes")
	}
	res, err := IngestDOCX(bytes.NewReader(data), int64(len(data)), DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, block := range res.Blocks {
		got = append(got, block.Value)
	}
	want := []string{"Invoice 7", "Total < 10 & \"paid\"", "", "Second block", "", "Page three \u00e9\u4e2d"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("round trip: got %q want %q", got, want)
	}
	if !strings.Contains(string(mustUnzip(t, data, "word/document.xml")), "<w:pageBreakBefore/>") {
		t.Error("a page break must precede each page after the first")
	}
	// The same bytes print through the converter's own reader.
	if _, err := docxToHTML(data, DefaultIngestLimits()); err != nil {
		t.Errorf("the exported DOCX is not readable by the converter: %v", err)
	}
	if _, _, err := brokerObjectMeta("uploads/private/__converted__/x.docx"); err != nil {
		t.Errorf("the presign broker refuses .docx: %v", err)
	}
	if ct, disposition := uploadContentMeta("docx", "", "x.docx"); !strings.HasPrefix(disposition, "attachment") || !strings.Contains(ct, "wordprocessingml.document") {
		t.Errorf("docx upload meta: %q %q", ct, disposition)
	}
}

func mustUnzip(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			b, _ := io.ReadAll(rc)
			return b
		}
	}
	t.Fatalf("no %s in the package", name)
	return nil
}

// A real headless Chrome (skipped when none is installed or it cannot print
// here): a document that tries every kind of fetch prints with no request
// beyond the document itself, and a converted DOCX is a PDF inspectPDF reads.
func TestDOCXConvertToPDFRendersInTheSandboxWithoutNetwork(t *testing.T) {
	chrome := pdfChromeLocator()
	if chrome == "" {
		t.Skip("no Chrome installed")
	}
	warmTestChrome(t, chrome)
	if !headlessPrintWorks(t, chrome) {
		t.Skip("headless Chrome cannot print in this environment")
	}
	var hits atomic.Int32
	canary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer canary.Close()
	var mu sync.Mutex
	var seen []string
	pdfSandboxObserve = func(r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host)
		mu.Unlock()
	}
	defer func() { pdfSandboxObserve = nil }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	hostile := fmt.Sprintf(`<!doctype html><html><body><h1>x</h1><img src="%[1]s/i"><link rel="stylesheet" href="%[1]s/c"><script>fetch(%[2]q)</script></body></html>`, canary.URL, canary.URL+"/f")
	if _, err := renderHTMLToPDF(ctx, []byte(hostile)); err != nil {
		t.Fatalf("hostile document: %v", err)
	}
	// Chrome's own background traffic (its services, never the document's) also
	// reaches the proxy and is refused there: the proxy allows no host.
	canaryHost := strings.TrimPrefix(canary.URL, "http://")
	mu.Lock()
	for _, r := range seen {
		if strings.HasSuffix(r, " "+canaryHost) {
			t.Errorf("the render asked the proxy for the document's own subresource %q", r)
		}
	}
	seen = nil
	mu.Unlock()
	if hits.Load() != 0 {
		t.Errorf("a loopback service was reached %d times", hits.Load())
	}

	doc, err := docxToHTML(docxTestPackage(t), DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderHTMLToPDF(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF")) {
		t.Fatalf("not a PDF: %.20q", pdf)
	}
	inspection, err := inspectPDF(pdf)
	if err != nil || inspection.PageCount < 2 {
		t.Fatalf("inspectPDF: %+v %v (the DOCX has a page break)", inspection, err)
	}
	mu.Lock()
	defer mu.Unlock()
	documentRequests := 0
	for _, r := range seen {
		switch {
		case r == "GET "+pdfOriginHost:
			documentRequests++
		case strings.Contains(r, "example.test"):
			t.Errorf("the converted document asked for its external image: %q", r)
		}
	}
	if documentRequests != 1 {
		t.Errorf("the proxy served the document %d times (%q)", documentRequests, seen)
	}
}

// The walker re-encodes each image, and a document built to multiply (page
// breaks, empty cells, a long run of tabs) fails a limit before anything prints.
func TestDOCXToHTMLReencodesImagesAndBoundsStructure(t *testing.T) {
	garbage := string(docxTestPNG(t)) + "TRAILING-GARBAGE<script>alert(1)</script>"
	rels := `<Relationship Id="rIdImg" Type="` + ooxmlWordRelBase + `image" Target="media/a.png"/>`
	body := `<w:p><w:r><w:drawing><a:blip r:embed="rIdImg"/></w:drawing></w:r></w:p>`
	got, err := docxToHTML(prefixedDOCX(t, body, rels, ingEntry{"word/media/a.png", garbage}), DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	_, b64, ok := strings.Cut(string(got), "data:image/png;base64,")
	if !ok {
		t.Fatalf("no image printed:\n%s", got)
	}
	b64, _, _ = strings.Cut(b64, `"`)
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || bytes.Contains(raw, []byte("TRAILING")) || !bytes.HasPrefix(raw, []byte("\x89PNG")) || len(raw) >= len(garbage)+64 {
		t.Fatalf("the image was not re-encoded: %v %q", err, raw)
	}
	if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}

	for name, body := range map[string]string{
		"page breaks":        strings.Repeat(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`, docxMaxPageBreaks+1),
		"page breaks before": strings.Repeat(`<w:p><w:pPr><w:pageBreakBefore/></w:pPr></w:p>`, docxMaxPageBreaks+1),
		"empty cells":        `<w:tbl><w:tr>` + strings.Repeat(`<w:tc/>`, 100_001) + `</w:tr></w:tbl>`,
		"tabs":               `<w:p><w:r>` + strings.Repeat(`<w:tab/>`, 100_001) + `</w:r></w:p>`,
	} {
		if _, err := docxToHTML(prefixedDOCX(t, body, ""), DefaultIngestLimits()); !errors.Is(err, ErrIngestLimit) {
			t.Errorf("%s: %v, want a limit error", name, err)
		}
	}
	// Run tags close when an element opens inside w:t, and a table nested in a
	// paragraph prints after the text before it.
	got, err = docxToHTML(prefixedDOCX(t, `<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>one<w:r><w:t>two</w:t></w:r></w:t></w:r></w:p>`+
		`<w:p><w:r><w:t>before</w:t></w:r><w:tbl><w:tr><w:tc><w:r><w:t>cell</w:t></w:r></w:tc></w:tr></w:tbl></w:p>`, ""), DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	if doc := string(got); strings.Count(doc, "<b>") != strings.Count(doc, "</b>") || strings.Index(doc, "before") > strings.Index(doc, "<table>") || strings.Contains(doc, "two") && !strings.Contains(doc, "</b>") {
		t.Errorf("unbalanced or reordered markup:\n%s", doc)
	}
}
