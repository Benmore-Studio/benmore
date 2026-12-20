//go:build !cli

package main

// What the Word reader of `run: convert_to_pdf` writes for a hostile document,
// and the packages it refuses.

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	xhtml "golang.org/x/net/html"
)

// What the HTML builder emits for a hostile document: only the tags and
// attributes it means to, whatever the document's styles, ids, sizes,
// relationships and text hold.
func TestDOCXToHTMLEmitsOnlyItsOwnElementsAndAttributes(t *testing.T) {
	evil := `"><script>alert(1)</script><img src=x onerror=alert(2)>`
	x := func(s string) string {
		var b bytes.Buffer
		_ = docxTestXMLEscape(&b, s)
		return b.String()
	}
	body := `<w:p><w:pPr><w:pStyle w:val="` + x("Heading1"+evil) + `"/></w:pPr><w:r><w:t>` + x("</style></title><script>alert(3)</script><iframe src=//evil.test></iframe><link rel=stylesheet href=//evil.test/x.css><meta http-equiv=refresh content=\"0;url=file:///etc/passwd\">") + `</w:t></w:r></w:p>` +
		`<w:p><w:pPr><w:pStyle w:val="` + x("Title "+evil) + `"/><w:numPr><w:ilvl w:val="` + x("1"+evil) + `"/><w:numId w:val="` + x(evil) + `"/></w:numPr></w:pPr><w:r><w:rPr><w:b w:val="` + x(evil) + `"/></w:rPr><w:t>x</w:t></w:r></w:p>` +
		`<w:p><w:r><w:drawing><wp:inline><wp:extent cx="` + x("9525"+evil) + `" cy="1"/><a:graphic><a:graphicData><a:blip r:embed="rIdImg"/><a:blip r:embed="rIdJS"/><a:blip r:embed="rIdExt"/><a:blip r:embed="rIdSVG"/><a:blip r:embed="rIdHTML"/><a:blip r:link="rIdExt"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>` +
		`<w:p><w:hyperlink r:id="rIdLink"><w:r><w:t>javascript:alert(4)</w:t></w:r></w:hyperlink><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>INCLUDEPICTURE "http://evil.test/a.png" HYPERLINK "javascript:alert(5)"</w:instrText><w:t>after</w:t></w:r></w:p>` +
		`<w:p><w:r><w:t><w:b>nested</w:b>` + x(`<svg onload=alert(6)>`) + `</w:t></w:r></w:p>` +
		`<w:tbl><w:tr><w:tc><w:p><w:r><w:object><w:t>obj</w:t></w:object></w:r></w:p></w:tc></w:tr></w:tbl>`
	rels := `<Relationship Id="rIdImg" Type="` + ooxmlWordRelBase + `image" Target="media/a.png"/>` +
		`<Relationship Id="rIdJS" Type="` + ooxmlWordRelBase + `image" Target="media/js.png"/>` +
		`<Relationship Id="rIdSVG" Type="` + ooxmlWordRelBase + `image" Target="media/x.svg"/>` +
		`<Relationship Id="rIdHTML" Type="` + ooxmlWordRelBase + `image" Target="media/x.html"/>` +
		`<Relationship Id="rIdExt" Type="` + ooxmlWordRelBase + `image" Target="http://evil.test/x.png" TargetMode="External"/>` +
		`<Relationship Id="rIdLink" Type="` + ooxmlWordRelBase + `hyperlink" Target="javascript:alert(7)" TargetMode="External"/>`
	// A PNG with trailing HTML after IEND, and non-image parts named as images.
	polyglot := string(docxTestPNG(t)) + `<script>alert(8)</script>`
	docx := prefixedDOCX(t, body, rels,
		ingEntry{"word/media/a.png", polyglot},
		ingEntry{"word/media/js.png", `<html><script>alert(9)</script></html>`},
		ingEntry{"word/media/x.svg", `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(10)"><image href="http://evil.test/"/></svg>`},
		ingEntry{"word/media/x.html", `<html><body onload="alert(11)"></body></html>`})
	out, err := docxToHTML(docx, DefaultIngestLimits())
	if err != nil {
		t.Fatalf("docxToHTML: %v", err)
	}
	allowedTags := map[string]bool{"html": true, "head": true, "meta": true, "title": true, "style": true, "body": true,
		"p": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true, "ul": true, "ol": true, "li": true,
		"table": true, "tr": true, "td": true, "b": true, "i": true, "u": true, "br": true, "img": true, "div": true}
	allowedAttrs := map[string]map[string]bool{
		"meta": {"charset": true}, "h1": {"class": true}, "li": {"style": true}, "div": {"class": true},
		"img": {"alt": true, "src": true, "width": true},
	}
	z := xhtml.NewTokenizer(bytes.NewReader(out))
	tags, images := 0, 0
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			break
		}
		if tt != xhtml.StartTagToken && tt != xhtml.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		tags++
		if !allowedTags[tok.Data] {
			t.Errorf("unexpected element <%s>", tok.Data)
		}
		for _, a := range tok.Attr {
			if !allowedAttrs[tok.Data][a.Key] {
				t.Errorf("unexpected attribute %s on <%s>: %q", a.Key, tok.Data, a.Val)
			}
			switch {
			case tok.Data == "img" && a.Key == "src":
				images++
				if !strings.HasPrefix(a.Val, "data:image/png;base64,") {
					t.Errorf("image source is not a PNG data URI: %.60q", a.Val)
				}
			case tok.Data == "li" && a.Key == "style":
				if strings.Trim(a.Val, "margin-left:0123456789em") != "" {
					t.Errorf("unexpected style %q", a.Val)
				}
			case tok.Data == "img" && a.Key == "width":
				if strings.Trim(a.Val, "0123456789") != "" {
					t.Errorf("unexpected width %q", a.Val)
				}
			}
		}
	}
	doc := string(out)
	head, rest, _ := strings.Cut(doc, "</style></head><body>")
	if head != `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Document</title><style>`+docxPrintCSS {
		t.Errorf("the document head is not the fixed head")
	}
	// Text the document held is allowed as escaped text only.
	for _, banned := range []string{"<script", "<iframe", "<link", "<svg", "<meta", "<style", "<base", "<object", "<embed", "<form", "<a "} {
		if strings.Contains(rest, banned) {
			t.Errorf("body holds %q as markup", banned)
		}
	}
	if strings.Contains(strings.ToLower(doc), "url(") || strings.Contains(doc, "@import") {
		t.Errorf("the document holds a CSS fetch")
	}
	if tags < 20 {
		t.Errorf("only %d elements were checked: the document did not print", tags)
	}
	if images != 1 {
		t.Errorf("expected exactly the one real PNG to be embedded, got %d", images)
	}
	if strings.Contains(doc, "alert(8)") {
		t.Errorf("bytes after the PNG's IEND reached the HTML")
	}
}

func docxTestXMLEscape(b *bytes.Buffer, s string) error {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	_, err := b.WriteString(r.Replace(s))
	return err
}

// Packages the Word reader must refuse, and that it does so with an error.
func TestDOCXToHTMLRefusesPackagesItMustNotRead(t *testing.T) {
	base := `<w:p><w:r><w:t>hello</w:t></w:r></w:p>`
	entity := `<?xml version="1.0"?><!DOCTYPE w:document [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY x SYSTEM "file:///etc/passwd">]>` +
		`<w:document xmlns:w="` + testWordNS + `"><w:body><w:p><w:r><w:t>&b;&x;</w:t></w:r></w:p></w:body></w:document>`
	ct := `<Types xmlns="` + ooxmlContentTypesNS + `"><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="` + ooxmlWordMainCT + `"/></Types>`
	macroCT := `<Types xmlns="` + ooxmlContentTypesNS + `"><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>`
	rootRels := `<Relationships xmlns="` + ooxmlRelationshipsNS + `"><Relationship Id="rId1" Type="` + ooxmlOfficeDocumentRel + `" Target="word/document.xml"/></Relationships>`
	doc := `<w:document xmlns:w="` + testWordNS + `"><w:body>` + base + `</w:body></w:document>`
	deep := `<w:document xmlns:w="` + testWordNS + `"><w:body>` + strings.Repeat(`<w:sdt>`, 80) + base + strings.Repeat(`</w:sdt>`, 80) + `</w:body></w:document>`
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, ingestUTF16LE("EncryptedPackage")...)
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"DTD with internal and external entities", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", entity}), ErrIngestUnsupported},
		{"macro-enabled content type", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", macroCT}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}), ErrIngestUnsupported},
		{"vbaProject part", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}, ingEntry{"word/vbaProject.bin", "x"}), ErrIngestUnsupported},
		{"embedded object", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}, ingEntry{"word/embeddings/oleObject1.bin", "x"}), ErrIngestUnsupported},
		{"ActiveX control", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}, ingEntry{"word/activeX/activeX1.xml", "<x/>"}), ErrIngestUnsupported},
		{"encrypted (OLE container)", ole, ErrIngestEncrypted},
		{"path traversal entry", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}, ingEntry{"../../etc/x", "x"}), ErrIngestCorrupt},
		{"backslash entry", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}, ingEntry{`word\x.xml`, "x"}), ErrIngestCorrupt},
		{"duplicate entry by letter case", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc}, ingEntry{"WORD/DOCUMENT.XML", doc}), ErrIngestCorrupt},
		{"main part outside word/", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", strings.ReplaceAll(ct, "/word/document.xml", "/docProps/document.xml")}, ingEntry{"_rels/.rels", strings.ReplaceAll(rootRels, "word/document.xml", "docProps/document.xml")}, ingEntry{"docProps/document.xml", doc}), ErrIngestUnsupported},
		{"80 levels of nesting", ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", deep}), ErrIngestLimit},
		{"not a zip", []byte("PK\x03\x04 nothing"), ErrIngestCorrupt},
	}
	for _, tc := range cases {
		out, err := docxToHTML(tc.data, DefaultIngestLimits())
		if !errors.Is(err, tc.want) || out != nil {
			t.Errorf("%s: got (%d bytes, %v), want %v and no output", tc.name, len(out), err, tc.want)
			continue
		}
		if code := conversionErrorCode(err); strings.ContainsAny(code, " /<:") {
			t.Errorf("%s: error code %q carries parser text", tc.name, code)
		}
	}
	// Too many entries, and a part that inflates past its declared size.
	many := make([]ingEntry, 0, 2100)
	many = append(many, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", doc})
	for i := 0; i < 2050; i++ {
		many = append(many, ingEntry{fmt.Sprintf("word/media/f%d.bin", i), ""})
	}
	if _, err := docxToHTML(ooxmlTestZip(t, many...), DefaultIngestLimits()); !errors.Is(err, ErrIngestLimit) {
		t.Errorf("2053 entries: %v", err)
	}
	big := `<w:document xmlns:w="` + testWordNS + `"><w:body><w:p><w:r><w:t>` + strings.Repeat("A", 3<<20) + `</w:t></w:r></w:p></w:body></w:document>`
	if _, err := docxToHTML(ooxmlTestZip(t, ingEntry{"[Content_Types].xml", ct}, ingEntry{"_rels/.rels", rootRels}, ingEntry{"word/document.xml", big}), DefaultIngestLimits()); !errors.Is(err, ErrIngestLimit) {
		t.Errorf("a 3 MiB part of one letter (ratio over 200): %v", err)
	}
}

// An image takes the size of its own drawing. One whose drawing gives no
// extent prints at its own pixel size, not at the width of the image before it.
func TestDOCXToHTMLImageWithoutAnExtentKeepsItsOwnSize(t *testing.T) {
	rels := `<Relationship Id="rIdImg" Type="` + ooxmlWordRelBase + `image" Target="media/a.png"/>`
	body := `<w:p><w:r><w:drawing><wp:inline><wp:extent cx="952500" cy="635000"/><a:graphic><a:graphicData><a:blip r:embed="rIdImg"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>` +
		`<w:p><w:r><w:drawing><wp:inline><a:graphic><a:graphicData><a:blip r:embed="rIdImg"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>` +
		`<w:p><w:r><w:drawing><wp:inline><wp:extent cx="1905000" cy="635000"/><a:graphic><a:graphicData><a:blip r:embed="rIdImg"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`
	out, err := docxToHTML(prefixedDOCX(t, body, rels, ingEntry{"word/media/a.png", string(docxTestPNG(t))}), DefaultIngestLimits())
	if err != nil {
		t.Fatal(err)
	}
	var widths []string
	for _, img := range strings.Split(string(out), "<img ")[1:] {
		tag, _, _ := strings.Cut(img, ">")
		_, width, _ := strings.Cut(tag, `" width="`)
		widths = append(widths, strings.TrimSuffix(width, `"`))
	}
	// The test image is 3 pixels wide.
	if fmt.Sprint(widths) != "[100 3 200]" {
		t.Errorf("image widths %v, want [100 3 200]: the image with no extent must print 3 pixels wide, its own size", widths)
	}
}
