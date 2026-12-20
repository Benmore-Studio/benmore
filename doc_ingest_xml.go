//go:build !cli

package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// asIngestErr wraps an arbitrary parser/IO error as ErrIngestCorrupt unless it
// already is one of the typed ingest errors.
func asIngestErr(err error) error {
	switch {
	case err == nil,
		errors.Is(err, ErrIngestLimit), errors.Is(err, ErrIngestTooLarge),
		errors.Is(err, ErrIngestEncrypted), errors.Is(err, ErrIngestCorrupt),
		errors.Is(err, ErrIngestUnsupported):
		return err
	}
	return fmt.Errorf("%w: %v", ErrIngestCorrupt, err)
}

// ingestXML wraps encoding/xml with depth, token-count and structure guards.
// encoding/xml never fetches or expands external entities and only knows the
// five predefined ones; any DOCTYPE/ENTITY directive is refused outright.
type ingestXML struct {
	d        *xml.Decoder
	lim      IngestLimits
	rootName string
	depth    int
	tokens   int
	roots    int
	part     *budgetReader // set when the part's package bounds one token
}

func newIngestXML(r io.Reader, lim IngestLimits, rootName string) *ingestXML {
	d := xml.NewDecoder(r)
	d.Strict = true
	x := &ingestXML{d: d, lim: lim, rootName: rootName}
	if part, ok := r.(*budgetReader); ok && part.maxToken > 0 {
		x.part = part
	}
	return x
}

// next returns the following token (CharData bytes are only valid until the
// next call) or io.EOF after a clean, complete document.
func (x *ingestXML) next() (xml.Token, error) {
	if x.part != nil {
		x.part.token, x.part.tokenBound = 0, true
	}
	x.tokens++
	if x.tokens > x.lim.MaxXMLTokens {
		return nil, ingestLimit("MaxXMLTokens", int64(x.lim.MaxXMLTokens), int64(x.tokens))
	}
	tok, err := x.d.Token()
	if err != nil {
		if err == io.EOF {
			if x.roots == 0 {
				return nil, fmt.Errorf("%w: XML part has no root element", ErrIngestCorrupt)
			}
			return nil, io.EOF
		}
		return nil, asIngestErr(err)
	}
	switch t := tok.(type) {
	case xml.StartElement:
		x.depth++
		if x.depth > x.lim.MaxXMLDepth {
			return nil, ingestLimit("MaxXMLDepth", int64(x.lim.MaxXMLDepth), int64(x.depth))
		}
		if x.depth == 1 {
			x.roots++
			if x.roots > 1 {
				return nil, fmt.Errorf("%w: XML part has several root elements", ErrIngestCorrupt)
			}
			if x.rootName != "" && t.Name.Local != x.rootName {
				return nil, fmt.Errorf("%w: expected <%s> root, found <%s>", ErrIngestCorrupt, x.rootName, t.Name.Local)
			}
		}
	case xml.EndElement:
		x.depth--
	case xml.Directive:
		return nil, fmt.Errorf("%w: XML DTD/entity declarations", ErrIngestUnsupported)
	case xml.CharData:
		if x.depth == 0 && len(bytes.TrimSpace(t)) > 0 {
			return nil, fmt.Errorf("%w: text outside the XML root", ErrIngestCorrupt)
		}
	}
	return tok, nil
}

// attr returns an un-prefixed attribute; attrNS one that carries a namespace
// (e.g. r:id).
func ingestAttr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

func ingestAttrNS(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name && a.Name.Space != "" && a.Name.Space != "xmlns" {
			return a.Value
		}
	}
	return ""
}

// budgetReader counts bytes actually inflated from a ZIP entry and fails (never
// reports EOF) once the per-entry or the package-wide budget is spent, so an
// archive whose headers lie about sizes cannot exhaust memory.
type budgetReader struct {
	r        io.Reader
	entry    int64
	maxEntry int64
	total    *int64
	maxTotal int64
	// A package that bounds one XML token (ingestPkg.maxTokenBytes): token
	// counts the bytes read since the XML reader last asked for a token, once
	// one has (tokenBound). encoding/xml holds a token whole, and reads at most
	// one 4 KiB buffer past it.
	maxToken   int64
	token      int64
	tokenBound bool
}

const ingestXMLReadAhead = 4096

func (b *budgetReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.entry += int64(n)
	*b.total += int64(n)
	if b.tokenBound {
		if b.token += int64(n); b.token > b.maxToken+ingestXMLReadAhead {
			return 0, ingestLimit("MaxXMLTokenBytes", b.maxToken, b.token)
		}
	}
	if b.entry > b.maxEntry {
		return 0, ingestLimit("MaxEntryBytes", b.maxEntry, b.entry)
	}
	if *b.total > b.maxTotal {
		return 0, ingestLimit("MaxDecompressedBytes", b.maxTotal, *b.total)
	}
	return n, err
}

// ingestPkg is a validated OOXML package: unique, safe, indexed entries.
type ingestPkg struct {
	files map[string]*zip.File // key: ingestKey(name)
	lim   IngestLimits
	total int64 // bytes inflated so far across all parts
	// The structural guards (ingestMaxXMLTokenBytes, ingestMaxPackageRecords):
	// the size of one XML token, and how many relationship, content-type or
	// format records one part may hold (their text is bounded with them,
	// ingestPkgRecordBytes). newIngestPkg sets them; the print conversion
	// (docxToHTML) lowers them.
	maxTokenBytes int64
	maxRecords    int
}

// Structural guards of every package the readers open (the text ingest of
// .docx, .xlsx and .pptx, and the Word conversion, which sets tighter ones).
// The readers run in the app process, and unguarded these three shapes let a
// small upload hold 75 to 150 MiB there before any limit of IngestLimits
// applies. They refuse a structure no office program writes; they are not
// part of IngestLimits, whose values are recorded with every stored file
// processing (limits_json) and compared when one is reused, so that struct
// must not change. A refusal is ErrIngestLimit, like every other over-limit
// input.
const (
	// ingestMaxXMLTokenBytes bounds one XML token (a text node, a comment, a
	// tag with its attributes): encoding/xml holds a token whole, in a buffer
	// it doubles, and hands out a copy, so a token costs three to four times
	// its size. 8 MiB leaves room for the largest tokens real files carry
	// (base64 drawing data in one attribute) at 28 MiB of memory (measured).
	ingestMaxXMLTokenBytes = 8 << 20
	// ingestMaxPackageRecords bounds the relationships of one part, the
	// content-type records of the package and a workbook's number or cell
	// formats (Excel itself stops at 65,490 cell formats). A record costs
	// about 150 bytes: 600,000 relationships would hold 98 MiB.
	ingestMaxPackageRecords = 100_000
	// ingestPkgRecordBytes is the text one table of records may keep, for
	// each record its bound allows.
	ingestPkgRecordBytes = 256
	// ingestZipDirectorySlack: the archive's directory is counted before
	// archive/zip reads it (ingestZipDirectoryGuard) by its record signature,
	// which a stored nested archive or compressed data can also hold, so the
	// count may pass MaxZipEntries by this factor before the file is refused.
	// The exact entry limit still applies once the directory is read.
	ingestZipDirectorySlack = 4
)

// ingestZipDirectoryGuard refuses an archive whose central directory holds
// far more records than MaxZipEntries, before archive/zip reads it:
// zip.NewReader builds every record (about 200 bytes each) before the entry
// limit can be checked, so 400,000 records in an 18 MiB file would hold 77
// MiB. Every record starts with the same four bytes, so their number is at
// most the number of times the file holds them.
func ingestZipDirectoryGuard(r io.ReaderAt, size int64, lim IngestLimits) error {
	signature := []byte("PK\x01\x02")
	limit := ingestZipDirectorySlack * lim.MaxZipEntries
	buf := make([]byte, 64<<10)
	records, keep := 0, 0
	for off := int64(0); off < size; {
		end := len(buf)
		if left := size - off; left < int64(end-keep) {
			end = keep + int(left)
		}
		n, err := r.ReadAt(buf[keep:end], off)
		if n == 0 && err != nil {
			return fmt.Errorf("%w: unreadable input: %v", ErrIngestCorrupt, err)
		}
		off += int64(n)
		window := buf[:keep+n]
		if records += bytes.Count(window, signature); records > limit {
			return ingestLimit("MaxZipEntries", int64(lim.MaxZipEntries), int64(records))
		}
		// A signature may straddle two reads: keep the last three bytes, which
		// cannot hold a whole one already counted.
		keep = copy(buf, window[max(0, len(window)-len(signature)+1):])
	}
	return nil
}

// recordBudget counts the records of one relationship or content-type table
// against the package's bound (none unless maxRecords is set).
type ingestRecordBudget struct {
	pkg     *ingestPkg
	name    string
	records int
	bytes   int
}

func (b *ingestRecordBudget) add(values ...string) error {
	if b.pkg.maxRecords <= 0 {
		return nil
	}
	if b.records++; b.records > b.pkg.maxRecords {
		return ingestLimit(b.name, int64(b.pkg.maxRecords), int64(b.records))
	}
	for _, v := range values {
		b.bytes += len(v)
	}
	if maxBytes := b.pkg.maxRecords * ingestPkgRecordBytes; b.bytes > maxBytes {
		return ingestLimit(b.name+"Bytes", int64(maxBytes), int64(b.bytes))
	}
	return nil
}

func ingestKey(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, `\`, "/"))
}

// ingestUnsafeName reports an absolute path, a ".." segment, a NUL or a drive prefix.
func ingestUnsafeName(name string) bool {
	if strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return true
	}
	if len(name) >= 2 && name[1] == ':' {
		return true
	}
	for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

// newIngestPkg applies every archive-level guard before any entry is inflated.
func newIngestPkg(zr *zip.Reader, lim IngestLimits) (*ingestPkg, error) {
	if len(zr.File) > lim.MaxZipEntries {
		return nil, ingestLimit("MaxZipEntries", int64(lim.MaxZipEntries), int64(len(zr.File)))
	}
	p := &ingestPkg{files: make(map[string]*zip.File, len(zr.File)), lim: lim, maxTokenBytes: ingestMaxXMLTokenBytes, maxRecords: ingestMaxPackageRecords}
	var declared uint64
	for _, f := range zr.File {
		if ingestUnsafeName(f.Name) {
			return nil, fmt.Errorf("%w: unsafe entry path %q", ErrIngestCorrupt, f.Name)
		}
		if f.Flags&0x1 != 0 {
			return nil, fmt.Errorf("%w: ZIP entry %q is encrypted", ErrIngestEncrypted, f.Name)
		}
		key := ingestKey(f.Name)
		if strings.HasSuffix(key, "/") {
			continue // directory entry
		}
		if _, dup := p.files[key]; dup {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrIngestCorrupt, f.Name)
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return nil, fmt.Errorf("%w: entry %q uses compression method %d", ErrIngestUnsupported, f.Name, f.Method)
		}
		if f.UncompressedSize64 > uint64(lim.MaxEntryBytes) {
			return nil, ingestLimit("MaxEntryBytes", lim.MaxEntryBytes, clampInt64(f.UncompressedSize64))
		}
		declared += f.UncompressedSize64 // each term <= MaxEntryBytes and the loop is bounded, no overflow
		if declared > uint64(lim.MaxDecompressedBytes) {
			return nil, ingestLimit("MaxDecompressedBytes", lim.MaxDecompressedBytes, clampInt64(declared))
		}
		if f.UncompressedSize64 > 1<<20 {
			comp := f.CompressedSize64
			if comp == 0 {
				comp = 1
			}
			if f.UncompressedSize64/comp > uint64(lim.MaxCompressionRatio) {
				return nil, ingestLimit("MaxCompressionRatio", lim.MaxCompressionRatio, clampInt64(f.UncompressedSize64/comp))
			}
		}
		p.files[key] = f
	}
	return p, nil
}

func clampInt64(v uint64) int64 {
	if v > 1<<62 {
		return 1 << 62
	}
	return int64(v)
}

func (p *ingestPkg) has(name string) bool { _, ok := p.files[ingestKey(name)]; return ok }

// withPart opens a part under the inflate budgets and hands it to fn. A part
// that is absent yields ErrIngestCorrupt.
func (p *ingestPkg) withPart(name string, fn func(io.Reader) error) error {
	f, ok := p.files[ingestKey(name)]
	if !ok {
		return fmt.Errorf("%w: missing part %q", ErrIngestCorrupt, name)
	}
	rc, err := f.Open()
	if err != nil {
		return asIngestErr(err)
	}
	defer rc.Close()
	return asIngestErr(fn(&budgetReader{r: rc, maxEntry: p.lim.MaxEntryBytes, total: &p.total, maxTotal: p.lim.MaxDecompressedBytes, maxToken: p.maxTokenBytes}))
}

// ingestRel is one relationship from a .rels part.
type ingestRel struct{ ID, Type, Target string }

func (p *ingestPkg) rels(relsPath string) (map[string]ingestRel, error) {
	out := map[string]ingestRel{}
	if !p.has(relsPath) {
		return out, nil
	}
	err := p.withPart(relsPath, func(r io.Reader) error {
		x := newIngestXML(r, p.lim, "Relationships")
		budget := ingestRecordBudget{pkg: p, name: "MaxRelationships"}
		for {
			tok, err := x.next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "Relationship" {
				if err := budget.add(ingestAttr(se, "Id"), ingestAttr(se, "Type"), ingestAttr(se, "Target")); err != nil {
					return err
				}
				if strings.EqualFold(ingestAttr(se, "TargetMode"), "External") {
					// External targets are recorded by type only; never resolved.
					out[ingestAttr(se, "Id")] = ingestRel{ID: ingestAttr(se, "Id"), Type: ingestAttr(se, "Type"), Target: ""}
					continue
				}
				id := ingestAttr(se, "Id")
				if _, dup := out[id]; dup {
					return fmt.Errorf("%w: duplicate relationship id %q", ErrIngestCorrupt, id)
				}
				out[id] = ingestRel{ID: id, Type: ingestAttr(se, "Type"), Target: ingestAttr(se, "Target")}
			}
		}
	})
	return out, err
}

// relsPathFor returns the relationships part of a package part.
func relsPathFor(part string) string {
	dir, base := path.Split(part)
	return dir + "_rels/" + base + ".rels"
}

// ingestResolve resolves a relationship target against the directory of its
// source part and refuses anything that leaves the package.
func ingestResolve(baseDir, target string) (string, error) {
	var p string
	if strings.HasPrefix(target, "/") {
		p = path.Clean(target[1:])
	} else {
		p = path.Clean(path.Join(baseDir, target))
	}
	if target == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("%w: relationship target %q escapes the package", ErrIngestCorrupt, target)
	}
	return p, nil
}
