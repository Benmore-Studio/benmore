package main

// One fold for every place that compares a path against a protected name.
//
// A file system that ignores case does not stop at ASCII: it treats some
// other letters as equal to ASCII ones, so a name spelled with them opens the
// ASCII-named file while strings.ToLower leaves it looking different. Measured
// on APFS (the macOS default) by asking for every code point as a one-letter
// name beside the ASCII ones, and for the multi-letter folds:
//
//	U+017F long s = s          U+212A Kelvin sign = k
//	U+00DF, U+1E9E sharp s = ss
//	U+FB00..U+FB06 ligatures = ff fi fl ffi ffl st st
//	U+037E Greek question mark = ;     U+1FEF Greek varia = `
//
// The first two rows are case folding (APFS uses the full fold, where one
// letter can become two); the last is Unicode normalisation, which APFS also
// ignores. No other code point, and no sequence with a combining mark, names
// an ASCII file there: a decomposed spelling keeps its combining mark, and no
// pure-ASCII name has one.
//
// Other file systems compare by upper-casing (NTFS, exFAT, SMB shares) or by
// lower-casing, which adds U+0131 dotless i (upper case I) and U+0130 dotted
// capital I (lower case i). They are folded here as well: folding one letter
// too many only refuses a name nobody uses.

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// fsFoldExpansions are the code points a case- and normalisation-insensitive
// file system reads as ASCII text that Go's single-rune case tables do not
// give: the full case folds that write one letter as several, and the two
// characters whose canonical form is an ASCII one.
var fsFoldExpansions = map[rune]string{
	0x00DF: "ss", 0x1E9E: "ss",
	0xFB00: "ff", 0xFB01: "fi", 0xFB02: "fl", 0xFB03: "ffi", 0xFB04: "ffl", 0xFB05: "st", 0xFB06: "st",
	0x037E: ";", 0x1FEF: "`",
}

// fsFoldName returns name as a file system that ignores case may compare it:
// ASCII letters in lower case, every code point such a file system reads as
// ASCII written as that ASCII, and without the code points HFS+ ignores in a
// name (zero-width joiners, direction marks, the byte order mark), so
// ".mcp.j<U+200C>son" cannot reach .mcp.json. Compare its result, never
// strings.ToLower's, against a protected name. Other letters are lower-cased
// and nothing else changes: separators stay as they are.
func fsFoldName(name string) string {
	ascii := true
	for i := 0; i < len(name); i++ {
		if name[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(name)
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case r >= 0x200c && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x206a && r <= 0x206f, r == 0xfeff:
			continue
		}
		if expanded, ok := fsFoldExpansions[r]; ok {
			b.WriteString(expanded)
			continue
		}
		b.WriteRune(fsFoldRune(r))
	}
	return b.String()
}

// fsFoldRune folds one code point: to the lower-case ASCII letter any of its
// case mappings reaches (its case-folding orbit, its upper case, its lower
// case), else to its own lower case.
func fsFoldRune(r rune) rune {
	if r < utf8.RuneSelf {
		return unicode.ToLower(r)
	}
	// An orbit holds at most four code points. The walk is bounded because
	// it need not come back to r: U+0130 folds to "i", whose orbit is i and I.
	f := r
	for range 8 {
		if f = unicode.SimpleFold(f); f == r {
			break
		}
		if f < utf8.RuneSelf {
			return unicode.ToLower(f)
		}
	}
	if upper := unicode.ToUpper(r); upper < utf8.RuneSelf {
		return unicode.ToLower(upper)
	}
	return unicode.ToLower(r)
}
