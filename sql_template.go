//go:build !cli

package main

import "strings"

// Where a template reference sits in the author's SQL decides what may be done
// with its value. Only in code is a `?` a parameter: written into a comment, a
// string or a quoted name it is text, while its argument stays in the list, so
// every later value binds one place too early and a request value ends up
// where the signed-in user's id belongs. A value pasted into a comment can end
// the comment. Flow steps and hooks therefore ask sqlTemplateKinds first, as
// page queries do (page_query_binds.go).

// sqlTemplateKinds is what each byte of an SQL template is. The text between
// `{{` and `}}` of a reference is not SQL (its quotes, as in `default:'x'`,
// open nothing), so it is hidden from the scan, and the reference has the kind
// of the text it stands in. isRef says which ones will be replaced (nil: all);
// the rest is the author's text like any other. One that holds a line break is
// left in, because a comment may end there.
func sqlTemplateKinds(template string, isRef func(inner string) bool) []sqlByteKind {
	masked := template
	if strings.Contains(template, "{{") {
		b := []byte(template)
		for i := 0; i < len(b); i++ {
			n := sqlTemplateRefLen(template, i)
			if n == 0 || strings.IndexByte(template[i:i+n], '\n') >= 0 || (isRef != nil && !isRef(template[i+2:i+n-2])) {
				continue
			}
			for end := i + n; i < end; i++ {
				b[i] = '_'
			}
			i--
		}
		masked = string(b)
	}
	kinds := make([]sqlByteKind, 0, len(template))
	_ = scanSQLBytes(masked, func(_ byte, k sqlByteKind) error {
		kinds = append(kinds, k)
		return nil
	})
	return kinds
}

// sqlTemplateRefLen is the length of the `{{...}}` that starts at i, 0 for none.
// In `{{ {{x}}` the reference is the inner one.
func sqlTemplateRefLen(template string, i int) int {
	if !strings.HasPrefix(template[i:], "{{") {
		return 0
	}
	end := strings.Index(template[i+2:], "}}")
	if end < 0 || strings.Contains(template[i+3:i+2+end+1], "{{") {
		return 0
	}
	return end + 4
}

// sqlWholeStringRef is the reference that is all of the string literal opening
// at i (`'{{x}}'`), and the literal's length; n is 0 for anything else.
func sqlWholeStringRef(template string, kinds []sqlByteKind, i int) (ref string, n int) {
	if template[i] != '\'' || kinds[i] != sqlInSingleQuote || (i > 0 && kinds[i-1] == sqlInSingleQuote) {
		return "", 0
	}
	size := sqlTemplateRefLen(template, i+1)
	end := i + 1 + size // the closing quote
	if size == 0 || end >= len(template) || template[end] != '\'' || (end+1 < len(template) && kinds[end+1] == sqlInSingleQuote) {
		return "", 0
	}
	return template[i+3 : end-2], size + 2
}

// writeSQLParam writes the `?` of one argument. A digit straight after it would
// make it a numbered parameter (`?1`), which reads another argument.
func writeSQLParam(out *strings.Builder, rest string) {
	out.WriteByte('?')
	if rest != "" && isDigit(rest[0]) {
		out.WriteByte(' ')
	}
}
