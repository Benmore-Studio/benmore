//go:build !cli

package main

import (
	"strings"
	"testing"
)

// A pipe to a function page templates have is valid gotmpl and is not
// reported; a pipe to a legacy filter with no page function is.
func TestGotmplPipeCheckReportsOnlyNamesWithNoPageFunction(t *testing.T) {
	t.Parallel()
	const front = "---\nengine: gotmpl\n---\n"
	funcs := gotmplHelpers(nil, nil)
	for _, name := range []string{"upper", "default", "date"} {
		if _, ok := funcs[name]; !ok {
			t.Fatalf("page templates have no %q function; this test assumes one", name)
		}
	}
	for _, valid := range []string{`{{.name | upper}}`, `{{.title | default "Untitled"}}`, `{{now | date "2006-01-02"}}`} {
		if msg := detectGotmplLeakage("pages/a.html", front+"<p>"+valid+"</p>"); msg != "" {
			t.Errorf("%s was reported: %s", valid, msg)
		}
	}
	for _, legacy := range []string{`{{amount | currency}}`, `{{.price | cents}}`, `{{.body | strip_html}}`} {
		if msg := detectGotmplLeakage("pages/a.html", front+"<p>"+legacy+"</p>"); !strings.Contains(msg, "[mustache-pipe]") {
			t.Errorf("%s: got %q, want the mustache-pipe finding", legacy, msg)
		}
	}
}
