//go:build !cli

package main

// The module tags of a served page, found with an HTML tokenizer: a selector
// string in a script, a comment or an attribute written in another order must
// not change whether the bm import map is injected.

import (
	"bytes"
	"encoding/json"
	stdhtml "html"
	"strings"

	"golang.org/x/net/html"
)

// scriptTag is what the head of one <script> tag says. The zero value is any
// other tag.
type scriptTag struct {
	script bool
	kind   string // lower-case type attribute, "" when absent
	src    bool
}

// runs reports a script the browser executes or resolves modules with, as
// opposed to a data block (application/ld+json, a template).
func (t scriptTag) runs() bool {
	switch t.kind {
	case "", "module", "importmap", "text/javascript", "application/javascript":
		return true
	}
	return false
}

// scanScriptTag reads the start tag z is on.
func scanScriptTag(z *html.Tokenizer) scriptTag {
	name, more := z.TagName()
	if string(name) != "script" {
		return scriptTag{}
	}
	tag := scriptTag{script: true}
	for more {
		var key, value []byte
		key, value, more = z.TagAttr()
		switch string(key) {
		case "type":
			tag.kind = strings.ToLower(strings.TrimSpace(string(value)))
		case "src":
			tag.src = true
		}
	}
	return tag
}

// moduleTags are the byte offsets of a page's module tags; -1 when absent.
type moduleTags struct {
	importMapEnd int    // after the first import map's closing tag
	importMap    []byte // its JSON body
	firstModule  int    // the first <script type="module">
	firstPreload int    // the first <link rel="modulepreload">
	preloads     map[string]bool
}

func scanModuleTags(page []byte) moduleTags {
	tags := moduleTags{importMapEnd: -1, firstModule: -1, firstPreload: -1, preloads: map[string]bool{}}
	z := html.NewTokenizer(bytes.NewReader(page))
	inMap := false
	for at := 0; ; {
		kind := z.Next()
		if kind == html.ErrorToken {
			return tags
		}
		start := at
		raw := z.Raw()
		at += len(raw)
		switch kind {
		case html.TextToken:
			if inMap {
				tags.importMap = bytes.Clone(raw)
			}
		case html.EndTagToken:
			if inMap {
				inMap, tags.importMapEnd = false, at
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			if bytes.HasPrefix(bytes.ToLower(raw), []byte("<link")) {
				if href, ok := modulePreloadHref(z); ok {
					tags.preloads[href] = true
					if tags.firstPreload < 0 {
						tags.firstPreload = start
					}
				}
				continue
			}
			switch tag := scanScriptTag(z); {
			case tag.kind == "importmap" && tags.importMapEnd < 0:
				inMap = true
			case tag.kind == "module" && tags.firstModule < 0:
				tags.firstModule = start
			}
		}
	}
}

// modulePreloadHref reads the <link> tag z is on.
func modulePreloadHref(z *html.Tokenizer) (string, bool) {
	name, more := z.TagName()
	if string(name) != "link" {
		return "", false
	}
	href, preload := "", false
	for more {
		var key, value []byte
		key, value, more = z.TagAttr()
		switch string(key) {
		case "href":
			href = string(value)
		case "rel":
			for _, rel := range strings.Fields(strings.ToLower(string(value))) {
				preload = preload || rel == "modulepreload"
			}
		}
	}
	return href, preload
}

// injectBmModulePreload adds a modulepreload for the bm SDK right after the
// import map, so the browser asks for it with the page's own bundle and not
// after that has arrived. Only a page that runs a module and maps bm to the
// framework's file gets one. Runs last: the address is the versioned one the
// map holds.
func injectBmModulePreload(page []byte) []byte {
	tags := scanModuleTags(page)
	if tags.importMapEnd < 0 || tags.firstModule < 0 {
		return page
	}
	var importMap struct {
		Imports map[string]string `json:"imports"`
	}
	if json.Unmarshal(tags.importMap, &importMap) != nil {
		return page
	}
	sdk := importMap.Imports["bm"]
	if path, _, _ := strings.Cut(sdk, "?"); path != "/_internal/bm.js" || tags.preloads[sdk] {
		return page
	}
	link := []byte("\n" + `<link rel="modulepreload" href="` + stdhtml.EscapeString(sdk) + `">`)
	out := make([]byte, 0, len(page)+len(link))
	out = append(out, page[:tags.importMapEnd]...)
	out = append(out, link...)
	return append(out, page[tags.importMapEnd:]...)
}
