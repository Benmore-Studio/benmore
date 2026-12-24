package main

// A page's title:, description: and image: may read the page's own data, so
// that a record page is named after its record. They are rendered after the
// body, with the values and the binding the body had.

import (
	"bytes"
	"html"
	"html/template"
	"log"
	"regexp"
	"strings"
)

// pageHeadMaxRunes bounds a rendered title or description.
const pageHeadMaxRunes = 200

var pageHeadTagRe = regexp.MustCompile(`<[^>]*>`)

// templatedHeadText reports whether a title:, description: or image: reads
// page data.
func templatedHeadText(s string) bool { return strings.Contains(s, "{{") }

// fixedHeadText is s where there is no request to render it for (a site
// index, a feed): s itself, or "" when it reads page data.
func fixedHeadText(s string) string {
	if templatedHeadText(s) {
		return ""
	}
	return s
}

// renderPageHead returns page with its title, description and image rendered
// against ctx, or page itself when they are fixed text (always so for an
// engine: raw page, whose own document has its head). A text that fails or
// comes out empty is "", which falls back to what a page without it shows.
func renderPageHead(app *App, page *Page, ctx *RenderContext) *Page {
	if page.Engine == "raw" || !templatedHeadText(page.Title) && !templatedHeadText(page.Description) && !templatedHeadText(page.Image) {
		return page
	}
	render := func(text string) string {
		if !templatedHeadText(text) {
			return text
		}
		out := ""
		if page.Engine == "gotmpl" {
			var buf bytes.Buffer
			tmpl, err := template.New("page-head").Funcs(gotmplHelpers(app, ctx)).Parse(text)
			if err == nil {
				err = tmpl.Execute(&gotmplLimitWriter{w: &buf, limit: gotmplMaxRenderBytes}, ctx.Data)
			}
			if err != nil {
				log.Printf("page %s: title, description or image: %v", page.File, err)
				return ""
			}
			out = buf.String()
		} else {
			out = RenderMustache(text, ctx.Data)
		}
		// What was rendered is HTML; the head holds plain text, escaped again
		// where it is written.
		return strings.Join(strings.Fields(html.UnescapeString(pageHeadTagRe.ReplaceAllString(out, " "))), " ")
	}
	cut := func(s string) string {
		if r := []rune(s); len(r) > pageHeadMaxRunes {
			return strings.TrimSpace(string(r[:pageHeadMaxRunes-1])) + "…"
		}
		return s
	}
	rendered := *page
	rendered.Title = cut(render(page.Title))
	rendered.Description = cut(render(page.Description))
	rendered.Image = render(page.Image)
	return &rendered
}
