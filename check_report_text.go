//go:build !cli

package main

// The text form of a check report. One rule can apply in many places of an app
// (a schema or app.yaml push reports all of them), so findings of one rule are
// printed once, with the list of the other places. The JSON report keeps every
// finding.

import (
	"regexp"
	"slices"
	"strings"
)

// checkTypesNote is printed with every text report: a clean one must not read
// as more than it is.
const checkTypesNote = "TypeScript types and undefined names are not checked; run `tsc --noEmit`."

// checkFindingGroup is a finding with the other places the same rule names.
type checkFindingGroup struct {
	CheckFinding
	More []string
}

// findingNameRe finds the parts of a message that name a place or an object:
// quoted and backquoted text, a step's path and numbers.
var findingNameRe = regexp.MustCompile("\"[^\"]*\"|`[^`]*`|'[^']*'|\\b(?:steps|else|on_error)\\[\\d+\\](?:\\.(?:steps|else|on_error)\\[\\d+\\])*|\\d+")

// groupCheckFindings joins findings whose messages differ only in the names in
// them. The first is kept whole; each other one is listed as its file and the
// names in which it differs, so nothing a reader needs is dropped.
func groupCheckFindings(findings []CheckFinding) []checkFindingGroup {
	type rule struct{ severity, source, docs, text string }
	at := map[rule]int{}
	names := map[int][]string{}
	var out []checkFindingGroup
	for _, f := range findings {
		text := f.Message
		if f.File != "" {
			text = strings.TrimPrefix(text, f.File+": ")
		}
		own := findingNameRe.FindAllString(text, -1)
		key := rule{f.Severity, f.Source, f.Docs, findingNameRe.ReplaceAllString(text, "\x00")}
		first, seen := at[key]
		if !seen || strings.Contains(text, "\n") {
			at[key] = len(out)
			names[len(out)] = own
			out = append(out, checkFindingGroup{CheckFinding: f})
			continue
		}
		var differs []string
		for i, name := range own {
			if name != names[first][i] && !slices.Contains(differs, name) {
				differs = append(differs, name)
			}
		}
		place := f.File
		if len(differs) > 0 {
			place = strings.TrimSpace(place + " " + strings.Join(differs, " "))
		} else if f.File == out[first].File {
			continue // the same finding twice
		}
		if place != "" && !slices.Contains(out[first].More, place) {
			out[first].More = append(out[first].More, place)
		}
	}
	return out
}

// moreLine lists the other places of a group, "" when there are none.
func (g checkFindingGroup) moreLine() string {
	if len(g.More) == 0 {
		return ""
	}
	return "The same in: " + strings.Join(g.More, "; ")
}
