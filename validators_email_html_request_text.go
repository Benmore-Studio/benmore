//go:build !cli

package main

// An email body that is only text the caller sent.
//
// A `run: email` step's inline `html:` that is exactly one `${{ }}` reference
// is written as the whole document when the app's own steps built the value.
// When the reference reads text the caller sent, the value is escaped like
// any other (interpolateCtxHTML, html_template.go), so a public form cannot
// mail arbitrary markup from the app's domain. A relay flow that forwards a
// trusted caller's markup (`html: "${{ params.html }}"`) therefore sends mail
// whose recipients see the tags, and nothing said so: the write went through,
// `benmore check` was silent and the step succeeded.
//
// This names such a step as a warning, from the post-write check of a flow
// file and `benmore check` (flowEmailHTMLRequestTextWarnings) and as a log
// line when the file loads. Nothing is refused and nothing changes when the
// step runs. It reads only what the file shows: an explicit `params.<name>`,
// or a bare name the flow declares under `on.request.inputs` that no step of
// the job writes before the email step. A value that reaches the step some
// other way (an undeclared request field read by its bare name) is escaped
// when it runs all the same, and is not reported here.

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// emailHTMLRequestTextMark is the text of the warning that names its
// reference key: checkSourceDocs (refusal_docs.go) holds the same words.
const emailHTMLRequestTextMark = "is one reference to a value the caller sends"

// flowEmailHTMLRequestTextProblems lists the email steps of a flow file
// whose inline HTML body is one reference to request input, jobs in name
// order and steps in file order at every nesting depth.
func flowEmailHTMLRequestTextProblems(file FlowFileGHA) []string {
	inputs := map[string]bool{}
	if file.On.Request != nil {
		for name := range file.On.Request.Inputs {
			inputs[name] = true
		}
	}
	var problems []string
	for _, job := range slices.Sorted(maps.Keys(file.Jobs)) {
		// A request field named like a step id of the job is never read by
		// its bare name, wherever the step is (shadowStepNamedRequestKeys).
		written := ghaStepIDs(file.Jobs[job].Steps)
		var walk func(path string, steps []FlowStepGHA)
		walk = func(path string, steps []FlowStepGHA) {
			for i, s := range steps {
				here := fmt.Sprintf("%s[%d]", path, i)
				runType := ghaStepRunType(s)
				if runType == "email" {
					if problem := emailHTMLRequestTextProblem(s.With, inputs, written); problem != "" {
						where := fmt.Sprintf("flows.yaml: job %q step %s", job, here)
						if s.ID != "" {
							where += fmt.Sprintf(" (%q)", s.ID)
						}
						problems = append(problems, where+": "+problem)
					}
				}
				// The other names a step writes belong to the flow from the
				// step on (flowDefinedNames): a set key, a loop variable, an
				// unnamed parse step's outputs.
				if runType == "set" {
					for key := range s.With {
						written[key] = true
					}
				}
				if runType == "for_each" || s.ForEach != "" {
					if as := strings.TrimSpace(s.As); as != "" {
						written[as] = true
					} else {
						written["item"] = true
					}
				}
				if runType == "parse" && strings.TrimSpace(s.ID) == "" {
					written["body"], written["form"] = true, true
				}
				walk(here+".steps", s.Steps)
				walk(here+".else", s.Else)
				walk(here+".on_error", s.OnError)
			}
		}
		walk("steps", file.Jobs[job].Steps)
	}
	return problems
}

// ghaStepIDs returns the ids of every step of a job, nested ones included.
func ghaStepIDs(steps []FlowStepGHA) map[string]bool {
	ids := map[string]bool{}
	var collect func([]FlowStepGHA)
	collect = func(list []FlowStepGHA) {
		for _, s := range list {
			if id := strings.TrimSpace(s.ID); id != "" {
				ids[id] = true
			}
			collect(s.Steps)
			collect(s.Else)
			collect(s.OnError)
		}
	}
	collect(steps)
	return ids
}

// emailHTMLRequestTextProblem is the warning for one email step's `with:`, or
// "" when its HTML body is not one reference to request input. inputs are
// the flow's declared request inputs (none for a flow with no request
// trigger); written are the names the job's steps write before this one.
func emailHTMLRequestTextProblem(with map[string]any, inputs, written map[string]bool) string {
	// The body the step sends: `html:`, or its alias `body:` (withToEmail).
	key := "html"
	body, _ := with["html"].(string)
	if body == "" {
		key = "body"
		body, _ = with["body"].(string)
	}
	template := normalizeGHARefs(body)
	expr, sole := soleFlowExpr(template)
	if !sole || strings.HasPrefix(strings.TrimSpace(template), "{{{") {
		return ""
	}
	// Markup asked for (`| raw`, a markdown pipe) is written as is, and
	// `| nl2br` asks for the escaped text with line breaks.
	if _, pipe, piped := htmlLastPipe(expr); piped && (pipe == "raw" || isRawHTMLPipe(pipe) || pipe == "nl2br") {
		return ""
	}
	if !emailHTMLExprReadsRequest(expr, inputs, written) {
		return ""
	}
	return fmt.Sprintf("`run: email` `with.%s` %s (`${{ %s }}`). Text a caller sent is escaped even when it is the whole body, so the recipient sees the tags instead of formatted mail. Build the document in a step and send that (`${{ steps.<id>.outputs.html }}`), or, when every caller is trusted to send markup (the flow is limited to a service account, say), end the reference with `| raw`: `${{ %s | raw }}`. The step still sends.",
		key, emailHTMLRequestTextMark, expr, expr)
}

// emailHTMLExprReadsRequest reports whether expr reads request input as far
// as the file shows: `params.<name>`, or a declared input by its bare name
// that no step has written.
func emailHTMLExprReadsRequest(expr string, inputs, written map[string]bool) bool {
	for _, ref := range flowExprRawRefPaths(expr) {
		if name, explicit := strings.CutPrefix(ref, "params."); explicit {
			if name != "" {
				return true
			}
			continue
		}
		head, _, _ := strings.Cut(ref, ".")
		if inputs[head] && !written[head] && !flowJobIdentityKey(head) {
			return true
		}
	}
	return false
}

// flowEmailHTMLRequestTextWarnings reports flowEmailHTMLRequestTextProblems
// for the flow file just written, or for every flow file on a full check.
func flowEmailHTMLRequestTextWarnings(dir, writtenPath string) []CheckFinding {
	var findings []CheckFinding
	for _, rel := range flowFilesFor(dir, writtenPath) {
		data, err := readFileInRoot(dir, rel)
		if err != nil {
			continue
		}
		var file FlowFileGHA
		if decodeConfigYAML(data, &file) != nil || file.Jobs == nil {
			continue
		}
		name := filepath.ToSlash(rel)
		for _, problem := range flowEmailHTMLRequestTextProblems(file) {
			findings = append(findings, CheckFinding{Severity: "warning", Source: "flows", File: name,
				Message: strings.Replace(problem, "flows.yaml: ", name+": ", 1)})
		}
	}
	return findings
}
