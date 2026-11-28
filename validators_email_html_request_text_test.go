//go:build !cli

package main

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// An email step whose inline HTML body is exactly one reference to a value
// the caller sends is named, at every nesting depth; a body the flow builds,
// one that asks for markup, one with markup of its own around the reference
// and a text-only step are left alone.
func TestEmailHTMLRequestTextProblems(t *testing.T) {
	t.Parallel()
	const (
		request   = "on:\n  request: { method: POST, path: /x, auth: required }\njobs:\n  j:\n    steps:\n"
		declared  = "on:\n  request:\n    method: POST\n    path: /x\n    auth: required\n    inputs:\n      html: { type: textarea }\n      message: { type: textarea }\njobs:\n  j:\n    steps:\n"
		async     = "on:\n  request: { method: POST, path: /x, role: admin, mode: async }\njobs:\n  j:\n    steps:\n"
		scheduled = "on:\n  schedule: { cron: \"*/5 * * * *\" }\njobs:\n  j:\n    steps:\n"
	)
	email := func(body string) string {
		return "id: send\nrun: email\nwith:\n  to: a@example.com\n  subject: hi\n  " + body
	}
	// step indents a step written at column 0 as a list item at the depth.
	step := func(s string, indent int) string {
		pad := strings.Repeat(" ", indent)
		return pad + "- " + strings.ReplaceAll(s, "\n", "\n"+pad+"  ") + "\n"
	}
	relay := email(`html: "${{ params.html | default:'' }}"`)
	type tc struct {
		src    string
		warned bool
	}
	cases := map[string]tc{
		"the relay line":                    {request + step(relay, 6), true},
		"the relay line, unquoted braces":   {request + step(email(`html: "{{ params.html }}"`), 6), true},
		"the relay line under body":         {request + step(email(`body: "${{ params.html }}"`), 6), true},
		"html wins over body":               {request + step(email("html: \"<p>Hello</p>\"\n  body: \"${{ params.html }}\""), 6), false},
		"an async flow's params":            {async + step(relay, 6), true},
		"a scheduled flow's params":         {scheduled + step(relay, 6), true},
		"a fallback to a built document":    {request + step(email(`html: "${{ params.html || steps.build.outputs.html }}"`), 6), true},
		"a bare declared input":             {declared + step(email(`html: "${{ html }}"`), 6), true},
		"a bare declared input with a pipe": {declared + step(email(`html: "${{ message | trim }}"`), 6), true},
		"in if":                             {request + "      - if: \"1 == 1\"\n        steps:\n" + step(relay, 10), true},
		"in else":                           {request + "      - if: \"1 == 1\"\n        steps:\n          - query: SELECT 1\n        else:\n" + step(relay, 10), true},
		"in on_error":                       {request + "      - query: SELECT 1\n        on_error:\n" + step(relay, 10), true},
		"in for_each in parallel":           {request + "      - id: rows\n        query: SELECT 1 AS id\n      - for_each: ${{ steps.rows.outputs.rows }}\n        as: r\n        steps:\n          - run: parallel\n            steps:\n" + step(relay, 14), true},

		"marked raw":                            {request + step(email(`html: "${{ params.html | default:'' | raw }}"`), 6), false},
		"a markdown pipe":                       {request + step(email(`html: "${{ params.notes | markdown }}"`), 6), false},
		"text with line breaks":                 {request + step(email(`html: "${{ params.message | nl2br }}"`), 6), false},
		"sanitized on purpose":                  {request + step(email(`html: "${{{ params.html }}}"`), 6), false},
		"as is on purpose":                      {request + step(email(`html: "${{{{ params.html }}}}"`), 6), false},
		"a step's document":                     {request + "      - id: build\n        query: SELECT '<p>x</p>' AS html\n" + step(email(`html: "${{ steps.build.outputs.html }}"`), 6), false},
		"a step's document by its bare id":      {declared + "      - id: html\n        query: SELECT '<p>x</p>' AS html\n" + step(email(`html: "${{ html.html }}"`), 6), false},
		"a declared name a later step is":       {declared + step(email(`html: "${{ html }}"`), 6) + "      - id: html\n        query: SELECT 1 AS n\n", false},
		"a declared name an earlier set made":   {declared + "      - run: set\n        with: { html: \"<p>${{ params.message }}</p>\" }\n" + step(email(`html: "${{ html }}"`), 6), false},
		"a declared name a later set makes":     {declared + step(email(`html: "${{ html }}"`), 6) + "      - run: set\n        with: { html: \"<p>x</p>\" }\n", true},
		"a declared name that is the loop's":    {declared + "      - id: rows\n        query: SELECT '<p>x</p>' AS html\n      - for_each: ${{ steps.rows.outputs.rows }}\n        as: message\n        steps:\n" + step(email(`html: "${{ message.html }}"`), 10), false},
		"a bare name the flow does not declare": {request + step(email(`html: "${{ html }}"`), 6), false},
		"a bare name in a scheduled flow":       {scheduled + step(email(`html: "${{ html }}"`), 6), false},
		"an env value":                          {request + step(email(`html: "${{ env.FOOTER_HTML }}"`), 6), false},
		"markup around the reference":           {request + step(email(`html: "<p>${{ params.html }}</p>"`), 6), false},
		"two references":                        {request + step(email(`html: "${{ params.greeting }}${{ params.html }}"`), 6), false},
		"a text-only step":                      {request + step(email(`text: "${{ params.html }}"`), 6), false},
		"a template file":                       {request + step(email("template: welcome\n  data: { html: \"${{ params.html }}\" }"), 6), false},
		"another step type's html":              {request + step("id: render\nrun: compute\nwith:\n  module: render\n  args: { html: \"${{ params.html }}\" }", 6), false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var file FlowFileGHA
			if err := decodeConfigYAML([]byte(c.src), &file); err != nil {
				t.Fatalf("decode: %v\n%s", err, c.src)
			}
			got := flowEmailHTMLRequestTextProblems(file)
			if (len(got) > 0) != c.warned || len(got) > 1 {
				t.Fatalf("warned %q, want warned=%v\n%s", got, c.warned, c.src)
			}
			for _, p := range got {
				if !strings.Contains(p, `job "j" step `) || !strings.Contains(p, `("send")`) || !strings.Contains(p, emailHTMLRequestTextMark) {
					t.Errorf("the warning does not name its step: %s", p)
				}
			}
			// Never refused: the write gate's value problems do not hold it.
			for _, p := range flowStepValueProblems(file) {
				if strings.Contains(p, emailHTMLRequestTextMark) {
					t.Fatalf("the write gate would refuse a body deployed files carry: %q", p)
				}
			}
		})
	}
}

// The warning says what the recipient gets and gives both ways out, with the
// author's own reference marked `| raw` to copy.
func TestEmailHTMLRequestTextWarningGivesBothWaysOut(t *testing.T) {
	t.Parallel()
	got := emailHTMLRequestTextProblem(map[string]any{"html": "${{ params.html | default:'' }}"}, nil, map[string]bool{})
	for _, want := range []string{
		"`run: email` `with.html` is one reference to a value the caller sends (`${{ params.html | default:'' }}`)",
		"is escaped",
		"the recipient sees the tags",
		"Build the document in a step",
		"service account",
		"`${{ params.html | default:'' | raw }}`",
		"The step still sends.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the warning lacks %q:\n%s", want, got)
		}
	}
	for _, not := range []string{"refused", "can't", "cannot run"} {
		if strings.Contains(got, not) {
			t.Errorf("the warning reads as a refusal (%q):\n%s", not, got)
		}
	}
	if alias := emailHTMLRequestTextProblem(map[string]any{"body": "{{ params.html }}"}, nil, map[string]bool{}); !strings.Contains(alias, "`with.body`") {
		t.Errorf("the alias is not named as written: %s", alias)
	}
}

const emailHTMLRelayFlow = `on:
  request: { method: POST, path: /api/send-email, auth: required, role: admin }
jobs:
  send_email:
    steps:
      - id: send
        run: email
        with:
          to: "${{ params.to }}"
          subject: "${{ params.subject }}"
          html: "${{ params.html | default:'' }}"
      - run: respond
        with: { status: 200, json: { ok: true } }
`

// The relay flow is accepted by the write gate; the post-write check of the
// file and `benmore check` answer with one warning that names the file, the
// step and its reference key, and with no error. Marked `| raw`, the same
// file gets no warning. A write of another file does not repeat it.
func TestEmailHTMLRequestTextIsAWarningNotARefusal(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", "site_name: relay\n")
	writeTestFile(t, dir, "schema.prisma", "model Note {\n  id   Int    @id @default(autoincrement())\n  body String\n\n  @@map(\"notes\")\n}\n")
	if msg := ValidateOnWriteIn(dir, "flows/send_email.yaml", emailHTMLRelayFlow); msg != "" {
		t.Fatalf("the write gate refuses a flow shape deployed apps carry: %s", msg)
	}
	writeTestFile(t, dir, "flows/send_email.yaml", emailHTMLRelayFlow)
	warnings := func(report CheckReport) (out []string) {
		for _, f := range report.Findings {
			if !strings.Contains(f.Message, emailHTMLRequestTextMark) {
				continue
			}
			if f.Severity != "warning" || f.Source != "flows" || f.File != "flows/send_email.yaml" {
				t.Errorf("finding is not a flows warning on the file: %+v", f)
			}
			if got := checkFindingDocs(f); got != "flows.email_html_request_text" {
				t.Errorf("the warning is documented at %q, want flows.email_html_request_text", got)
			}
			out = append(out, f.Message)
		}
		return out
	}
	for name, report := range map[string]CheckReport{
		"the post-write check of the flow file": RunSourceCheck(dir, "flows/send_email.yaml"),
		"benmore check":                         RunSourceCheck(dir, ""),
	} {
		got := warnings(report)
		if len(got) != 1 || !strings.HasPrefix(got[0], `flows/send_email.yaml: job "send_email" step steps[0] ("send"): `+"`run: email` `with.html` is one reference") {
			t.Errorf("%s: got %q", name, got)
		}
		if report.Errors != 0 {
			t.Errorf("%s reports %d error(s): %+v", name, report.Errors, report.Findings)
		}
	}
	if got := warnings(RunSourceCheck(dir, "app.yaml")); len(got) != 0 {
		t.Errorf("a write of another file repeats the warning: %q", got)
	}

	marked := strings.Replace(emailHTMLRelayFlow, "default:'' }}", "default:'' | raw }}", 1)
	if marked == emailHTMLRelayFlow {
		t.Fatal("the fixture's reference was not marked")
	}
	if msg := ValidateOnWriteIn(dir, "flows/send_email.yaml", marked); msg != "" {
		t.Fatalf("the write gate refuses the marked flow: %s", msg)
	}
	writeTestFile(t, dir, "flows/send_email.yaml", marked)
	if got := warnings(RunSourceCheck(dir, "")); len(got) != 0 {
		t.Errorf("a reference that ends with `| raw` is still warned about: %q", got)
	}
}

// A deployed file with the unmarked line still loads, and the log names the
// step each time the flows load.
func TestEmailHTMLRequestTextIsLoggedAtLoad(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", "site_name: relay\n")
	writeTestFile(t, dir, "flows/send_email.yaml", emailHTMLRelayFlow)
	writeTestFile(t, dir, "flows/send_marked.yaml", strings.Replace(strings.Replace(emailHTMLRelayFlow, "default:'' }}", "default:'' | raw }}", 1), "/api/send-email", "/api/send-marked", 1))

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	flows, err := loadFlowsCheckedFromSourcesSkipping(dir, true, nil, false, log.Printf) // as the serving load, which logs
	log.SetOutput(os.Stderr)
	if err != nil || len(flows) != 2 {
		t.Fatalf("loaded %d flows, err %v: a warned-about body must not stop a deployed file from loading", len(flows), err)
	}
	logged := buf.String()
	found := false
	for _, line := range strings.Split(logged, "\n") {
		if strings.Contains(line, "WARNING: ") && strings.Contains(line, "flows/send_email.yaml") && strings.Contains(line, emailHTMLRequestTextMark) {
			found = true
		}
	}
	if !found {
		t.Errorf("the load log has no WARNING for the unmarked body:\n%s", logged)
	}
	if strings.Contains(logged, "send_marked.yaml") {
		t.Errorf("the load log names the flow whose reference ends with `| raw`:\n%s", logged)
	}
	// The loaded step is what it was: the template the author wrote.
	for _, f := range flows {
		for _, s := range f.Steps {
			if s.Type == "email" && s.Email != nil && !strings.HasPrefix(s.Email.Html, "{{params.html | default:''") {
				t.Errorf("the loaded email body changed: %q", s.Email.Html)
			}
		}
	}
}
