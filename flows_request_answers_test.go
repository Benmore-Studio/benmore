//go:build !cli

package main

// What a request flow answers before or instead of its steps: a body that is
// not JSON, a body over the app's own limit, a signature it cannot accept, and
// the caller's address it reads.

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const parseBodyStep = `      - id: body
        run: parse
        with: { source: body }
`

func TestParseStepAnswers400ForInvalidJSON(t *testing.T) {
	app := expectRowsApp(t)
	answer := func(steps, body string) *httptest.ResponseRecorder {
		return runProbeGHAFlow(t, app, responseValueFlow("", steps), body)
	}
	const ok = "      - run: respond\n        with: { body: { a: \"${{ steps.body.outputs.a }}\" } }\n"
	rr := answer(parseBodyStep+ok, `{"a":`)
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), `"error":"invalid_json"`) {
		t.Errorf("malformed body: %d %s, want 400 invalid_json", rr.Code, rr.Body.String())
	}
	if rr := answer(parseBodyStep+ok, `{"a":1}`); rr.Code != 200 {
		t.Errorf("valid body: %d %s", rr.Code, rr.Body.String())
	}
	handled := parseBodyStep + "        on_error:\n          - run: respond\n            with: { status: 422, body: { error: mine } }\n" + ok
	if rr := answer(handled, `{"a":`); rr.Code != 422 || !strings.Contains(rr.Body.String(), "mine") {
		t.Errorf("the step's own on_error must answer first: %d %s", rr.Code, rr.Body.String())
	}
}

func TestFlowJSONBodyLimitFollowsTheAppSetting(t *testing.T) {
	for _, c := range []struct {
		set  string
		want int64
	}{{"", 1 << 20}, {"4096", 1 << 20}, {"0", 1 << 20}, {"junk", 1 << 20}, {"3145728", 3 << 20}, {"99999999", 10 << 20}} {
		dir := t.TempDir()
		if c.set != "" {
			SetAppEnv(dir, "MAX_REQUEST_BODY_BYTES", c.set)
		}
		if got := flowJSONBodyLimit(dir); got != c.want {
			t.Errorf("MAX_REQUEST_BODY_BYTES=%q: %d, want %d", c.set, got, c.want)
		}
	}

	app := expectRowsApp(t)
	SetAppEnv(app.Dir, "MAX_REQUEST_BODY_BYTES", "3145728")
	big := func(n int) string { return `{"a":"` + strings.Repeat("x", n) + `"}` }
	flow := responseValueFlow("", "      - run: respond\n        with: { body: { ok: \"${{ params.a | length }}\" } }\n")
	if rr := runProbeGHAFlow(t, app, flow, big(2<<20)); rr.Code != 200 {
		t.Errorf("a 2 MiB body under the raised limit: %d %.200s", rr.Code, rr.Body.String())
	}
	bodyTooLargeAnswer(t, "over the raised limit", runProbeGHAFlow(t, app, flow, big(3<<20)), 3<<20)
	// An async flow stores the body with its job, so it keeps the default.
	async := runProbeGHAFlow(t, app, responseValueFlow("    mode: async\n", "      - run: sql\n        with: { query: \"SELECT 1\" }\n"), big(2<<20))
	bodyTooLargeAnswer(t, "async flow", async, 1<<20)
	if !strings.Contains(async.Body.String(), "runs in the background") {
		t.Errorf("the async 413 must say why the setting does not raise it: %s", async.Body.String())
	}
}

func TestStripeSignatureReadsV1Only(t *testing.T) {
	const secret, body = "fixture-signing", `{"id":"evt"}`
	now := time.Now().Unix()
	sig := hmacHex(t, secret, []byte(fmt.Sprintf("%d.%s", now, body)))
	for scheme, want := range map[string]bool{"v1": true, "v0": false} {
		r := httptest.NewRequest("POST", "/hook", strings.NewReader(body))
		if got := verifyStripeSignature(fmt.Sprintf("t=%d,%s=%s", now, scheme, sig), secret, r); got != want {
			t.Errorf("%s-only header accepted = %v, want %v", scheme, got, want)
		}
	}
}

func TestVerifyRecipeHMACSHA512Body(t *testing.T) {
	const secret, body = "fixture-signing", `{"event":"charge"}`
	dir := verifyEnv(t, map[string]string{"HOOK_SECRET": secret})
	v := &FlowVerify{Recipe: "hmac_sha512_body", Header: "X-Partner-Signature", Secret: "{{env.HOOK_SECRET}}"}
	if err := validateFlowVerifyConfig(v, "/api/hook"); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha512.New, []byte(secret))
	mac.Write([]byte(body))
	right := hex.EncodeToString(mac.Sum(nil))
	for name, c := range map[string]struct {
		header string
		ok     bool
	}{
		"right":   {right, true},
		"wrong":   {strings.Repeat("0", len(right)), false},
		"missing": {"", false},
		"sha256":  {hmacHex(t, secret, []byte(body)), false},
	} {
		r := httptest.NewRequest("POST", "/api/hook", strings.NewReader(body))
		if c.header != "" {
			r.Header.Set("X-Partner-Signature", c.header)
		}
		if err := runVerifyRecipe(v, r, dir); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want accepted = %v", name, err, c.ok)
		}
	}
	literal := *v
	literal.Secret = "written-in-the-file"
	if err := validateFlowVerifyConfig(&literal, "/api/hook"); err == nil {
		t.Error("a secret written in the flow file must be refused")
	}
}

// The header form checks SHA-256 only; a SHA-1 sender would look like a wrong
// secret, so the log names the recipe it needs.
func TestHeaderVerifyRejectionNamesSHA1(t *testing.T) {
	r := httptest.NewRequest("POST", "/hook", nil)
	flow := &Flow{Name: "hook", Verify: "X-Partner-Signature"}
	r.Header.Set("X-Partner-Signature", "sha1=abc")
	if got := headerVerifyRejection(flow, r); !strings.Contains(got, "hmac_sha1_body") {
		t.Errorf("sha1= header: %q", got)
	}
	r.Header.Set("X-Partner-Signature", "sha256=abc")
	if got := headerVerifyRejection(flow, r); strings.Contains(got, "hmac_sha1_body") {
		t.Errorf("sha256= header: %q", got)
	}
}

func TestCheckWarnsAboutAnEmptyVerifySecret(t *testing.T) {
	const flow = `on:
  request:
    method: POST
    path: /api/hook
    auth: none
    verify:
      recipe: hmac_sha1_body
      header: X-Partner-Signature
      secret: "${{ env.HOOK_SECRET }}"
      previous_secret: "${{ env.HOOK_SECRET_OLD }}"
jobs:
  main:
    steps:
      - run: respond
        with: { body: { ok: true } }
`
	dir := t.TempDir()
	writeTestFile(t, dir, "flows/hook.yaml", flow)
	if got := flowVerifySecretWarnings(dir, ""); len(got) != 0 {
		t.Errorf("a source directory with no environment file knows no values: %v", got)
	}
	writeTestFile(t, dir, "env.yaml", "HOOK_SECRET: fixture-value\n")
	got := flowVerifySecretWarnings(dir, "")
	if len(got) != 1 || got[0].Severity != "warning" || !strings.Contains(got[0].Message, "HOOK_SECRET_OLD") {
		t.Errorf("one warning for the empty previous secret, got %v", got)
	}
	if docs := checkFindingDocs(got[0]); len(got) == 1 && docs != "verify.failure_behavior" {
		t.Errorf("docs = %q", docs)
	}
}

// `${{ request.ip }}` is the address the rate limiter counts by. No request
// field can supply it, and only a flow that reads it has it.
func TestFlowReadsTheCallersAddress(t *testing.T) {
	app := expectRowsApp(t)
	steps := `      - run: sql
        with:
          query: "INSERT INTO log (note) VALUES (:ip)"
          params: { ip: "${{ request.ip }}" }
      - run: respond
        with:
          body: { ip: "${{ request.ip }}", field: "${{ params.request.ip || 'none' }}", piped: "${{ request.ip | upper }}" }
`
	flow := responseValueFlow("", steps)
	rr := runProbeGHAFlow(t, app, flow, `{"request":{"ip":"forged"},"__benmore_request_ip":"forged"}`)
	if rr.Code != 200 || !jsonEqual(t, rr.Body.String(), `{"ip":"192.0.2.1","field":"forged","piped":"192.0.2.1"}`) {
		t.Errorf("answer: %d %s", rr.Code, rr.Body.String())
	}
	var note string
	if err := app.DB.QueryRow(`SELECT note FROM log`).Scan(&note); err != nil || note != "192.0.2.1" {
		t.Errorf("stored address %q, %v", note, err)
	}
	EnsureJobsTable(app.DB)
	rr = runProbeGHAFlow(t, app, strings.Replace(flow, "path:", "mode: async\n    path:", 1), `{}`)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("async: %d %s", rr.Code, rr.Body.String())
	}
	var payload string
	if err := app.DB.QueryRow(`SELECT payload FROM _benmore_jobs ORDER BY id DESC LIMIT 1`).Scan(&payload); err != nil || !strings.Contains(payload, "192.0.2.1") {
		t.Errorf("the job must carry the address: %s %v", payload, err)
	}
}

// A path that only other methods take answers 405 with those methods; a flow
// behind a role answers as if it were not there.
func TestFlowPathWithAnotherMethodAnswers405(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	app.Flows = []Flow{
		{Name: "a", Trigger: FlowTrigger{Type: "http", Method: "POST", Path: "/api/orders/:id/pay"}},
		{Name: "b", Trigger: FlowTrigger{Type: "http", Method: "DELETE", Path: "/api/orders/:id/pay"}},
		{Name: "c", Trigger: FlowTrigger{Type: "http", Method: "POST", Path: "/api/close-books"}, Role: "admin"},
		{Name: "d", Trigger: FlowTrigger{Type: "queue"}},
	}
	for path, allow := range map[string]string{
		"/api/orders/7/pay": "DELETE, POST",
		"/api/orders//pay":  "",
		"/api/orders/7":     "",
		"/api/close-books":  "",
	} {
		rr := httptest.NewRecorder()
		notFoundHandler(app, false)(rr, httptest.NewRequest("GET", "https://app.example.com"+path, nil))
		want := http.StatusNotFound
		if allow != "" {
			want = http.StatusMethodNotAllowed
		}
		if rr.Code != want || rr.Header().Get("Allow") != allow {
			t.Errorf("GET %s: %d Allow=%q, want %d %q", path, rr.Code, rr.Header().Get("Allow"), want, allow)
		}
		if allow != "" && !strings.Contains(rr.Body.String(), `"error":"method_not_allowed"`) {
			t.Errorf("GET %s: body %s", path, rr.Body.String())
		}
	}
}

// A respond step that chooses a server error names itself in the request's
// log row; a smaller status leaves the row alone.
func TestRespondStepNamesItsServerError(t *testing.T) {
	app := expectRowsApp(t)
	for status, want := range map[int]string{502: "answered 502", 409: ""} {
		flow := parseExpectRowsFlow(t, app, responseValueFlow("", fmt.Sprintf("      - id: down\n        run: respond\n        with: { status: %d, body: { ok: false } }\n", status)))
		slot := &requestLogSlot{}
		req := httptest.NewRequest("POST", "/api/probe", strings.NewReader("{}"))
		req = req.WithContext(context.WithValue(req.Context(), requestLogErrorKey{}, slot))
		rr := httptest.NewRecorder()
		if err := executeFlowHTTP(app, &flow, rr, req); err != nil || rr.Code != status {
			t.Fatalf("%d %v", rr.Code, err)
		}
		detail, _ := slot.read()
		if (want == "") != (detail == "") || !strings.Contains(detail, want) || want != "" && !strings.Contains(detail, "down") {
			t.Errorf("status %d: log row says %q, want %q and the step", status, detail, want)
		}
	}
}
