//go:build !cli

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAIGateway stands in for the platform's AI service: answer decides each
// reply, and the returned func gives the last request.
func fakeAIGateway(t *testing.T, answer func(aiGatewayReq) aiGatewayResp) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ai") // unix socket paths are short
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENMORE_AI_SOCKET", ln.Addr().String())
	t.Cleanup(func() { ln.Close(); os.RemoveAll(dir) })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req aiGatewayReq
				if err := json.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				json.NewEncoder(conn).Encode(answer(req))
			}()
		}
	}()
}

// Outside Benmore hosting the step says so, a hipaa app never reaches the
// service, a value that is missing is not asked about, and a call that is over
// its time is ended on both sides.
func TestAIStepStopsBeforeOrDuringTheCall(t *testing.T) {
	app := &App{Dir: t.TempDir(), Design: &DesignConfig{}}
	step := func(prompt string) *FlowStep {
		return &FlowStep{Name: "a", Type: "ai", AI: withToAI(map[string]any{"prompt": prompt})}
	}
	newCtx := func() *FlowContext { return &FlowContext{App: app, Data: map[string]any{"q": "hi"}} }

	t.Setenv("BENMORE_AI_SOCKET", "/tmp/benmore-no-such.sock")
	if err := execStepAI(newCtx(), step("hi")); err == nil || !strings.Contains(err.Error(), "this server has no AI service") || flowFailureRetryable(err) {
		t.Errorf("no service: %v", err)
	}

	closed := make(chan error, 1)
	calls := 0
	fakeAIGateway(t, func(aiGatewayReq) aiGatewayResp { calls++; return aiGatewayResp{Stop: aiStopComplete} })
	if err := execStepAI(newCtx(), step("${{ steps.gone.outputs.text }}")); err == nil || calls != 0 {
		t.Errorf("a missing value: %v, %d calls", err, calls)
	}
	app.Design.Compliance = complianceHIPAA
	if err := execStepAI(newCtx(), step("hi")); err == nil || !strings.Contains(err.Error(), "hipaa") || calls != 0 {
		t.Errorf("hipaa: %v, %d calls", err, calls)
	}
	app.Design.Compliance = ""

	dir, err := os.MkdirTemp("", "ai")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("BENMORE_AI_SOCKET", ln.Addr().String())
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_, err = io.Copy(io.Discard, conn) // ends when the app hangs up
			conn.Close()
		}
		closed <- err
	}()
	slow := step("hi")
	slow.Timeout = 100 * time.Millisecond
	if err := execStepAI(newCtx(), slow); err == nil || !strings.Contains(err.Error(), "time limit") || !flowFailureRetryable(err) {
		t.Errorf("too slow: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the service was not hung up on")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := requestGatewayAI(ctx, aiGatewayReq{}); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that left: %v", err)
	}
}

func TestAIStepIsCheckedWhenWritten(t *testing.T) {
	const head = "on:\n  request: { method: POST, path: /api/a, auth: required, rate_limit: 5/hour per user }\njobs:\n  a:\n    steps:\n"
	flow := func(with string) string {
		return head + "      - id: a\n        run: ai\n        with: " + with + "\n      - run: respond\n        with: { json: { a: \"${{ steps.a.outputs.text }}\" } }\n"
	}
	for _, with := range []string{
		`{ prompt: "hi" }`,
		`{ model: best, system: "Be short.", prompt: "${{ params.q }}", max_tokens: 1000, timeout: 20s }`,
		`{ messages: "${{ params.history }}", prompt: "hi" }`,
		`{ messages: [{ role: user, content: "hi" }, { role: assistant, content: "yes" }, { role: user, content: "${{ params.q }}" }] }`,
		`{ prompt: "hi", schema: { type: object, properties: { tags: { type: array, minItems: 1, items: { type: string } } } } }`,
	} {
		if msg := ValidateOnWrite("flows/a.yaml", flow(with)); msg != "" {
			t.Errorf("%s is refused: %s", with, msg)
		}
	}
	for with, want := range map[string]string{
		`{ model: fast }`:                                                    "needs `with.prompt`",
		`{ prompt: "" }`:                                                     "`with.prompt` must be text",
		`{ prompt: "hi", model: claude-opus }`:                               "must be fast, standard or best",
		`{ prompt: "hi", model: "${{ params.m }}" }`:                         "must be fast, standard or best",
		`{ prompt: "hi", max_tokens: 50 }`:                                   "from 1000 to 16000",
		`{ prompt: "hi", max_tokens: 99999 }`:                                "from 1000 to 16000",
		`{ messages: "hi" }`:                                                 "a reference to one",
		`{ messages: [{ role: system, content: "x" }] }`:                     "Instructions belong in `with.system`",
		`{ prompt: "hi", temperature: 1 }`:                                   "temperature",
		`{ prompt: "hi", schema: "object" }`:                                 "must be a JSON Schema",
		`{ prompt: "hi", schema: { type: array, items: { type: string } } }`: "`type: object`",
		`{ prompt: "hi", schema: { type: object } }`:                         "without `properties:`",
		`{ prompt: "hi", schema: { type: object, properties: { n: { type: integer, maximum: 5 } } } }`:                "`with.schema`.n uses `maximum`",
		`{ prompt: "hi", schema: { type: object, properties: { n: { type: string, enum: ["${{ params.q }}"] } } } }`:  "takes no `${{ }}` reference",
		`{ prompt: "hi", schema: { type: object, additionalProperties: true, properties: { n: { type: string } } } }`: "can only be false",
	} {
		if msg := ValidateOnWrite("flows/a.yaml", flow(with)); !strings.Contains(msg, want) {
			t.Errorf("%s: %q does not say %q", with, msg, want)
		}
	}
	unlimited := strings.Replace(flow(`{ prompt: "hi" }`), ", rate_limit: 5/hour per user", "", 1)
	if msg := ValidateOnWrite("flows/a.yaml", unlimited); !strings.Contains(msg, "on.request.rate_limit") || !strings.Contains(msg, `api(at:"ai.limits")`) {
		t.Errorf("without a rate limit: %s", msg)
	}
	nested := strings.Replace(unlimited, "      - id: a\n        run: ai\n        with: { prompt: \"hi\" }\n", "      - if: ${{ params.q }}\n        steps:\n          - id: a\n            run: ai\n            with: { prompt: \"hi\" }\n", 1)
	if msg := ValidateOnWrite("flows/a.yaml", nested); !strings.Contains(msg, "on.request.rate_limit") {
		t.Errorf("a nested step without a rate limit: %s", msg)
	}

	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", "name: Clinic\ncompliance: hipaa\nauth: { enabled: true }\n")
	if msg := ValidateOnWriteIn(dir, "flows/a.yaml", flow(`{ prompt: "hi" }`)); !strings.Contains(msg, "compliance: hipaa") || !strings.Contains(msg, `api(at:"ai.limits")`) {
		t.Errorf("hipaa: %s", msg)
	}
	if msg := hipaaAIStepProblem(dir, "flows/a.yaml", head+"      - run: respond\n        with: { json: { said: true } }\n"); msg != "" {
		t.Errorf("a flow without the step: %s", msg)
	}
}
