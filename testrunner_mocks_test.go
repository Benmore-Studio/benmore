//go:build !cli

package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

const mockedPaymentFlow = `name: pay
on:
  request: { method: POST, path: /api/pay/:amount }
jobs:
  go:
    steps:
      - id: charge
        run: api
        with: { method: POST, url: "https://api.pay.example/v1/charges?key=k1", json: { amount: "${{ params.amount }}", currency: usd } }
      - run: respond
        with: { status: 200, json: { charge: "${{ steps.charge.outputs.json.id }}" } }
`

// `mock_api` answers a flow's calls inside the test, checks what was sent, and
// fails the test for a call it does not answer. Nothing leaves the process,
// so the host needs no DNS entry.
func TestAppTestMockAPI(t *testing.T) {
	old := outboundLookupIP
	t.Cleanup(func() { outboundLookupIP = old })
	outboundLookupIP = func(context.Context, string) ([]net.IP, error) { return nil, errors.New("no such host") }

	const run = "  as_user: \"a@example.com\"\n  steps:\n    - api: \"POST /api/pay/42\"\n"
	const answer = "{url: \"https://api.pay.example/v1/charges\", method: post, json: {id: ch_1}"
	dir := truthTestApp(t, map[string]string{"pay.yaml": "" +
		"paid:\n  mock_api: [" + answer + ", expect: {contains: usd, json: {amount: \"42\"}}}]\n" + run + "      expect: {status: 200, json: {charge: ch_1}}\n" +
		"wrong_body:\n  mock_api: [" + answer + ", expect: {json: {amount: \"43\"}}}]\n" + run + "      expect: {status: 200}\n" +
		"unmocked:\n  mock_api: [{url: \"https://api.pay.example/v1/refunds\", json: {}}]\n" + run + "      expect: {status: 502}\n" +
		"never_called:\n  mock_api: [" + answer + "}, {url: \"https://api.pay.example/v1/refunds\", expect: {contains: x}}]\n" + run + "      expect: {status: 200}\n" +
		"refused_by_the_service:\n  mock_api: [{url: \"https://api.pay.example/\", status: 402, body: declined}]\n" + run + "      expect: {status_in: [500, 502]}\n" +
		"no_url:\n  mock_api: [{method: POST}]\n" + run +
		"misspelled:\n  mock_api: [{url: \"https://api.pay.example/\", statuss: 402}]\n" + run,
	})
	writeTestFile(t, dir, "flows/pay.yaml", mockedPaymentFlow)
	got := truthTestResults(t, dir)
	for name, want := range map[string]string{
		"paid":                   "",
		"refused_by_the_service": "",
		"wrong_body":             "JSON field 'amount': expected '43', got '42'",
		"unmocked":               "the app called POST https://api.pay.example/v1/charges, which no `mock_api` entry answers",
		"never_called":           "`mock_api` entry 2 (https://api.pay.example/v1/refunds) was never called",
		"no_url":                 "`mock_api` entry 1 has no `url:`",
		"misspelled":             "unknown key `statuss` in mock_api entry 1 (did you mean `status`?)",
	} {
		r, ok := got["pay/"+name]
		if !ok || r.Pass != (want == "") || !strings.Contains(r.Message, want) {
			t.Errorf("%s: %+v, want %q", name, r, want)
		}
	}
	if strings.Contains(got["pay/unmocked"].Message, "k1") {
		t.Errorf("the message holds the call's query: %s", got["pay/unmocked"].Message)
	}
}

// Mocks do not open a private address, and end with their test.
func TestMockAPIKeepsThePrivateAddressRule(t *testing.T) {
	app := &App{}
	done := installOutboundMocks(app, []AppTestAPIMock{{URL: "http://127.0.0.1/"}})
	if app.outboundRefusal("http://127.0.0.1/x") == nil || app.outboundRefusal("http://10.0.0.1/x") == nil {
		t.Error("a private address is allowed while mocks are installed")
	}
	done()
	if (&FlowContext{App: app}).outboundClient() != nil {
		t.Error("the mocks outlive their test")
	}
}
