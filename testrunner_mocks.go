//go:build !cli

package main

// `mock_api:` in a test file: answers for the calls the app's flows make to
// other services, so a payment or mail flow is tested without that service
// and without a fake one deployed. While such a test runs, the outbound
// calls of `run: api`, `run: webhook` and `run: proxy` steps, and the token
// exchange of a signing recipe, go to the test's list and never to the
// network. A call the list does not answer fails the test.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"
	"sync"
)

// AppTestAPIMock answers the calls to one address.
type AppTestAPIMock struct {
	URL    string               `yaml:"url"`    // the start of the address, scheme and host included
	Method string               `yaml:"method"` // any method when empty
	Status int                  `yaml:"status"` // 200 when 0
	JSON   any                  `yaml:"json"`
	Body   string               `yaml:"body"`
	Expect AppTestAPIMockExpect `yaml:"expect"`
}

// AppTestAPIMockExpect is what the calls an entry answers must have sent. An
// entry with one must also be called.
type AppTestAPIMockExpect struct {
	Contains any            `yaml:"contains"` // text, or a list of text
	JSON     map[string]any `yaml:"json"`     // {path: value} of a JSON body
}

func (e AppTestAPIMockExpect) set() bool {
	return len(expectContains(e.Contains)) > 0 || len(e.JSON) > 0
}

// problem says why an entry cannot be used as written, naming its key.
func (m AppTestAPIMock) problem() (key, text string) {
	u, err := neturl.Parse(m.URL)
	switch {
	case m.URL == "":
		return "url", "has no `url:`"
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
		return "url", "needs a `url:` that starts with https:// or http:// and names a host"
	case m.JSON != nil && m.Body != "":
		return "body", "has both `json:` and `body:`; keep one"
	case m.Status != 0 && (m.Status < 200 || m.Status > 599):
		return "status", "has a `status:` outside 200 to 599"
	}
	if _, err := json.Marshal(m.JSON); err != nil {
		return "json", "has a `json:` value that is not JSON (a key must be text)"
	}
	if what := appTestTextListProblem(m.Expect.Contains); what != "" {
		return "contains", "has an `expect.contains` that holds " + what + "; it takes text or a list of text"
	}
	return "", ""
}

func (m AppTestAPIMock) answers(req *http.Request) bool {
	return (m.Method == "" || strings.EqualFold(m.Method, req.Method)) && strings.HasPrefix(req.URL.String(), m.URL)
}

func (m AppTestAPIMock) label() string {
	if m.Method == "" {
		return m.URL
	}
	return strings.ToUpper(m.Method) + " " + m.URL
}

// testOutboundMocks answers one test's calls and keeps what was wrong with
// them. Calls come from the request and from background jobs at once.
type testOutboundMocks struct {
	mocks []AppTestAPIMock

	mu       sync.Mutex
	called   map[int]bool
	circuits map[string]bool // breakers the calls may have opened
	problems []string
	app      *App
}

// installOutboundMocks routes the app's flow calls to tc's list until finish
// is called, which returns what failed: a call no entry answers, a body that
// was not as expected, an expected call that did not come.
func installOutboundMocks(app *App, mocks []AppTestAPIMock) (finish func() []string) {
	if len(mocks) == 0 {
		return func() []string { return nil }
	}
	t := &testOutboundMocks{mocks: mocks, called: map[int]bool{}, circuits: map[string]bool{}, app: app}
	app.testOutbound.Store(&http.Client{Transport: t})
	return func() []string {
		app.testOutbound.Store(nil)
		t.mu.Lock()
		defer t.mu.Unlock()
		// A mocked 500 says nothing about the service: the next test starts
		// with a closed circuit.
		for circuit := range t.circuits {
			RecordSuccess(circuit)
		}
		for i, m := range t.mocks {
			if m.Expect.set() && !t.called[i] {
				t.problems = append(t.problems, fmt.Sprintf("`mock_api` entry %d (%s) was never called", i+1, m.label()))
			}
		}
		return t.problems
	}
}

func (t *testOutboundMocks) report(problem string) {
	if !slices.Contains(t.problems, problem) {
		t.problems = append(t.problems, problem)
	}
}

func (t *testOutboundMocks) RoundTrip(req *http.Request) (*http.Response, error) {
	var sent []byte
	if req.Body != nil {
		var err error
		sent, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.circuits[circuitKey(t.app, req.URL.String())] = true
	i := slices.IndexFunc(t.mocks, func(m AppTestAPIMock) bool { return m.answers(req) })
	if i < 0 {
		// Without the query, which can hold a key.
		call := req.Method + " " + req.URL.Scheme + "://" + req.URL.Host + req.URL.EscapedPath()
		t.report("the app called " + call + ", which no `mock_api` entry answers")
		return nil, fmt.Errorf("no `mock_api` entry answers %s", call)
	}
	mock := t.mocks[i]
	t.called[i] = true
	if mock.Expect.set() {
		sentAs := checkAssertions("", &http.Response{StatusCode: 200}, sent, AppTestExpect{Contains: mock.Expect.Contains, JSONField: mock.Expect.JSON}, 0)
		if !sentAs.Pass {
			t.report(fmt.Sprintf("`mock_api` entry %d (%s), the body sent: %s", i+1, mock.label(), strings.Replace(sentAs.Message, "Response is not", "it is not", 1)))
		}
	}
	status, contentType, body := mock.Status, "text/plain; charset=utf-8", []byte(mock.Body)
	if status == 0 {
		status = http.StatusOK
	}
	if mock.JSON != nil {
		contentType = "application/json"
		body, _ = json.Marshal(mock.JSON) // checked when the test was read
	}
	return &http.Response{
		StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {contentType}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: req,
	}, nil
}

// outboundClient is the client a flow step's calls use: the run's own (Go
// tests), else the running `mock_api` test's, else nil for the strict client.
func (ctx *FlowContext) outboundClient() *http.Client {
	if ctx.apiClient != nil || ctx.App == nil {
		return ctx.apiClient
	}
	return ctx.App.testOutbound.Load()
}

// outboundRefusal is outboundURLCheck for a flow step's call. While a
// `mock_api` test runs no call leaves the process, so a host that has no DNS
// answer is not refused; a private address is, as always.
func (app *App) outboundRefusal(rawURL string) error {
	err := outboundURLCheck(rawURL)
	if errors.Is(err, errOutboundUnresolved) && app != nil && app.testOutbound.Load() != nil {
		return nil
	}
	return err
}
