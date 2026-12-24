//go:build !cli

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const copiesFlow = `on:
  request: { method: POST, path: /api/mail }
jobs:
  send:
    steps:
      - run: email
        with:
          to: "${{ params.to }}"
          cc: "${{ params.cc }}"
          bcc: "${{ params.bcc }}"
          subject: "${{ params.subject | default:'Workflow notice' }}"
          text: "Review is ready."
          unsubscribe_url: "${{ params.unsubscribe_url | default:'' }}"
          unsubscribe_one_click: "${{ params.one_click | default:false }}"
      - run: respond
        with: { status: 200, body: { ok: true } }
`

type smtpReceipt struct {
	recipients []string
	message    []byte
	err        error
}

func captureSMTP(t *testing.T, app *App) <-chan smtpReceipt {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	SetAppEnv(app.Dir, "SMTP_HOST", host)
	SetAppEnv(app.Dir, "SMTP_PORT", port)
	SetAppEnv(app.Dir, "SMTP_USER", "sender@fixturemail.alt")
	SetAppEnv(app.Dir, "SMTP_PASS", "fixture-only")
	SetAppEnv(app.Dir, "SMTP_FROM", "Workflow <sender@fixturemail.alt>")
	t.Setenv("BENMORE_EMAIL_SOCKET", app.Dir+"/absent-socket")
	t.Setenv("BENMORE_APP_NAME", "")
	done := make(chan smtpReceipt, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- smtpReceipt{err: err}
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := textproto.NewReader(bufio.NewReader(conn))
		var receipt smtpReceipt
		fmt.Fprint(conn, "220 fixture SMTP\r\n")
		for {
			line, err := r.ReadLine()
			if err != nil {
				receipt.err = err
				done <- receipt
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				fmt.Fprint(conn, "250-fixture\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(line, "AUTH"):
				fmt.Fprint(conn, "235 authenticated\r\n")
			case strings.HasPrefix(line, "MAIL"):
				fmt.Fprint(conn, "250 OK\r\n")
			case strings.HasPrefix(line, "RCPT TO:"):
				receipt.recipients = append(receipt.recipients, strings.TrimPrefix(line, "RCPT TO:"))
				fmt.Fprint(conn, "250 OK\r\n")
			case line == "DATA":
				fmt.Fprint(conn, "354 continue\r\n")
				receipt.message, receipt.err = r.ReadDotBytes()
				fmt.Fprint(conn, "250 accepted\r\n")
			case line == "QUIT":
				fmt.Fprint(conn, "221 bye\r\n")
				done <- receipt
				return
			default:
				fmt.Fprint(conn, "500 unsupported\r\n")
			}
		}
	}()
	return done
}

// User story: an operator copies a colleague, privately copies records, and opts
// into one-click unsubscribe; actual SMTP receives all three but exposes only CC.
func TestEmailCopiesSMTPUserStory(t *testing.T) {
	for _, attachment := range []bool{false, true} {
		for _, oneClick := range []bool{false, true} {
			t.Run(fmt.Sprintf("attachment=%v/one_click=%v", attachment, oneClick), func(t *testing.T) {
				app, cleanup := newTestApp(t)
				defer cleanup()
				receipt := captureSMTP(t, app)
				flow := copiesFlow
				if attachment {
					flow = strings.Replace(flow, "          subject:", "          attachments:\n            - filename: notice.txt\n              content: aGVsbG8=\n          subject:", 1)
				}
				if problem := ValidateOnWriteIn(app.Dir, "flows/mail.yaml", flow); problem != "" {
					t.Fatalf("mail source refused: %s", problem)
				}
				unsubscribeURL := "https://app.fixturemail.alt/unsubscribe?token=signed"
				cc, bcc := "colleague@fixturemail.alt", "private@fixturemail.alt"
				wantRecipients := "<reader@fixturemail.alt>,<colleague@fixturemail.alt>,<private@fixturemail.alt>"
				if oneClick {
					cc, bcc = "", ""
					wantRecipients = "<reader@fixturemail.alt>"
				}
				if !oneClick {
					unsubscribeURL += "#confirmation"
				}
				input, _ := json.Marshal(map[string]any{"to": "reader@fixturemail.alt", "cc": cc, "bcc": bcc, "unsubscribe_url": unsubscribeURL, "one_click": oneClick})
				rr := runProbeGHAFlow(t, app, flow, string(input))
				if rr.Code != 200 {
					t.Fatalf("flow %d: %s", rr.Code, rr.Body.String())
				}
				got := <-receipt
				if got.err != nil {
					t.Fatal(got.err)
				}
				if strings.Join(got.recipients, ",") != wantRecipients {
					t.Fatalf("envelope recipients: %v", got.recipients)
				}
				msg, err := mail.ReadMessage(strings.NewReader(string(got.message)))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(msg.Header.Get("Cc"), "colleague@fixturemail.alt") == oneClick || strings.Contains(string(got.message), "private@fixturemail.alt") || msg.Header.Get("Bcc") != "" {
					t.Fatal("CC header or BCC secrecy mismatch")
				}
				if (msg.Header.Get("List-Unsubscribe-Post") == "List-Unsubscribe=One-Click") != oneClick {
					t.Fatalf("wrong one-click header: %v", msg.Header)
				}
			})
		}
	}
}

// User story: request-controlled recipients cannot expand the authored audience.
func TestEmailCopiesRejectedBeforeDeliveryUserStory(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	sent := fakeEmailGateway(t)
	for _, replacement := range []struct{ old, bad string }{
		{`cc: "${{ params.cc }}"`, "cc: [reader@fixturemail.alt]"},
		{`bcc: "${{ params.bcc }}"`, "bcc: 42"},
		{`unsubscribe_one_click: "${{ params.one_click | default:false }}"`, "unsubscribe_one_click: yes"},
	} {
		if problem := ValidateOnWriteIn(app.Dir, "flows/mail.yaml", strings.Replace(copiesFlow, replacement.old, replacement.bad, 1)); problem == "" {
			t.Fatalf("unsafe mail source accepted: %s", replacement.bad)
		}
	}
	for _, invalidURL := range []string{"https://app.fixturemail.alt/u#token=signed", "https://person:secret@app.fixturemail.alt/u"} {
		source := strings.Replace(copiesFlow, `unsubscribe_one_click: "${{ params.one_click | default:false }}"`, "unsubscribe_one_click: true", 1)
		source = strings.Replace(source, `unsubscribe_url: "${{ params.unsubscribe_url | default:'' }}"`, `unsubscribe_url: "`+invalidURL+`"`, 1)
		if problem := ValidateOnWriteIn(app.Dir, "flows/mail.yaml", source); problem == "" {
			t.Fatalf("unsafe one-click source accepted: %s", invalidURL)
		}
	}
	staticMulti := strings.Replace(copiesFlow, `unsubscribe_one_click: "${{ params.one_click | default:false }}"`, "unsubscribe_one_click: true", 1)
	staticMulti = strings.Replace(staticMulti, `to: "${{ params.to }}"`, "to: reader@fixturemail.alt", 1)
	staticMulti = strings.Replace(staticMulti, `cc: "${{ params.cc }}"`, "cc: colleague@fixturemail.alt", 1)
	staticMulti = strings.Replace(staticMulti, `bcc: "${{ params.bcc }}"`, "bcc: private@fixturemail.alt", 1)
	if problem := ValidateOnWriteIn(app.Dir, "flows/mail.yaml", staticMulti); !strings.Contains(problem, "exactly one recipient") {
		t.Fatalf("static multi-recipient one-click source accepted: %s", problem)
	}
	for _, change := range []map[string]any{
		{"cc": "a@fixturemail.alt,b@fixturemail.alt"}, {"bcc": "a@fixturemail.alt,b@fixturemail.alt"},
		{"cc": "a@fixturemail.alt\r\nBcc: outsider@fixturemail.alt"},
		{"subject": "Notice\r\nBcc: outsider@fixturemail.alt"},
		{"cc": strings.Repeat("a", 254) + "@fixturemail.alt"},
		{"bcc": strings.Repeat("N", 510) + " <private@fixturemail.alt>"},
		{"one_click": true, "unsubscribe_url": "http://app.fixturemail.alt/u"},
		{"one_click": true, "unsubscribe_url": "https://app.fixturemail.alt/u#token=signed"},
		{"one_click": true, "unsubscribe_url": "https://person:secret@app.fixturemail.alt/u"},
		{"one_click": true, "unsubscribe_url": "https://:443/u"},
		{"one_click": true, "unsubscribe_url": ""}, {"one_click": "yes"},
	} {
		input := map[string]any{"to": "reader@fixturemail.alt", "cc": "colleague@fixturemail.alt", "bcc": "private@fixturemail.alt", "one_click": false}
		for k, v := range change {
			input[k] = v
		}
		raw, _ := json.Marshal(input)
		rr := runProbeGHAFlow(t, app, copiesFlow, string(raw))
		if rr.Code < 400 {
			t.Fatalf("invalid request sent: %v => %d %s", change, rr.Code, rr.Body.String())
		}
	}
	input, _ := json.Marshal(map[string]any{"to": "reader@fixturemail.alt", "cc": strings.TrimSuffix(strings.Repeat("copy@fixturemail.alt,", 50), ","), "bcc": "private@fixturemail.alt"})
	rr := runProbeGHAFlow(t, app, strings.Replace(copiesFlow, "params.cc }}", "params.cc | recipients }}", 1), string(input))
	if rr.Code < 400 {
		t.Fatal("combined recipient cap bypassed")
	}
	if len(sent()) != 0 {
		t.Fatal("rejected request reached gateway")
	}
}

// Existing root flows use the typed compatibility loader. Exercise the file that production loads through actual SMTP.
func TestEmailCopiesLoadedLegacyUserStory(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	receipt := captureSMTP(t, app)
	source := `notice:
  trigger: POST /api/notice
  steps:
    - email:
        to: reader@fixturemail.alt
        cc: colleague@fixturemail.alt
        bcc: private@fixturemail.alt
        subject: Workflow notice
        text: Review is ready.
        unsubscribe_url: https://app.fixturemail.alt/u
        unsubscribe_one_click: false
    - respond:
        status: 200
        body: accepted
`
	if err := os.WriteFile(filepath.Join(app.Dir, "flows.yaml"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	flows, err := loadFlowsChecked(app.Dir, true)
	if err != nil || len(flows) != 1 {
		t.Fatalf("legacy file load: %v (%d flows)", err, len(flows))
	}
	req := httptest.NewRequest("POST", "/api/notice", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	executeFlowHTTP(app, &flows[0], rr, req)
	if rr.Code != 200 {
		t.Fatalf("legacy file flow %d: %s", rr.Code, rr.Body.String())
	}
	got := <-receipt
	if got.err != nil {
		t.Fatal(got.err)
	}
	if len(got.recipients) != 3 || !strings.Contains(string(got.message), "Cc: colleague@fixturemail.alt") || strings.Contains(string(got.message), "List-Unsubscribe-Post: List-Unsubscribe=One-Click") || strings.Contains(string(got.message), "private@fixturemail.alt") {
		t.Fatalf("loaded legacy transport lost fields: %v", got.recipients)
	}
}

func TestEmailOneClickLegacyUserStory(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	receipt := captureSMTP(t, app)
	source := `notice:
  trigger: POST /api/notice
  steps:
    - email:
      to: reader@fixturemail.alt
      subject: Workflow notice
      text: Review is ready.
      unsubscribe_url: https://app.fixturemail.alt/u?token=reader-token
      unsubscribe_one_click: true
    - respond:
      status: 200
      body: accepted
`
	source = strings.ReplaceAll(source, "      ", "        ")
	if err := os.WriteFile(filepath.Join(app.Dir, "flows.yaml"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	flows, err := loadFlowsChecked(app.Dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 {
		t.Fatalf("flow count %d", len(flows))
	}
	req := httptest.NewRequest("POST", "/api/notice", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	executeFlowHTTP(app, &flows[0], rr, req)
	if rr.Code != 200 {
		t.Fatalf("flow %d: %s", rr.Code, rr.Body.String())
	}
	got := <-receipt
	if got.err != nil {
		t.Fatal(got.err)
	}
	if len(got.recipients) != 1 || !strings.Contains(string(got.message), "List-Unsubscribe-Post: List-Unsubscribe=One-Click") {
		t.Fatalf("single-recipient one-click lost: %v", got.recipients)
	}
}

// EMAIL_REDIRECT_TO sends a development instance's mail to one inbox. It has
// no effect on production or outside a hosted instance, and a bad value stops
// the send instead of mailing the real recipients.
func TestEmailRedirectOnDevelopmentOnly(t *testing.T) {
	opts := EmailOpts{To: "Reader <reader@fixturemail.alt>", CC: "second@fixturemail.alt", BCC: "third@fixturemail.alt", Subject: "Notice", BodyText: "hi"}
	for _, tc := range []struct {
		name, instance, value string
		to                    string
		copies                bool
		subject, refused      string
	}{
		{"development", "shop-dev", "owner@fixturemail.alt", "owner@fixturemail.alt", false, "[to: reader@fixturemail.alt +2] Notice", ""},
		{"production ignores it", "shop", "owner@fixturemail.alt", `"Reader" <reader@fixturemail.alt>`, true, "Notice", ""},
		{"self-hosted ignores it", "", "owner@fixturemail.alt", `"Reader" <reader@fixturemail.alt>`, true, "Notice", ""},
		{"unset", "shop-dev", "", `"Reader" <reader@fixturemail.alt>`, true, "Notice", ""},
		{"two addresses", "shop-dev", "a@fixturemail.alt, b@fixturemail.alt", "", false, "", "EMAIL_REDIRECT_TO must be one email address"},
		{"not an address", "shop-dev", "owner", "", false, "", "EMAIL_REDIRECT_TO must be one email address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, cleanup := newTestApp(t)
			defer cleanup()
			sent := fakeEmailGateway(t)
			t.Setenv("BENMORE_APP_NAME", tc.instance)
			SetAppEnv(app.Dir, emailRedirectKey, tc.value)
			err := SendEmailOpts(app.Dir, opts)
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) || len(sent()) != 0 {
					t.Fatalf("err=%v, sent=%v", err, sent())
				}
				return
			}
			got := sent()
			if err != nil || len(got) != 1 {
				t.Fatalf("err=%v, sent=%v", err, got)
			}
			if to := fmt.Sprint(got[0]["to"]); to != "["+tc.to+"]" {
				t.Errorf("to = %s", to)
			}
			if copies := got[0]["cc"] != nil || got[0]["bcc"] != nil; copies != tc.copies {
				t.Errorf("copies sent = %v: %v", copies, got[0])
			}
			if got[0]["subject"] != tc.subject {
				t.Errorf("subject = %q", got[0]["subject"])
			}
		})
	}
	// The original recipients are still checked.
	app, cleanup := newTestApp(t)
	defer cleanup()
	fakeEmailGateway(t)
	t.Setenv("BENMORE_APP_NAME", "shop-dev")
	SetAppEnv(app.Dir, emailRedirectKey, "owner@fixturemail.alt")
	if err := SendEmailOpts(app.Dir, EmailOpts{To: "not an address", Subject: "x", BodyText: "x"}); err == nil {
		t.Error("a malformed recipient was accepted because of the redirect")
	}
}
