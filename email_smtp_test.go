//go:build !cli

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

// scriptedSMTP is a mail server that answers each command as answers says
// (keyed by the command word, "." for the end of the message; "" closes the
// connection) and OK otherwise. It returns its address.
func scriptedSMTP(t *testing.T, answers map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { ln.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		say := func(word, usual string) bool {
			answer, scripted := answers[word]
			if !scripted {
				answer = usual
			}
			if answer == "" {
				return false
			}
			fmt.Fprint(conn, answer+"\r\n")
			return strings.HasPrefix(answer, "2") || strings.HasPrefix(answer, "3")
		}
		if !say("greeting", "220 fixture") {
			return
		}
		in, inMessage := bufio.NewScanner(conn), false
		for in.Scan() {
			line := in.Text()
			word, _, _ := strings.Cut(line, " ")
			switch {
			case inMessage && line == ".":
				inMessage = false
				if !say(".", "250 taken") && answers["."] == "" {
					return
				}
			case inMessage:
			case word == "DATA":
				inMessage = say(word, "354 go on")
			case word == "QUIT":
				say(word, "221 bye")
				return
			default:
				say(word, "250 OK")
			}
		}
	}()
	return ln.Addr().String()
}

// A job may run again after a mail failure only when the server cannot have
// taken the message; once it has, a connection lost on the way out is a sent
// message and not a failure.
func TestSMTPFailuresARetryMayRepeat(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusing := closed.Addr().String()
	closed.Close()

	for _, tc := range []struct {
		name      string
		answers   map[string]string
		failed    bool
		retryable bool
	}{
		{name: "taken"},
		{name: "taken, then the connection drops", answers: map[string]string{"QUIT": ""}},
		{name: "server busy at the greeting", answers: map[string]string{"greeting": "421 try later"}, failed: true, retryable: true},
		{name: "mailbox busy", answers: map[string]string{"RCPT": "450 mailbox busy"}, failed: true, retryable: true},
		{name: "message put off", answers: map[string]string{".": "451 try later"}, failed: true, retryable: true},
		{name: "no such mailbox", answers: map[string]string{"RCPT": "550 no such user"}, failed: true},
		{name: "message refused", answers: map[string]string{".": "554 refused"}, failed: true},
		{name: "connection lost while the message is being taken", answers: map[string]string{".": ""}, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := scriptedSMTP(t, tc.answers)
			err := deliverSMTP(addr, nil, "a@fixturemail.alt", []string{"b@fixturemail.alt"}, []byte("Subject: hi\r\n\r\nhello\r\n"))
			if (err != nil) != tc.failed || flowFailureRetryable(err) != tc.retryable {
				t.Errorf("err = %v, retryable = %v; want failed %v, retryable %v", err, flowFailureRetryable(err), tc.failed, tc.retryable)
			}
		})
	}
	if err := deliverSMTP(refusing, nil, "a@fixturemail.alt", []string{"b@fixturemail.alt"}, nil); err == nil || !flowFailureRetryable(err) {
		t.Errorf("a server that is not there: %v, want a retryable failure", err)
	}
}

// The same rule for a text message: an answer that says nothing was sent may
// be tried again, one that leaves it open may not.
func TestSMSWebhookFailuresARetryMayRepeat(t *testing.T) {
	app, cleanup := newTestApp(t)
	defer cleanup()
	SetAppEnv(app.Dir, "SMS_WEBHOOK_URL", "https://8.8.8.8/sms")
	saved := smsHTTPClient
	t.Cleanup(func() { smsHTTPClient = saved })
	send := func(status int, failure error) error {
		smsHTTPClient = &http.Client{Transport: apiStatusRoundTripper(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, failure
		})}
		return sendSMSWebhook(app.Dir, "+14155550100", "hi", "")
	}
	for status, retryable := range map[int]bool{429: true, 503: true, 400: false, 502: false, 504: false} {
		if err := send(status, nil); err == nil || flowFailureRetryable(err) != retryable {
			t.Errorf("status %d: %v, retryable %v; want %v", status, err, flowFailureRetryable(err), retryable)
		}
	}
	if err := send(0, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}); !flowFailureRetryable(err) {
		t.Errorf("a refused connection: %v, want retryable", err)
	}
	if err := send(0, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}); flowFailureRetryable(err) {
		t.Errorf("a connection lost after the request was sent: %v, want not retryable", err)
	}
}
