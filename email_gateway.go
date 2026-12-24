//go:build !cli

package main

// Email gateway client. The gateway keeps provider credentials out of
// application processes. Standalone apps use their configured provider
// when no gateway is available.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// emailGatewaySocketPath returns the configured email gateway socket.
func emailGatewaySocketPath() string {
	if p := strings.TrimSpace(os.Getenv("BENMORE_EMAIL_SOCKET")); p != "" {
		return p
	}
	return defaultEmailSocket
}

// emailGatewayReq may omit From to use the configured default sender.
type emailGatewayReq struct {
	From           string   `json:"from,omitempty"`
	To             []string `json:"to"`
	CC             []string `json:"cc,omitempty"`
	BCC            []string `json:"bcc,omitempty"`
	ReplyTo        string   `json:"reply_to,omitempty"`
	Subject        string   `json:"subject"`
	HTML           string   `json:"html,omitempty"`
	Text           string   `json:"text,omitempty"`
	UnsubscribeURL string   `json:"unsubscribe_url,omitempty"`
	// OneClick requests the RFC 8058 List-Unsubscribe-Post header.
	OneClick bool `json:"unsubscribe_one_click,omitempty"`
	// Base64 attachments count toward the request size limit.
	Attachments []EmailAttachment `json:"attachments,omitempty"`
	// An app name alone never authorizes sending on behalf of another app.
	App string `json:"app,omitempty"`
	// Stream marks mail to an address nobody has confirmed. A caller that
	// sends no mark, or another value, sends ordinary mail.
	Stream mailStream `json:"stream,omitempty"`
}

// emailGatewayResp is the response to a send request.
type emailGatewayResp struct {
	MessageID string `json:"message_id,omitempty"`
	From      string `json:"from,omitempty"` // the resolved from-address actually used
	Error     string `json:"error,omitempty"`
	// Transient says that nothing was sent and a later try can succeed.
	Transient bool `json:"transient,omitempty"`
}

// emailGatewayReachable reports whether the broker socket exists - the
// cheap feature-detect email.go uses before attempting the gateway.
func emailGatewayReachable() bool {
	_, err := os.Stat(emailGatewaySocketPath())
	return err == nil
}

// requestGatewayEmailSend dials the broker and performs one send.
// Errors are returned verbatim - the broker writes precise, actionable
// messages (unauthorized from-domain, quota exceeded, suppressed
// recipient, paused app) that must reach the hook/flow audit log intact.
func requestGatewayEmailSend(req emailGatewayReq) (*emailGatewayResp, error) {
	conn, err := net.DialTimeout("unix", emailGatewaySocketPath(), 3*time.Second)
	if err != nil {
		return nil, messageCallError(err)
	}
	defer conn.Close()
	// Allow time for the provider to accept the message.
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		uc.CloseWrite() // signal EOF so the broker's decoder returns
	}
	var resp emailGatewayResp
	if err := json.NewDecoder(io.LimitReader(conn, 64<<10)).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		err := fmt.Errorf("platform email: %s", resp.Error)
		if resp.Transient {
			return nil, flowTransientError{err}
		}
		return nil, err
	}
	return &resp, nil
}
