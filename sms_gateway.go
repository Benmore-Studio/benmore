//go:build !cli

package main

// SMS gateway client. Standalone apps use their configured provider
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

func smsGatewaySocketPath() string {
	if p := strings.TrimSpace(os.Getenv("BENMORE_SMS_SOCKET")); p != "" {
		return p
	}
	return defaultSMSSocket
}

// smsGatewayReq is the send request an app writes to the gateway socket.
type smsGatewayReq struct {
	To   string `json:"to"`   // E.164
	Body string `json:"body"` // message text
	App  string `json:"app,omitempty"`
}

type smsGatewayResp struct {
	MessageID string `json:"message_id,omitempty"`
	From      string `json:"from,omitempty"` // origination number used
	Error     string `json:"error,omitempty"`
	// Transient says that nothing was sent and a later try can succeed.
	Transient bool `json:"transient,omitempty"`
}

func smsGatewayReachable() bool {
	_, err := os.Stat(smsGatewaySocketPath())
	return err == nil
}

func requestGatewaySMSSend(req smsGatewayReq) (*smsGatewayResp, error) {
	conn, err := net.DialTimeout("unix", smsGatewaySocketPath(), 3*time.Second)
	if err != nil {
		return nil, messageCallError(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		uc.CloseWrite()
	}
	var resp smsGatewayResp
	if err := json.NewDecoder(io.LimitReader(conn, 64<<10)).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		err := fmt.Errorf("platform sms: %s", resp.Error)
		if resp.Transient {
			return nil, flowTransientError{err}
		}
		return nil, err
	}
	return &resp, nil
}
