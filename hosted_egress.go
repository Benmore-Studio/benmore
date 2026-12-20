//go:build !cli

package main

// Self-hosted apps may use private S3_ENDPOINT and SMTP_HOST addresses.
// Hosted apps must resolve both to public addresses at connection time.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

// hostedTenantProcess reports whether to enforce public-only destinations.
func hostedTenantProcess() bool {
	return os.Getenv("BENMORE_BIND_LOOPBACK") == "1"
}

// publicOnlyDialer refuses private, loopback and reserved addresses at
// connect time, after DNS resolution.
var publicOnlyDialer = &net.Dialer{
	Timeout: 10 * time.Second,
	Control: func(network, address string, c syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("dial: bad address %q", address)
		}
		ip := net.ParseIP(host)
		if ip == nil || blockedOutboundIP(ip) {
			return fmt.Errorf("dial to private/reserved address blocked: %s", host)
		}
		return nil
	},
}

// s3HTTPClient is the HTTP client for S3-compatible storage requests. In a
// hosted tenant process it dials only public addresses.
func s3HTTPClient(timeout time.Duration) *http.Client {
	if !hostedTenantProcess() {
		return &http.Client{Timeout: timeout}
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext:           publicOnlyDialer.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}}
}
