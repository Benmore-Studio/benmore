//go:build !cli

package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A server that speaks only HTTP/2 can be called, and the same transport
// still refuses a private address before anything is sent.
func TestStrictOutboundTransportSpeaksHTTP2(t *testing.T) {
	reached := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		body, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, r.Proto+" "+string(body))
	}))
	srv.TLS = &tls.Config{NextProtos: []string{"h2"}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	transport := strictOutboundTransport.Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	defer transport.CloseIdleConnections()
	post := func() (string, error) {
		resp, err := (&http.Client{Transport: transport}).Post(srv.URL, "text/plain", strings.NewReader("hello"))
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	if out, err := post(); err == nil || reached != 0 {
		t.Fatalf("a loopback server was called: %q, %v", out, err)
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	if out, err := post(); err != nil || out != "HTTP/2.0 hello" {
		t.Errorf("answer %q, %v", out, err)
	}
}
