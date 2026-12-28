//go:build !cli

package main

import "testing"

func TestGatewaySocketDefaults(t *testing.T) {
	for key, path := range map[string]func() string{
		"BENMORE_EMAIL_SOCKET":   emailGatewaySocketPath,
		"BENMORE_SMS_SOCKET":     smsGatewaySocketPath,
		"BENMORE_PRESIGN_SOCKET": presignBrokerSocketPath,
		"BENMORE_AI_SOCKET":      aiGatewaySocketPath,
	} {
		t.Setenv(key, "")
		if (path() != "") != platformBuild {
			t.Errorf("%s has the wrong default for %s", key, editionName)
		}
		t.Setenv(key, " /tmp/example.sock ")
		if path() != "/tmp/example.sock" {
			t.Errorf("%s override ignored", key)
		}
	}
}
