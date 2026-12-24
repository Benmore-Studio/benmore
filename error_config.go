//go:build !cli

package main

import (
	"fmt"
	"net/url"
)

// Shared by CLI, MCP, dashboard and the encrypted-store boundary. Never return
// parser diagnostics containing the credential supplied in a DSN.
func validateAppEnvValue(key, value string) error {
	switch key {
	case "SENTRY_DSN":
		if value == "" {
			return nil
		}
		d, err := parseSentryDSN(value)
		if err != nil {
			return err
		}
		if !sentrySendable(d) {
			return fmt.Errorf("SENTRY_DSN requires a public, resolvable HTTPS host")
		}
	case "ERROR_SLACK_WEBHOOK":
		// An outbound URL is checked when it is set and again at delivery
		// (sendSlackDirect).
		if value == "" {
			return nil
		}
		u, err := url.Parse(value)
		if err != nil || u.Scheme != "https" || u.User != nil || outboundURLCheck(value) != nil {
			return fmt.Errorf("ERROR_SLACK_WEBHOOK requires a public, resolvable HTTPS URL")
		}
	case errorEmailEnv:
		return validateErrorEmail(value)
	case "SENTRY_MIN_LEVEL":
		if value != "" && value != "error" && value != "warning" {
			return fmt.Errorf("SENTRY_MIN_LEVEL must be error or warning")
		}
	}
	return nil
}

// Source checks inspect only env.yaml, never process credentials or the vault.
func appEnvSourceFindings(dir string) []CheckFinding {
	data, err := readOptionalConfig(dir, "env.yaml")
	var vars map[string]string
	if err == nil {
		vars, err = parseAppEnvYAML(data)
	} else {
		err = fmt.Errorf("cannot read env.yaml")
	}
	if err != nil {
		return []CheckFinding{{Severity: "error", Source: "environment", File: "env.yaml", Message: err.Error(), Docs: gateRuleDocs[gateEnvYAML].At}}
	}
	var findings []CheckFinding
	for _, key := range []string{"SENTRY_DSN", "ERROR_SLACK_WEBHOOK", errorEmailEnv, "SENTRY_MIN_LEVEL"} {
		if err := validateAppEnvValue(key, vars[key]); err != nil {
			findings = append(findings, CheckFinding{Severity: "warning", Source: "environment", File: "env.yaml", Message: err.Error()})
		}
	}
	return findings
}
