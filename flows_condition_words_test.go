//go:build !cli

package main

import (
	"strings"
	"testing"
)

// A condition written with a word operator never does what it says, so a
// guard built on it lets everyone through (or refuses everyone).
func TestWordOperatorConditionsAreRefused(t *testing.T) {
	flow := func(cond string) string {
		return "on:\n  request: {method: POST, path: /api/close, auth: required}\njobs:\n  close:\n    steps:\n" +
			"      - id: guard\n        run: sql\n        with: {query: \"SELECT 1 AS ok\"}\n" +
			"      - if: " + cond + "\n        run: respond\n        with: {status: 403, body: {error: no}}\n" +
			"      - run: respond\n        with: {status: 200, body: {ok: true}}\n"
	}
	for cond, want := range map[string]string{
		"${{ not steps.guard.outputs.rows }}":                    "never be true",
		"not steps.guard.outputs.rows":                           "never be true",
		"not ${{ steps.guard.outputs.rows }}":                    "always true",
		"${{ params.a }} and ${{ params.b }}":                    "always true",
		"${{ params.a and params.b }}":                           "never be true",
		"${{ params.a == 1 and params.b == 2 }}":                 "never be true",
		"${{ !steps.guard.outputs.rows }}":                       "",
		"${{ params.not }}":                                      "",
		"${{ params.a | default:'x and y' }}":                    "",
		"${{ params.status == 'Terms and Conditions' }}":         "",
		"${{ params.status }} == Terms and Conditions":           "",
		"\"${{ params.a }}${{ params.b }}\"":                     "",
		"${{ params.a || 'not set' }}":                           "",
		"${{ params.a }} && !${{ steps.guard.outputs.rows[0] }}": "",
	} {
		msg := ValidateOnWrite("flows/close.yaml", flow(cond))
		if (want == "" && msg != "") || !strings.Contains(msg, want) {
			t.Errorf("%s: got %q, want %q", cond, msg, want)
		}
	}
}
