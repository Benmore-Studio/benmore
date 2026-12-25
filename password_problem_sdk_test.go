//go:build !cli

package main

import (
	"strings"
	"testing"

	"github.com/dop251/goja"
)

// bm.auth.passwordProblem tells a person what the server would say.
func TestPasswordProblemMatchesTheServer(t *testing.T) {
	t.Parallel()
	_, js := signInStepVM(t)
	start := strings.Index(js, "function passwordProblem(")
	if start < 0 {
		t.Fatal("embedded/bm.js: passwordProblem not found")
	}
	end := strings.Index(js[start:], "\n}\n")
	vm := goja.New()
	if _, err := vm.RunString(js[start : start+end+3]); err != nil {
		t.Fatal(err)
	}
	accepted := 0
	for _, password := range []string{
		"", "a", "A", "!", "short", "longenough", "Longenough", "longenough!", "Longenough!", "SHORT!", "Aa!4567", "Aa!45678", "Aa 45678", "Aa~45678", "Aa`45678", "Aa_45678",
		"Éééé!é", "ééééé!A", "密码密码密!A", "\U0001F600\U0001F600!A", "Aaaaaaa\u20ac", strings.Repeat("A!", 64), strings.Repeat("A!", 64) + "x", strings.Repeat("é", 63) + "A!", strings.Repeat("é", 64) + "A!",
	} {
		vm.Set("password", password)
		v, err := vm.RunString("passwordProblem(password)")
		if err != nil {
			t.Fatalf("%q: %v", password, err)
		}
		got := ""
		if !goja.IsNull(v) {
			got = v.String()
		}
		if want := validatePasswordComplexity(password); got != want {
			t.Errorf("%q: the SDK says %q, the server %q", password, got, want)
		} else if want == "" {
			accepted++
		}
	}
	if accepted < 5 {
		t.Errorf("only %d of the samples are acceptable passwords", accepted)
	}
}
