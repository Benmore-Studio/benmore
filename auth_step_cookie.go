//go:build !cli

package main

// Signed sign-in step values: the OTP step and MFA step cookies and the MFA
// setup token.
//
// Each names an account (user id + email) and, for a password sign-in, the
// key its emailed code is stored under. The fields are base64url-encoded
// before they are joined with "|", so an email or identifier holding a "|"
// cannot shift them. The email is only a check: a step completes for the
// account its id names, under the email that account has at that moment, and
// not at all when that is not the address the value was issued for.

import "encoding/base64"

func stepField(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func stepFieldDecode(s string) (string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return string(b), err == nil
}
