//go:build !cli

package main

import "encoding/json"

// fixturePassword is the password the auth tests give their accounts. It is
// generated per run, so the sources hold no credential-shaped literal.
var fixturePassword = "Fx!" + generateToken(12)

// passwordChangeBody is the JSON of a change from fixturePassword to another
// password generated the same way.
func passwordChangeBody() string {
	next := "Fx!" + generateToken(12)
	body, _ := json.Marshal(map[string]string{"current_password": fixturePassword, "new_password": next, "confirm_password": next})
	return string(body)
}
