//go:build !cli

package main

// auth.signup_fields: the extra _benmore_users columns a public signup may
// fill. Signup is anonymous, so a column listed there is writable by anyone
// on the internet: `role` or `verified` there would let a public signup make
// itself an admin or a verified address. The runtime drops every column that
// carries authority or a secret, and the write gate refuses the declaration
// (validators_signup_fields.go).

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

var signupFieldIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// signupBuiltinFields are filled by signup itself; listing them is harmless
// and they are skipped.
var signupBuiltinFields = map[string]bool{"email": true, "password": true, "username": true}

// signupProtectedFields carry identity, authority or account state.
var signupProtectedFields = map[string]bool{
	"id": true, "role": true, "verified": true, "deactivated_at": true, "deleted_at": true,
	"password_hash": true, "password_change_required": true, "email_grandfathered": true, lastSwitchedGroupColumn: true, verifiedPhoneColumn: true,
	"created_at": true, "updated_at": true, "last_login_at": true,
	"totp_secret": true, "backup_codes": true, "user_id": true,
}

// signupFieldRefusal returns why field may not be set by a public signup,
// or "" when it may. group is the app's tenant config (nil when none): its
// key, role and active columns place an account in a tenant and are never
// self-assigned.
func signupFieldRefusal(field string, group *GroupConfig) string {
	lower := strings.ToLower(field)
	switch {
	case !signupFieldIdentRe.MatchString(field):
		return "is not a valid column name"
	case signupProtectedFields[lower] || profileProtectedFields[lower]:
		return "is an account-authority column the framework manages"
	case isSensitiveUserColumn(lower):
		return "is a secret-bearing column"
	}
	if group != nil {
		for _, col := range []string{group.Key, group.RoleField, group.ActiveField} {
			if col != "" && strings.EqualFold(col, field) {
				return "is the tenant membership column (groups:)"
			}
		}
	}
	return ""
}

// signupFieldList returns the declared signup_fields a public signup may
// fill, in order and without duplicates. Builtins are skipped silently;
// refused columns are dropped (the write gate reports them).
func signupFieldList(raw string, group *GroupConfig) []string {
	var out []string
	seen := map[string]bool{}
	for _, field := range strings.Split(raw, ",") {
		field = strings.TrimSpace(field)
		key := strings.ToLower(field)
		if field == "" || signupBuiltinFields[key] || seen[key] || signupFieldRefusal(field, group) != "" {
			continue
		}
		seen[key] = true
		out = append(out, field)
	}
	return out
}

// signupRequiredFields is auth.signup_required: the profile fields a sign-up
// may not leave out. Only a column signup_fields accepts, first_name or
// last_name can be required; anything else is dropped here and refused by the
// write gate (signupRequiredAppYAMLProblem).
func signupRequiredFields(auth map[string]string, group *GroupConfig) []string {
	accepted := signupFieldList(auth["signup_fields"], group)
	var out []string
	for _, field := range signupFieldList(auth["signup_required"], group) {
		if signupFieldRequirable(field, accepted) {
			out = append(out, field)
		}
	}
	return out
}

func signupFieldRequirable(field string, accepted []string) bool {
	return identIs(field, "first_name") || identIs(field, "last_name") || listsColumn(accepted, field)
}

func listsColumn(names []string, want string) bool {
	return slices.ContainsFunc(names, func(name string) bool { return identIs(name, want) })
}

// signupUsernameRe is what a person may choose as a username: the characters
// GenerateUniqueUsername produces. Sign-in compares the stored text exactly,
// so upper case would make two look-alike names of one.
var signupUsernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// signupProfile is what a sign-up form sets on the new account beside the
// address and password. username is "" when one is to be generated.
type signupProfile struct {
	username string
	columns  []signupColumn
}

type signupColumn struct{ name, value string }

// readSignupProfile reads and checks those fields. The sign-in name of an app
// whose auth.identifier is phone or username is read whether or not
// auth.signup_fields lists it: an account stored without its phone number
// could never sign in. Only plain profile columns are read: signupFieldList
// drops role, verified, secrets, tenant columns and anything that is not an
// identifier, so a public sign-up cannot name its own authority or reach SQL
// text with an unchecked column name.
func readSignupProfile(app *App, r *http.Request) (p signupProfile, code authCode, problem string) {
	identifier := authIdentifier(app)
	auth := map[string]string{}
	if app.Design != nil {
		auth = app.Design.Auth
	}
	required := signupRequiredFields(auth, app.Group)
	if identifier == "phone" {
		required = append([]string{"phone"}, required...)
	}
	if identifier == "username" {
		p.username = strings.TrimSpace(r.FormValue("username"))
		if p.username != "" && !signupUsernameRe.MatchString(p.username) {
			return p, authCodeInvalidField, "A username is up to 64 lowercase letters, digits, dots, hyphens and underscores"
		}
	}
	// One pass over accepted and required together; signupFieldList drops the
	// repeats.
	for _, field := range signupFieldList(auth["signup_fields"]+","+strings.Join(required, ","), app.Group) {
		value := strings.TrimSpace(r.FormValue(field))
		if value == "" {
			if listsColumn(required, field) {
				return p, authCodeMissingFields, field + " is required"
			}
			continue
		}
		if identIs(field, "phone") && identifier == "phone" && (!strings.HasPrefix(value, "+") || !smsValidE164(value)) {
			return p, authCodeInvalidField, "Use an international phone number starting with +"
		}
		p.columns = append(p.columns, signupColumn{field, value})
	}
	return p, "", ""
}
