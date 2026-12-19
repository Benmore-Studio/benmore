//go:build !cli

package main

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// cliStateRe is the shape of the login nonce the CLI generates (hex today;
// a wider alphabet is tolerated). Anything else is refused so the value can
// be reflected into redirects and cookies without escaping concerns.
var cliStateRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// cliStatePOSTPrefix marks a login state from a CLI whose loopback callback
// accepts the token as a POSTed form. The platform then hands the token over
// in the body of an auto-submitting form instead of the callback URL's query,
// which the browser keeps in its history. The marker rides in the state
// because the state already travels, unchanged, through every sign-in path
// (the confirmation form, OAuth state, the MFA step); a CLI that sends a
// plain hex state gets the redirect.
const cliStatePOSTPrefix = "p_"

func cliStateAcceptsPOST(state string) bool {
	return strings.HasPrefix(state, cliStatePOSTPrefix)
}

// parseCLIPortState splits the "PORT" or "PORT~STATE" value the CLI login
// carries through OAuth state cookies and the MFA step. A missing state
// parses (ok, state "") so callers can tell "absent" from "malformed", but
// nothing mints a CLI token without one: the nonce is what ties the token to
// the login the person started (cliLoginCallbackHandler checks it), and
// without it a cross-site link could rotate the account's CLI token and hand
// the new one to any localhost port.
func parseCLIPortState(v string) (port, state string, ok bool) {
	port = v
	for i := 0; i < len(v); i++ {
		if v[i] == '~' {
			port, state = v[:i], v[i+1:]
			if !cliStateRe.MatchString(state) {
				return "", "", false
			}
			break
		}
	}
	return port, state, true
}

// validCLIPort reports a decimal TCP port, so the value is safe to reflect
// into the loopback callback URL (no host or path injection).
func validCLIPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n < 65536 && strconv.Itoa(n) == port
}

// cliLoginApp reports whether app is the platform dashboard, the only app
// whose sign-in proves a platform account and so the only one that may
// issue a platform CLI token. Mirrors the buildAppMux gate on
// /auth/cli-session: any other app's _benmore_users are app-local accounts
// (anyone can sign up there as anyone@example.com), and in single-process
// `benmore host` the platform database is reachable from every app.
func cliLoginApp(app *App) bool {
	return app != nil && app.Dir != "" && filepath.Base(app.Dir) == "_platform"
}

// oauthCLIPortAllowed reports whether a sign-in through provider name on app
// may finish a CLI login. Only the dashboard's built-in providers qualify:
// those verify the address themselves (oauthEmailVerified), whereas an
// app.yaml provider is whatever endpoint the app author configured, and its
// `trust_email` or `email_verified` claim is the author's word, not proof.
func oauthCLIPortAllowed(app *App, name string) bool {
	if !cliLoginApp(app) {
		return false
	}
	_, builtIn := oauthProviders[name]
	return builtIn
}
