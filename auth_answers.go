//go:build !cli

package main

// What the sign-in, sign-up, reset and verification handlers answer: one
// stable code per outcome beside the sentence a person reads, the CSRF
// refusal, and where a finished sign-in goes.

import (
	"net/http"
	"net/url"
	"strings"
)

// authCode is the stable name of a refused sign-in step. A JSON answer
// carries it as `code`, the redirect of a form post as `error_code` (not
// `code`: a page at the same path may read `code` as the one-time code). It
// never says more than the sentence beside it: a wrong password, an unknown
// address and a deactivated account share authCodeInvalidCredentials.
type authCode string

const (
	authCodeInvalidCredentials authCode = "invalid_credentials"
	authCodeTooManyAttempts    authCode = "too_many_attempts"
	authCodeMissingFields      authCode = "missing_fields"
	authCodeInvalidField       authCode = "invalid_field"
	authCodeEmailNotAllowed    authCode = "email_not_allowed"
	authCodeWeakPassword       authCode = "weak_password"
	authCodePasswordMismatch   authCode = "password_mismatch"
	authCodeSocialSignInOnly   authCode = "social_sign_in_only"
	authCodeSignupRefused      authCode = "signup_refused"
	authCodeSignupReceived     authCode = "signup_received"
	authCodeEmailUnverified    authCode = emailVerificationRequiredCode
	authCodeInvalidCode        authCode = "invalid_code"
	authCodeCodeExpired        authCode = "code_expired"
	authCodeStepExpired        authCode = "step_expired"
	authCodeLinkExpired        authCode = "link_expired"
	authCodeCredentialsChanged authCode = "credentials_changed"
	authCodeProviderEmail      authCode = "provider_email_refused"
	authCodeEmailChangeRefused authCode = "email_change_refused"
	authCodeEmailChanged       authCode = "email_changed"
	authCodeCSRF               authCode = "csrf_invalid"
	authCodeServerError        authCode = "server_error"
)

// status is the HTTP status of a JSON answer with this code.
func (c authCode) status() int {
	switch c {
	case authCodeInvalidCredentials:
		return http.StatusUnauthorized
	case authCodeTooManyAttempts:
		return http.StatusTooManyRequests
	}
	return http.StatusBadRequest
}

// authRedirect ends a sign-in step that did not go through. A browser form
// goes back to the page at path with the sentence as ?error= and the code as
// ?error_code=; a client that asked for JSON gets both in the body.
func authRedirect(w http.ResponseWriter, r *http.Request, path string, code authCode, message string) {
	if wantsJSON(r) {
		httpJSON(w, code.status(), map[string]any{"ok": false, "error": message, "code": string(code)})
		return
	}
	http.Redirect(w, r, withQuery(path, "error", message, "error_code", string(code)), http.StatusSeeOther)
}

// authSucceeded ends a recovery step that went through without signing anyone
// in. body is what a JSON client gets beside ok; a form goes to path with
// message as ?success=.
func authSucceeded(w http.ResponseWriter, r *http.Request, path, message string, body map[string]any) {
	if wantsJSON(r) {
		body["ok"] = true
		httpJSON(w, http.StatusOK, body)
		return
	}
	http.Redirect(w, r, withQuery(path, "success", message), http.StatusSeeOther)
}

// withQuery appends name, value pairs to a path that may already carry a query.
func withQuery(path string, pairs ...string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		path += sep + pairs[i] + "=" + url.QueryEscape(pairs[i+1])
		sep = "&"
	}
	return path
}

// noStorePrivate keeps an answer about the signed-in person out of every
// cache: a browser that replayed it after a sign-out, or a change of account,
// would show the previous person's data.
func noStorePrivate(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
}

// csrfRefusalBody is the JSON 403 of a request without a valid CSRF token.
// The code is stable; message keeps the words older pages and the SDK's
// csrfRefused match.
func csrfRefusalBody(message string) map[string]any {
	return withRefusalDocs(map[string]any{"error": message, "code": string(authCodeCSRF)}, refusalCSRF)
}

// writeCSRFRefused answers a request without a valid CSRF token.
func writeCSRFRefused(w http.ResponseWriter, message string) {
	w.Header().Del("Content-Length")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	httpJSON(w, http.StatusForbidden, csrfRefusalBody(message))
}

// signInDestination is where a completed sign-in goes: the request's ?next=
// (same-origin paths only), else auth.redirect, else the home page.
func signInDestination(app *App, next string) string {
	if isSafeNext(next) {
		return next
	}
	if app.Design != nil && app.Design.Auth["redirect"] != "" {
		return app.Design.Auth["redirect"]
	}
	return "/"
}

// answerSignedIn ends a sign-in whose session cookie is set. An account that
// still holds a temporary password goes to the page that replaces it, because
// every other request of its session is refused until then; a JSON client is
// told so with password_change_required and that page as redirect.
func answerSignedIn(w http.ResponseWriter, r *http.Request, app *App, userID int64, destination string) {
	pending := mustChangePassword(app, userID)
	if wantsJSON(r) {
		body := map[string]any{"ok": true, "user": loadUserForJSON(app, userID)}
		if pending {
			body["password_change_required"] = true
			body["redirect"] = passwordChangePagePath
		}
		httpJSON(w, http.StatusOK, body)
		return
	}
	redirectSignedIn(w, r, app, userID, destination)
}

// redirectSignedIn is answerSignedIn for a step that always answers with a
// redirect (the emailed code, a social provider's callback).
func redirectSignedIn(w http.ResponseWriter, r *http.Request, app *App, userID int64, destination string) {
	if mustChangePassword(app, userID) {
		destination = passwordChangePagePath
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

// mustChangePassword reports a temporary password still in place. It only
// chooses where to send the person; passwordChangeMiddleware is what holds the
// session, so a read that fails sends them on and is not answered as an error.
func mustChangePassword(app *App, userID int64) bool {
	var pending int
	err := app.DB.QueryRow("SELECT COALESCE(password_change_required, 0) FROM _benmore_users WHERE id = ?", userID).Scan(&pending)
	return err == nil && pending != 0
}
