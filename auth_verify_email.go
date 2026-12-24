//go:build !cli

package main

// Email verification links.
//
// A verification link proves control of the mailbox, not who chose the
// account's password. Verifying an account turns on everything addressed to
// that email (tenant memberships, room and record shares, pending invites -
// see email_grants.go), so a click from the mailbox must not hand those to
// whoever registered the address first. The link therefore completes in one
// of three ways:
//
//   - The clicking browser is signed in as the account (the usual "sign up,
//     open the mail, click" path): verified at once; the account's other
//     sessions and tokens end.
//   - It is not: the page asks for the account's password before verifying.
//     The owner on another device types it and is done; a mailbox owner who
//     never set that password (someone squatted the address) is pointed at
//     password reset, which revokes the squatter's sessions, passkeys and
//     unverified MFA. The token is not spent until the password is proven.
//   - The account has no password at all: nobody chose a credential to
//     prove, so it is claimed - MFA, passkeys, sessions and tokens are
//     cleared - and then verified.
//
// Trade-off: verifying on a second device needs the password once.

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
)

// verifyEmailToken returns the address an unused, unexpired verification
// token names. It matches the HASH only: also matching the presented value
// against the column as it is would make the stored hash itself a working
// token for anyone who can read the table.
func verifyEmailToken(app *App, token string) (string, error) {
	if token == "" {
		return "", sql.ErrNoRows
	}
	var email string
	err := app.DB.QueryRow(
		"SELECT email FROM _benmore_password_resets WHERE token = ? AND datetime(expires_at) > datetime('now') AND used = 0 AND type = 'verify'",
		hashResetToken(token),
	).Scan(&email)
	return email, err
}

// consumeVerifyEmailToken spends the token exactly once: sql.ErrNoRows when
// it was already spent or has expired.
func consumeVerifyEmailToken(app *App, token string) error {
	result, err := app.DB.Exec("UPDATE _benmore_password_resets SET used = 1 WHERE token = ? AND used = 0 AND type = 'verify' AND datetime(expires_at) > datetime('now')", hashResetToken(token))
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return sql.ErrNoRows
}

type verifyEmailAccount struct {
	userID      int64
	verified    bool
	hasPassword bool
}

func lookupVerifyEmailAccount(app *App, email string) (verifyEmailAccount, error) {
	var a verifyEmailAccount
	var verified int
	var hash string
	if err := app.DB.QueryRow("SELECT id, COALESCE(verified, 0), COALESCE(password_hash, '') FROM _benmore_users WHERE email = ? COLLATE NOCASE", email).Scan(&a.userID, &verified, &hash); err != nil {
		return a, err
	}
	a.verified, a.hasPassword = verified == 1, hash != ""
	return a, nil
}

// restoreVerifyEmailToken makes a spent link usable again. The link is spent
// before the account is marked, so when the mark is not stored it is put
// back: it is the only link a sign-up gets, and under auth.require_verified
// the account cannot sign in to ask for another.
func restoreVerifyEmailToken(app *App, token string) {
	if _, err := app.DB.Exec("UPDATE _benmore_password_resets SET used = 0 WHERE token = ? AND used = 1 AND type = 'verify'", hashResetToken(token)); err != nil {
		log.Printf("auth: a verification link spent on a failed verification could not be restored: %v", err)
	}
}

// refuseVerifyEmailLink answers a link that could not be used: the sign-in
// page saying so when the link is spent, expired or unknown, a server error
// when it could not be read. A fault said to be an expired link would make its
// holder throw away the only link a sign-up gets. Someone who is signed in
// opened a link twice or lost nothing by it, and only goes on.
func refuseVerifyEmailLink(w http.ResponseWriter, r *http.Request, app *App, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		if c, cookieErr := requestSessionCookie(r); cookieErr == nil && getAppSession(app, r, c.Value) != nil {
			http.Redirect(w, r, app.Paths.Login, http.StatusSeeOther)
			return
		}
		authRedirect(w, r, app.Paths.Login, authCodeLinkExpired, "This verification link is invalid or has expired. If you already used it, sign in.")
		return
	}
	serverError(w, r, app, "verify email", err, "Your email could not be verified. Open the link again.")
}

// failEmailVerification answers a link whose account could not be marked
// verified: a server error, never the redirect a completed verification
// gets, with the link usable again.
func failEmailVerification(w http.ResponseWriter, r *http.Request, app *App, token string, err error) {
	restoreVerifyEmailToken(app, token)
	invalidateRequestSession(r)
	serverError(w, r, app, "verify email", err, "Your email could not be verified. Open the link again.")
}

// completeEmailVerification marks the account verified (attaching invites
// waiting on the address) and ends every session and token other than keep,
// as the other credential changes do, in one transaction: a verified account
// has none of the sign-ins made before its address was proven. On an error
// the account is not verified and nothing was revoked.
func completeEmailVerification(app *App, userID int64, email, keep string) error {
	tx, err := app.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := storeEmailVerified(tx, userID, email); err != nil {
		return err
	}
	revoke := revokeUserAccessExcept
	if keep != "" {
		revoke = revokeOtherSignIns
	}
	if err := revoke(tx, userID, keep); err != nil {
		return fmt.Errorf("end the account's other sign-ins: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	attachEmailInvites(app, userID, email)
	return nil
}

func handleVerifyEmail(w http.ResponseWriter, r *http.Request, app *App) {
	token := r.URL.Query().Get("token")
	email, err := verifyEmailToken(app, token)
	if err != nil {
		refuseVerifyEmailLink(w, r, app, err)
		return
	}
	account, err := lookupVerifyEmailAccount(app, email)
	found := err == nil
	switch {
	case !found && !errors.Is(err, sql.ErrNoRows):
		refuseVerifyEmailLink(w, r, app, err)
		return
	case !found || account.verified:
		// Nothing left to unlock: an address with no account, or an
		// account already verified (marking again only attaches invites).
		if err := consumeVerifyEmailToken(app, token); err != nil {
			refuseVerifyEmailLink(w, r, app, err)
			return
		}
		if found {
			if err := markEmailVerified(app, account.userID, email); err != nil {
				failEmailVerification(w, r, app, token, err)
				return
			}
		}
	case verifyEmailSessionOwner(app, r, account.userID) != "":
		if err := consumeVerifyEmailToken(app, token); err != nil {
			refuseVerifyEmailLink(w, r, app, err)
			return
		}
		if err := completeEmailVerification(app, account.userID, email, verifyEmailSessionOwner(app, r, account.userID)); err != nil {
			failEmailVerification(w, r, app, token, err)
			return
		}
	case !account.hasPassword:
		if err := consumeVerifyEmailToken(app, token); err != nil {
			refuseVerifyEmailLink(w, r, app, err)
			return
		}
		if err := claimUnverifiedAccountAs(app, account.userID, email, "email_claim_unverified"); err != nil {
			// The claim rolled back and nothing is verified: same answer
			// as a mark that was not stored.
			failEmailVerification(w, r, app, token, fmt.Errorf("claiming unverified account %d: %w", account.userID, err))
			return
		}
		err = completeEmailVerification(app, account.userID, email, "")
		if err != nil {
			// A busy database is the likely cause; the claim is already in,
			// so one more try is cheap and spares the reset below.
			err = completeEmailVerification(app, account.userID, email, "")
		}
		if err != nil {
			// The claim committed: the account now has a password nobody
			// knows, so a restored link would only lead to a password form
			// that cannot be answered. Leave it spent and point at the reset,
			// which proves the same mailbox.
			invalidateRequestSession(r)
			serverError(w, r, app, "verify email", err, "Your email could not be verified. Use \"Forgot password\" with this address to finish setting up your account.")
			return
		}
	default:
		// Not signed in as the account: prove its password first. The
		// token stays unspent so the form can carry it.
		renderVerifyEmailConfirm(w, r, app, token, email, "", http.StatusOK)
		return
	}
	// Verification and revocation changed what this request's session is.
	invalidateRequestSession(r)
	// The link proves the address, not whoever chose the password.
	platformEmailProved(app, email, false)
	http.Redirect(w, r, app.Paths.Login, http.StatusSeeOther)
}

// verifyEmailSessionOwner returns the stored id of the session the request
// presents when it belongs to userID, else "".
func verifyEmailSessionOwner(app *App, r *http.Request, userID int64) string {
	c, err := requestSessionCookie(r)
	if err != nil || c.Value == "" {
		return ""
	}
	if s := getAppSession(app, r, c.Value); s != nil && s.UserID == userID {
		return s.ID
	}
	return ""
}

// handleVerifyEmailConfirm completes a verification link opened outside
// the account's session, once the account's password is proven.
func handleVerifyEmailConfirm(w http.ResponseWriter, r *http.Request, app *App) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	r.ParseForm()
	token := r.FormValue("token")
	email, err := verifyEmailToken(app, token)
	if err != nil {
		refuseVerifyEmailLink(w, r, app, err)
		return
	}
	if !validateCSRF(r) {
		renderVerifyEmailConfirm(w, r, app, token, email, "This form expired. Try again.", http.StatusForbidden)
		return
	}
	account, err := lookupVerifyEmailAccount(app, email)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		refuseVerifyEmailLink(w, r, app, err)
		return
	}
	if err != nil || account.verified || !account.hasPassword {
		// Those cases need no password; the link itself completes them.
		http.Redirect(w, r, app.Paths.VerifyEmail+"?token="+url.QueryEscape(token), http.StatusSeeOther)
		return
	}
	if matched, locked := currentPasswordMatches(app, account.userID, r.FormValue("password")); !matched {
		msg := "That password is not correct."
		status := http.StatusForbidden
		if locked {
			msg, status = "Too many attempts. Try again in 15 minutes.", http.StatusTooManyRequests
		}
		renderVerifyEmailConfirm(w, r, app, token, email, msg, status)
		return
	}
	if err := consumeVerifyEmailToken(app, token); err != nil {
		refuseVerifyEmailLink(w, r, app, err)
		return
	}
	if err := completeEmailVerification(app, account.userID, email, ""); err != nil {
		failEmailVerification(w, r, app, token, err)
		return
	}
	invalidateRequestSession(r)
	platformEmailProved(app, email, false)
	http.Redirect(w, r, app.Paths.Login+"?success="+url.QueryEscape("Email verified. Sign in to continue."), http.StatusSeeOther)
}

func renderVerifyEmailConfirm(w http.ResponseWriter, r *http.Request, app *App, token, email, message string, status int) {
	writeAuthConfirmPage(w, app, status, verifyEmailConfirmPage, "Confirm your email", map[string]string{
		"Error":  message,
		"Email":  strings.TrimSpace(email),
		"Token":  token,
		"CSRF":   authMintCSRFToken(authRawSessionID(r)),
		"Action": app.Paths.VerifyEmail,
		"Forgot": app.Paths.ForgotPassword,
	})
}

var verifyEmailConfirmPage = authConfirmPageSet(`<div class="card"><h1>Confirm your email</h1>
<p class="lead">Enter the password for <strong>{{.Data.Email}}</strong> to finish verifying this address.</p>
{{if .Data.Error}}<p class="note bad" role="alert">{{.Data.Error}}</p>{{end}}
<form method="post" action="{{.Data.Action}}"><input type="hidden" name="_csrf" value="{{.Data.CSRF}}"><input type="hidden" name="token" value="{{.Data.Token}}">
<label class="field">Password<input type="password" name="password" autocomplete="current-password" maxlength="128" required autofocus></label>
<div class="actions"><button class="btn btn-primary" type="submit">Verify email</button></div></form>
<p class="auth-links">Didn't create this account, or don't know its password? <a href="{{.Data.Forgot}}">Reset the password</a> first, then open the link again.</p></div>`)
