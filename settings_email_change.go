//go:build !cli

package main

// Two-step email change.
//
// An account's email is an authorization input, not just contact data:
// tenant membership resolves by email (ResolveGroupID), record-sharing
// grants are keyed by email, and pending invites activate by email. Applying
// a new address immediately would let a signed-in user take over whatever is
// granted to an address they don't control (any invite or share for an email
// that has no account yet). A change takes effect only after the new
// address proves control by opening a single-use, one-hour link; applying it
// revokes every session, API token, OAuth code and connector grant (and
// unused reset links for the old address), so all grants are re-resolved
// under the new identity.

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const emailChangeTTL = time.Hour

var errEmailInUse = errors.New("that email is already in use")

// emailChangeFailure is a change request that failed on the server (the
// database, the mail send). Its text is what the caller is told; the cause
// stays server-side (serverErrorJSONBody, noteServerError).
type emailChangeFailure struct {
	msg   string
	cause error
}

func (e *emailChangeFailure) Error() string { return e.msg }
func (e *emailChangeFailure) Unwrap() error { return e.cause }

// errEmailChangeUnsupported refuses a self-service change on the platform
// dashboard app, where the email is also the platform account identity
// for apps, plans and CLI tokens. Changing only the app's user row would
// orphan that account, so the refusal points to support instead.
var errEmailChangeUnsupported = errors.New("the email on this account can't be changed here - contact support to change it")

// errEmailChangeThrottled refuses a confirmation mail to an address that was
// sent several in the last few minutes.
var errEmailChangeThrottled = errors.New("a confirmation link was sent to that address recently; try again in 15 minutes")

// emailChangeRecipientLimiter caps confirmation mails per mailbox (3 per 15
// minutes, per app). Any signed-in account can name any address, so without
// it one account, or many, could mail-bomb an inbox through the app. The key
// is the mailbox (mailboxRateKey), not the exact address: victim+1@,
// victim+2@, ... all land in victim@'s inbox.
var emailChangeRecipientLimiter = NewRateLimiter(recipientMailRate, recipientMailWindow)

// emailChangeRequesterLimiter caps the confirmation mails one account can
// cause (5 an hour, per app). The per-mailbox cap stops repeats to one inbox;
// without this an account could name a different stranger's address each
// time and send mail from the app's own sender for as long as it liked.
// Nobody retypes their new address more than a few times.
const (
	emailChangeRequesterRate   = 5
	emailChangeRequesterWindow = time.Hour
)

var emailChangeRequesterLimiter = NewRateLimiter(emailChangeRequesterRate, emailChangeRequesterWindow)

// errEmailChangeRequesterThrottled refuses an account past that budget. It
// is a throttle like errEmailChangeThrottled, so callers that answer 429 for
// one answer it for both.
var errEmailChangeRequesterThrottled error = emailChangeThrottle("you asked to change your email several times in the last hour; try again later")

type emailChangeThrottle string

func (e emailChangeThrottle) Error() string        { return string(e) }
func (e emailChangeThrottle) Is(target error) bool { return target == errEmailChangeThrottled }

func ensureEmailChangesTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_email_changes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		new_email TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		expires_at DATETIME NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_email_changes_user ON _benmore_email_changes(user_id)`)
}

// emailTakenByOther reports whether another account already uses email.
func emailTakenByOther(db *sql.DB, email string, userID int64) bool {
	return emailTakenByOtherWith(db, email, userID)
}

func emailTakenByOtherWith(q rowQuerier, email string, userID int64) bool {
	var otherID int64
	return q.QueryRow("SELECT id FROM _benmore_users WHERE lower(email) = lower(?) AND id != ?", email, userID).Scan(&otherID) == nil
}

// requestEmailChange records a pending change and mails a confirmation link
// to the NEW address. The caller has already verified the current password.
// The email is not changed here.
func requestEmailChange(app *App, r *http.Request, userID int64, newEmail string) error {
	if platformDashboardApp(app) {
		return errEmailChangeUnsupported
	}
	if !validAuthEmail(newEmail) {
		return errors.New("enter a single valid email address")
	}
	if allowed, reason := emailAllowedForApp(app, newEmail); !allowed {
		return errors.New(reason)
	}
	if msg := undeliverableAddress(app, newEmail); msg != "" {
		return errors.New(msg)
	}
	ensureEmailChangesTable(app.DB)
	EnsureAuditLogTable(app.DB) // rare path; the request is audited in its transaction
	if emailTakenByOther(app.DB, newEmail, userID) {
		return errEmailInUse
	}
	linkBase, ok := securityLinkBaseURL(app, r)
	if !ok {
		return errors.New("email links are not configured for this app (the operator must set seo.url or BENMORE_PUBLIC_URL), so the email was not changed")
	}
	// Checked before the pending change is replaced, so a refused request
	// leaves the link already sent working. The account's own budget comes
	// first: a request it refuses spends nothing of the mailbox's.
	if !emailChangeRequesterLimiter.Allow(appLimiterKey(app, "ec-user", strconv.FormatInt(userID, 10))) {
		return errEmailChangeRequesterThrottled
	}
	if !emailChangeRecipientLimiter.Allow(appLimiterKey(app, "ec", mailboxRateKey(newEmail))) {
		return errEmailChangeThrottled
	}
	token := generateToken(32)
	if err := storePendingEmailChange(app, userID, newEmail, token); err != nil {
		return &emailChangeFailure{"could not start the email change", err}
	}
	link := fmt.Sprintf("%s/settings/confirm-email?token=%s", linkBase, token)
	subject, body := renderAuthConfirmEmailChangeEmail(app, r, newEmail, link)
	if err := sendAccountMail(app, newEmail, subject, body, false); err != nil {
		app.DB.Exec("DELETE FROM _benmore_email_changes WHERE user_id = ?", userID)
		return &emailChangeFailure{"could not send the confirmation email, so the email was not changed", err}
	}
	return nil
}

// storePendingEmailChange replaces the account's pending change with one for
// newEmail and writes the request's audit row, in one transaction. The row
// stands for the request the account made (its password was just checked): it
// is kept when the confirmation mail then fails and the pending change is
// withdrawn. The link's token is not a value of the row.
func storePendingEmailChange(app *App, userID int64, newEmail, token string) error {
	tx, err := app.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM _benmore_email_changes WHERE user_id = ?", userID); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO _benmore_email_changes (user_id, new_email, token_hash, expires_at) VALUES (?, ?, ?, ?)",
		userID, newEmail, hashResetToken(token), time.Now().Add(emailChangeTTL).UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	actor, err := accountAuditSelf(tx, userID)
	if err != nil {
		return err
	}
	if err := auditAccountEvent(tx, app, accountAuditEmailChangeRequest, strconv.FormatInt(userID, 10), actor,
		map[string]any{"email": actor.Email}, map[string]any{"requested_email": newEmail}); err != nil {
		return err
	}
	return tx.Commit()
}

// confirmEmailChange applies a pending change for a valid, unexpired token.
// Returns the user id and old/new addresses.
func confirmEmailChange(app *App, token string) (int64, string, string, error) {
	// Checked here too, so a pending change already stored never applies.
	if platformDashboardApp(app) {
		return 0, "", "", errEmailChangeUnsupported
	}
	ensureEmailChangesTable(app.DB)
	EnsureAuditLogTable(app.DB) // rare path; the change is audited in its transaction
	if token == "" {
		return 0, "", "", errors.New("missing token")
	}
	var userID int64
	var newEmail, expires string
	if err := app.DB.QueryRow("SELECT user_id, new_email, expires_at FROM _benmore_email_changes WHERE token_hash = ?", hashResetToken(token)).Scan(&userID, &newEmail, &expires); databaseFault(err) {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	} else if err != nil {
		return 0, "", "", errors.New("this link is invalid or was already used")
	}
	// A link that can never apply is spent now; one that can is spent only
	// in the transaction that applies it, so a failed update (a concurrent
	// sign-up taking the address) leaves the link usable.
	spend := func() { app.DB.Exec("DELETE FROM _benmore_email_changes WHERE token_hash = ?", hashResetToken(token)) }
	if t, err := time.Parse(time.RFC3339, expires); err != nil || time.Now().After(t) {
		spend()
		return 0, "", "", errors.New("this link has expired - request the change again")
	}
	// Checked again at confirmation: a change requested under an older rule
	// must not install an address the current one refuses.
	if !validAuthEmail(newEmail) {
		spend()
		return 0, "", "", errors.New("this link is invalid or was already used")
	}
	if allowed, _ := emailAllowedForApp(app, newEmail); !allowed {
		spend()
		return 0, "", "", errors.New("this link is invalid or was already used")
	}
	if emailTakenByOther(app.DB, newEmail, userID) {
		return 0, "", "", errEmailInUse
	}
	var oldEmail string
	app.DB.QueryRow("SELECT email FROM _benmore_users WHERE id = ?", userID).Scan(&oldEmail)
	// The new address just proved control, so it is verified. Check the live
	// table: framework tables are not part of the app's loaded schema.
	setVerified := ""
	if cols, err := GetTableColumns(app.DB, "_benmore_users"); err == nil && hasColumnInList(cols, "verified") {
		setVerified = ", verified = 1"
	}
	// The change is an identity change: every session, API token, OAuth code
	// and connector grant ends with it (whoever held the old address may hold
	// one), and unused reset links for the old address are cancelled, in the
	// same transaction as the update. Revoking first lets the reset-link
	// cancellation match the old address. Every session re-authenticates so
	// group, grants and invites are re-resolved for the new identity.
	tx, err := app.DB.Begin()
	if err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	defer tx.Rollback()
	// Re-check uniqueness inside the write transaction before spending the
	// token so a concurrent sign-up taking the address leaves the link usable
	// and never creates case-variant duplicate accounts.
	if emailTakenByOtherWith(tx, newEmail, userID) {
		return 0, "", "", errEmailInUse
	}
	// Single use: the link is spent with the change, by exactly one caller.
	spent, err := tx.Exec("DELETE FROM _benmore_email_changes WHERE token_hash = ?", hashResetToken(token))
	if err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	if n, err := spent.RowsAffected(); err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	} else if n != 1 {
		return 0, "", "", errors.New("this link is invalid or was already used")
	}
	if err := revokePasswordCredentials(tx, userID); err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	// Recorded under the address the account held when it confirmed, with
	// both addresses as values; the address read before the transaction is
	// only what the caller mails.
	actor, err := accountAuditSelf(tx, userID)
	if err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	res, err := tx.Exec("UPDATE _benmore_users SET email = ?"+setVerified+" WHERE id = ? AND "+accountActiveSQL(""), newEmail, userID)
	if err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	} else if n != 1 {
		return 0, "", "", errors.New("this account is deactivated")
	}
	if err := auditAccountEvent(tx, app, accountAuditEmailChanged, strconv.FormatInt(userID, 10), actor,
		map[string]any{"email": actor.Email}, map[string]any{"email": newEmail}); err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	if err := tx.Commit(); err != nil {
		return 0, "", "", &emailChangeFailure{"could not update the email", err}
	}
	if setVerified != "" {
		// The change is committed; a failed invite write is logged, and a
		// later verification link or OTP sign-in attaches the invites.
		if err := activateEmailInvites(app, userID, newEmail); err != nil {
			log.Printf("auth: email change of account %d did not attach the new address's pending invites: %v", userID, err)
		}
	}
	return userID, oldEmail, newEmail, nil
}

func registerEmailChangeConfirmRoutes(mux appRouteRegistrar, app *App) {
	loginPath := func() string {
		if app.Paths != nil && app.Paths.Login != "" {
			return app.Paths.Login
		}
		return "/login"
	}
	// Opening the link only shows a confirm form. Mail scanners and link
	// previewers fetch every link in a message, so applying the change on
	// this GET would let a recipient's scanner confirm a change nobody there
	// asked for (and hand the requester whatever is addressed to that inbox).
	// The token is not spent here.
	//
	// The form is also not enough on its own. The link goes to an inbox the
	// REQUESTER names, so whoever reads that mail can be talked into pressing
	// a button ("confirm your address to accept the invitation"); the
	// requester's account would then own the address. Confirming therefore
	// takes proof of the requesting account as well as the link: its own
	// signed-in browser (emailChangeSessionOwner), or the account's password.
	mux.HandleFunc("GET /settings/confirm-email", func(w http.ResponseWriter, r *http.Request) {
		if accountSettingsDisabled(w, r, app) {
			return
		}
		token := r.URL.Query().Get("token")
		userID, newEmail, err := pendingEmailChange(app, token)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			serverError(w, r, app, "email change", err, "Your email could not be confirmed. Open the link again.")
			return
		}
		if err != nil {
			authRedirect(w, r, loginPath(), authCodeLinkExpired, "this link is invalid, expired or was already used")
			return
		}
		if allowed, _ := emailAllowedForApp(app, newEmail); !allowed {
			authRedirect(w, r, loginPath(), authCodeLinkExpired, "this link is invalid, expired or was already used")
			return
		}
		renderEmailChangeConfirm(w, r, app, token, newEmail, "", http.StatusOK, !emailChangeSessionOwner(app, r, userID))
	})
	mux.HandleFunc("POST /settings/confirm-email", func(w http.ResponseWriter, r *http.Request) {
		if accountSettingsDisabled(w, r, app) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		r.ParseForm()
		token := r.PostFormValue("token")
		userID, pendingEmail, err := pendingEmailChange(app, token)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			serverError(w, r, app, "email change", err, "Your email could not be confirmed. Open the link again.")
			return
		}
		if err != nil {
			authRedirect(w, r, loginPath(), authCodeLinkExpired, "this link is invalid, expired or was already used")
			return
		}
		if allowed, _ := emailAllowedForApp(app, pendingEmail); !allowed {
			authRedirect(w, r, loginPath(), authCodeLinkExpired, "this link is invalid, expired or was already used")
			return
		}
		askPassword := !emailChangeSessionOwner(app, r, userID)
		if !validateCSRF(r) {
			renderEmailChangeConfirm(w, r, app, token, pendingEmail, "This form expired. Try again.", http.StatusForbidden, askPassword)
			return
		}
		// Refused before the dashboard's own check so the page never asks for
		// a password it would not use (confirmEmailChange refuses again).
		if askPassword && !platformDashboardApp(app) {
			if matched, locked := currentPasswordMatches(app, userID, r.PostFormValue("password")); !matched {
				msg, status := "That password is not correct.", http.StatusForbidden
				if locked {
					msg, status = "Too many attempts. Try again in 15 minutes.", http.StatusTooManyRequests
				}
				renderEmailChangeConfirm(w, r, app, token, pendingEmail, msg, status, true)
				return
			}
		}
		// Read before the change: afterwards the row says the new address is
		// verified and nothing about the old one.
		var oldProven bool
		app.DB.QueryRow("SELECT COALESCE(verified, 0) = 1 FROM _benmore_users WHERE id = ?", userID).Scan(&oldProven)
		_, oldEmail, newEmail, err := confirmEmailChange(app, token)
		var failure *emailChangeFailure
		if errors.As(err, &failure) {
			// The link was not spent, so the same form can be sent again.
			if respondDatabaseBusyText(w, r, "email change", failure.cause) {
				return
			}
			if wantsJSON(r) {
				serverErrorJSONBody(w, r, app, http.StatusInternalServerError, "email change", failure.cause, map[string]any{"ok": false, "error": failure.msg})
				return
			}
			w.Header().Set(requestIDHeader, noteServerError(r, "email change", failure.cause))
			renderEmailChangeConfirm(w, r, app, token, pendingEmail, "We could not update your email. Try again.", http.StatusInternalServerError, askPassword)
			return
		}
		if err != nil {
			authRedirect(w, r, loginPath(), authCodeEmailChangeRefused, err.Error())
			return
		}
		invalidateRequestSession(r) // the account's sessions are gone
		if oldEmail != "" && !strings.EqualFold(oldEmail, newEmail) {
			subject, body := renderAuthEmailChangedNotice(app, r, oldEmail, newEmail)
			app.startWorker("auth.email-changed", func(<-chan struct{}) {
				if err := sendAccountMail(app, oldEmail, subject, body, oldProven); err != nil {
					log.Printf("auth: the old address was not told of an email change (to=%s): %s", logAddressRef(oldEmail), logSendError(err, oldEmail))
				}
			})
		}
		authRedirect(w, r, loginPath(), authCodeEmailChanged, "Email confirmed. Sign in with your new address.")
	})
}

// emailChangeSessionOwner reports whether the request comes from the
// requesting account's own signed-in browser: its session cookie, for a
// direct sign-in (not support impersonation, act-as or a scoped session).
func emailChangeSessionOwner(app *App, r *http.Request, userID int64) bool {
	c, err := requestSessionCookie(r)
	if err != nil || c.Value == "" {
		return false
	}
	s := getAppSession(app, r, c.Value)
	return s != nil && s.UserID == userID && directLoginSession(app, s)
}

// pendingEmailChange returns the requesting account and the new address of
// an unexpired pending change for token, without spending it: sql.ErrNoRows
// when there is none.
func pendingEmailChange(app *App, token string) (int64, string, error) {
	if token == "" {
		return 0, "", sql.ErrNoRows
	}
	ensureEmailChangesTable(app.DB)
	var userID int64
	var newEmail, expires string
	if err := app.DB.QueryRow("SELECT user_id, new_email, expires_at FROM _benmore_email_changes WHERE token_hash = ?", hashResetToken(token)).Scan(&userID, &newEmail, &expires); err != nil {
		return 0, "", err
	}
	if t, err := time.Parse(time.RFC3339, expires); err != nil || time.Now().After(t) {
		return 0, "", sql.ErrNoRows
	}
	return userID, newEmail, nil
}

func renderEmailChangeConfirm(w http.ResponseWriter, r *http.Request, app *App, token, newEmail, message string, status int, askPassword bool) {
	siteName := "your account"
	if app.Design != nil && app.Design.SEO != nil && app.Design.SEO["site_name"] != "" {
		siteName = app.Design.SEO["site_name"]
	}
	writeAuthConfirmPage(w, app, status, emailChangeConfirmPage, "Confirm your new email", map[string]any{
		"Error":       message,
		"Email":       newEmail,
		"Site":        siteName,
		"Token":       token,
		"CSRF":        authMintCSRFToken(authRawSessionID(r)),
		"AskPassword": askPassword,
	})
}

var emailChangeConfirmPage = authConfirmPageSet(`<div class="card"><h1>Confirm your new email</h1>
<p class="lead">Make <strong>{{.Data.Email}}</strong> the email for {{.Data.Site}}? You will be signed out everywhere and sign in again with this address.</p>
{{if .Data.Error}}<p class="note bad" role="alert">{{.Data.Error}}</p>{{end}}
<form method="post" action="/settings/confirm-email"><input type="hidden" name="_csrf" value="{{.Data.CSRF}}"><input type="hidden" name="token" value="{{.Data.Token}}">
{{if .Data.AskPassword}}<p class="small muted">You are not signed in to that account in this browser. To confirm, enter the password of the account that asked for this change.</p>
<label class="field">Account password<input type="password" name="password" autocomplete="current-password" maxlength="128" required autofocus></label>{{end}}
<div class="actions"><button class="btn btn-primary" type="submit">Confirm email change</button></div></form>
<p class="auth-links">If you didn't ask for this, close this page; nothing changes. Don't confirm because a message asked you to: only the account that requested the change can.</p></div>`)
