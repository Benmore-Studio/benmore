//go:build !cli

package main

// Password recovery and email-verification token storage and handlers.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// EnsurePasswordResetsTable creates the password reset tokens table.
func EnsurePasswordResetsTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_password_resets (
		token TEXT PRIMARY KEY,
		email TEXT NOT NULL,
		expires_at DATETIME NOT NULL,
		used INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	// Add type column to distinguish reset vs verify tokens (migration-safe)
	db.Exec("ALTER TABLE _benmore_password_resets ADD COLUMN type TEXT DEFAULT 'reset'")
	// Cleanup expired tokens
	db.Exec("DELETE FROM _benmore_password_resets WHERE datetime(expires_at) < datetime('now')")
}

// hashResetToken returns the SHA-256 hex of a password-reset / email-verify
// token. Tokens are stored hashed so a DB-read leak (a backup, a SQL
// console) can't expose live account-takeover links - same posture as API
// tokens. The raw token only ever exists inside the email.
func hashResetToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// maxLiveResetLinks is how many unused, unexpired reset links one address
// may hold at once (handleForgotPassword).
const maxLiveResetLinks = 3

// dispatchAuthEmail runs a credential email's delivery off the request
// path. Tests replace it to deliver synchronously.
var dispatchAuthEmail = func(send func()) { safeGo("auth.email", send) }

func handleForgotPassword(w http.ResponseWriter, r *http.Request, app *App) {
	if refuseDisabledAuthFeature(w, r, app, "password_reset") {
		return
	}
	page := app.Paths.ForgotPassword
	mergeJSONBodyIntoForm(r)
	// Same CSRF rule as login and signup: framework-served forms carry the
	// token (injected field or <meta>), and a cross-site page must not be
	// able to fire reset mail at an address.
	if !validateCSRF(r) {
		authCSRFRefused(w, r, page)
		return
	}
	email := normalizeEmail(r.FormValue("email"))
	if email == "" {
		authRedirect(w, r, page, authCodeMissingFields, "Email is required")
		return
	}
	// Many requests for many addresses is a list being walked; the operator
	// gets one log line for it (auth_burst.go). Counted here, so an address
	// with no account and one the limiter below turns away count as well.
	noteResetRequest(app.DB, email, clientIP(r), time.Now())

	// Per-target cooldown: cap reset emails per address so an attacker can't
	// inbox-bomb a known user or flood _benmore_password_resets. Checked
	// before the existence lookup so the response timing/behavior is uniform
	// regardless of whether the account exists (no enumeration signal).
	// The answer is the same for every address and every outcome below; what
	// was skipped, and why, goes to the log only.
	answer := func() {
		authSucceeded(w, r, page, resetRequestedMessage, map[string]any{"message": resetRequestedMessage})
	}
	if ok, _, first := forgotPasswordLimiter.Check(appLimiterKey(app, "fp", mailboxRateKey(email))); !ok {
		if first {
			log.Printf("auth: password-reset link not sent (to=%s): more than %d requests for this mailbox in %d minutes", logAddressRef(email), recipientMailRate, int(recipientMailWindow.Minutes()))
		}
		answer()
		return
	}

	// Only send email if the account exists.
	var count int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_users WHERE email = ? COLLATE NOCASE", email).Scan(&count); err != nil {
		// The answer stays the same for every address; the log says why no
		// link went out.
		log.Printf("auth: password-reset link not sent, account lookup failed (to=%s): %v", logAddressRef(email), err)
	}
	// Build the reset URL from a configured origin, never a client-supplied
	// Host: without one no link is sent (securityLinkBaseURL logs the fix),
	// and the response stays the same so account existence isn't revealed.
	// Resolved for every address, so this work doesn't time the lookup.
	linkBase, linkOK := securityLinkBaseURL(app, r)
	// A new request does not retire the address's earlier unused links:
	// anyone can ask for a link to any address, and retiring them would let a
	// stranger kill the link the owner is about to click. Every link still
	// dies when it expires (resetLinkLifetime) or when one of them is used (the reset
	// revokes the rest, cancelPendingRecovery). At most maxLiveResetLinks are
	// live per address; past that a request sends nothing until one ends,
	// which also caps reset mail per address beyond the in-memory limiter.
	token := generateToken(32)
	if count > 0 && linkOK && storeResetLink(app.DB, email, token, resetLinkLifetime(app)) {
		resetURL := fmt.Sprintf("%s%s?token=%s", linkBase, app.Paths.ResetPassword, token)
		subject, body := renderAuthResetPasswordEmail(app, r, email, resetURL)
		// Delivery (the round trip to the mail service) is the slow step
		// that only a real account takes; sending it off the request keeps
		// the response time the same whether or not the address exists.
		dispatchAuthEmail(func() {
			if err := sendAccountMail(app, email, subject, body, accountEmailProven(app, email)); err != nil {
				log.Printf("auth: password-reset email failed (to=%s): %s", logAddressRef(email), logSendError(err, email))
			}
		})
	}

	answer()
}

// resetRequestedMessage is what POST /forgot-password tells everybody.
const resetRequestedMessage = "If that email exists, a reset link has been sent. If you asked before, use the newest link you received."

// How long an emailed reset link works: auth.reset_link_minutes, an hour when
// unset. The write gate refuses a value outside the bounds; at run time such a
// value leaves the default in force.
const (
	defaultResetLinkMinutes = 60
	minResetLinkMinutes     = 15
	maxResetLinkMinutes     = 24 * 60
)

func parseResetLinkMinutes(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil && n >= minResetLinkMinutes && n <= maxResetLinkMinutes
}

func resetLinkLifetime(app *App) time.Duration {
	minutes := defaultResetLinkMinutes
	if app != nil && app.Design != nil {
		if n, ok := parseResetLinkMinutes(app.Design.Auth["reset_link_minutes"]); ok {
			minutes = n
		}
	}
	return time.Duration(minutes) * time.Minute
}

// lifetimeText says a whole number of minutes the way a person does.
func lifetimeText(d time.Duration) string {
	minutes := int(d.Minutes())
	switch {
	case minutes == 60:
		return "1 hour"
	case minutes%60 == 0:
		return fmt.Sprintf("%d hours", minutes/60)
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// storeResetLink records a reset link for email that works for lifetime,
// unless the address already holds maxLiveResetLinks live ones. Reports
// whether it was stored, so mail goes out only for a link that works.
func storeResetLink(db *sql.DB, email, token string, lifetime time.Duration) bool {
	res, err := db.Exec(`INSERT INTO _benmore_password_resets (token, email, expires_at, type)
		SELECT ?, ?, ?, 'reset' WHERE (SELECT COUNT(*) FROM _benmore_password_resets
			WHERE type = 'reset' AND used = 0 AND email = ? COLLATE NOCASE AND datetime(expires_at) > datetime('now')) < ?`,
		hashResetToken(token), email, time.Now().Add(lifetime).UTC().Format(time.RFC3339), email, maxLiveResetLinks)
	if err != nil {
		log.Printf("auth: password-reset link not stored: %v", err)
		return false
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		log.Printf("auth: password-reset link not sent (to=%s): %d unused links to this address are still valid", logAddressRef(email), maxLiveResetLinks)
	}
	return err == nil && n == 1
}

// resetLinkCheckLimiter caps how many links one client may ask about. A
// guessed token has 256 bits against it; this keeps the read cheap to refuse.
var resetLinkCheckLimiter = NewRateLimiter(30, 10*time.Minute)

// resetLinkAccount reads the account a reset link is for: sql.ErrNoRows when
// the link is unknown, used or expired, or its account is gone.
func resetLinkAccount(db *sql.DB, token string) (userID int64, email, passwordHash string, pending bool, err error) {
	err = db.QueryRow(`SELECT u.id,COALESCE(u.email,''),COALESCE(u.password_hash,''),COALESCE(u.password_change_required,0)<>0
  FROM _benmore_password_resets p JOIN _benmore_users u ON u.email=p.email COLLATE NOCASE
  WHERE p.token = ? AND datetime(p.expires_at)>datetime('now') AND p.used=0 AND p.type='reset'`,
		hashResetToken(token)).Scan(&userID, &email, &passwordHash, &pending)
	return
}

// handleResetLinkCheck answers GET /api/_auth/reset-password?token=: whether
// POST /reset-password would take the link, so a page can say it is dead
// before a new password is typed. It spends nothing and names no account.
func handleResetLinkCheck(w http.ResponseWriter, r *http.Request, app *App) {
	if refuseDisabledAuthFeature(w, r, app, "password_reset") {
		return
	}
	if ok, retry, _ := resetLinkCheckLimiter.Check(appLimiterKey(app, "reset-check", clientRateBucket(clientIP(r)))); !ok {
		refuseRateLimited(w, r, retry)
		return
	}
	_, _, _, _, err := resetLinkAccount(app.DB, r.URL.Query().Get("token"))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverErrorJSON(w, r, app, "password reset", err, "The link could not be checked")
		return
	}
	noStorePrivate(w)
	httpJSON(w, http.StatusOK, map[string]any{"valid": err == nil})
}

func handleResetPassword(w http.ResponseWriter, r *http.Request, app *App) {
	if refuseDisabledAuthFeature(w, r, app, "password_reset") {
		return
	}
	page := app.Paths.ResetPassword
	mergeJSONBodyIntoForm(r)
	token := r.FormValue("token")
	password := r.FormValue("password")
	confirm := r.FormValue("confirm")

	if token == "" {
		authRedirect(w, r, page, authCodeLinkExpired, "Invalid reset link")
		return
	}
	// A rejected password sends the form back with the link's token, so the
	// person can try again from the same page: without it the page would hold
	// an empty token and every retry would fail as an invalid link. The token is
	// the one the emailed link already carried in its URL.
	retry := page + "?token=" + url.QueryEscape(token)
	if password == "" {
		authRedirect(w, r, retry, authCodeMissingFields, "Password is required")
		return
	}
	if _, sent := r.Form["confirm"]; !sent {
		authRedirect(w, r, retry, authCodeMissingFields, "The confirm field is required: send the new password again as confirm")
		return
	}
	if password != confirm {
		authRedirect(w, r, retry, authCodePasswordMismatch, "Passwords do not match")
		return
	}
	if msg := validatePasswordComplexity(password); msg != "" {
		authRedirect(w, r, retry, authCodeWeakPassword, msg)
		return
	}

	// Resolve proof without consuming it until the credential update can commit.
	userID, email, previousHash, pending, err := resetLinkAccount(app.DB, token)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		answerAuthFault(w, r, app, "password reset", retry, "Server error", err)
		return
	}
	if err != nil {
		authRedirect(w, r, page, authCodeLinkExpired, "Invalid or expired reset link")
		return
	}
	if len(password) > maxBcryptBytes {
		authRedirect(w, r, retry, authCodeWeakPassword, "Password must be at most 72 bytes")
		return
	}
	if pending && bcrypt.CompareHashAndPassword([]byte(previousHash), []byte(password)) == nil {
		authRedirect(w, r, retry, authCodeWeakPassword, "Choose a different password from the temporary password")
		return
	}
	// The link is still unused after a fault, so the page keeps it.
	writeFault := func(err error) {
		answerAuthFault(w, r, app, "password reset", retry, "Server error", err)
	}
	hash, err := generateBcryptHash([]byte(password))
	if err != nil {
		writeFault(err)
		return
	}
	tx, err := app.DB.Begin()
	if err != nil {
		writeFault(err)
		return
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE _benmore_password_resets SET used=1 WHERE token = ? AND used=0 AND type='reset' AND datetime(expires_at)>datetime('now')", hashResetToken(token))
	if err != nil {
		writeFault(err)
		return
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		authRedirect(w, r, page, authCodeLinkExpired, "Reset link already used")
		return
	}
	result, err = tx.Exec("UPDATE _benmore_users SET password_hash=?,password_change_required=0 WHERE id=? AND COALESCE(password_hash,'')=?", string(hash), userID, previousHash)
	if err != nil {
		writeFault(err)
		return
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		authRedirect(w, r, page, authCodeCredentialsChanged, "Credentials changed. Request a new reset link.")
		return
	}
	factorRemoved, err := clearUnverifiedAccountMFA(tx, userID)
	if err == nil && factorRemoved {
		err = auditMFARemovedBy(tx, app, userID, email, "password_reset")
	}
	if err != nil {
		writeFault(err)
		return
	}
	if err := revokePasswordCredentials(tx, userID); err != nil {
		writeFault(err)
		return
	}
	// Passkeys are sign-ins of their own, registered from sessions the old
	// password produced. A reset is how an owner takes an account back (from
	// someone who registered the address first, or who held a session), so
	// they go with the sessions; the owner can add new ones once signed in.
	if _, err := revokeAccountPasskeys(tx, userID); err != nil {
		writeFault(err)
		return
	}
	if _, err := tx.Exec(`INSERT INTO _benmore_audit_log(action,table_name,row_id,user_id,user_email) VALUES ('password_reset','_benmore_users',?,?,?)`, userID, userID, email); err != nil {
		writeFault(err)
		return
	}
	if err := tx.Commit(); err != nil {
		writeFault(err)
		return
	}
	invalidateRequestSession(r) // the account's sessions are gone
	// A completed reset link proves the address and replaces the password;
	// a hosting build is told so (a no-op otherwise).
	platformPasswordChanged(app, email, string(hash), true)

	authSucceeded(w, r, app.Paths.Login, "Password updated. Sign in with your new password.", map[string]any{"redirect": app.Paths.Login})
}

// clearUnverifiedAccountMFA removes the second factor (secret, backup codes,
// a pending enrollment and its replay marker) from an account whose address
// was never verified. A reset link proves the mailbox, but an unverified
// account may have been registered, and enrolled, by someone else; their
// authenticator would survive the reset and lock the real owner out. A
// verified account keeps its factor. removed says an active factor went (a
// pending enrollment is none), which the caller records as mfa_removed.
func clearUnverifiedAccountMFA(tx *sql.Tx, userID int64) (removed bool, err error) {
	var cols int
	if err := tx.QueryRow("SELECT COUNT(*) FROM pragma_table_info('_benmore_users') WHERE name IN ('totp_secret', 'backup_codes', 'mfa_last_totp', 'mfa_last_totp_at')").Scan(&cols); err != nil {
		return false, err
	}
	if cols != 4 {
		return false, nil // MFA columns are added together at startup
	}
	enrolled, err := accountMFAEnrolled(tx, userID)
	if err != nil {
		return false, err
	}
	res, err := tx.Exec(`UPDATE _benmore_users SET totp_secret = NULL, backup_codes = NULL, mfa_last_totp = NULL, mfa_last_totp_at = NULL
		WHERE id = ? AND COALESCE(verified, 0) = 0`, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return enrolled && n == 1, err
}
