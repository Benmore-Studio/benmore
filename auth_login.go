//go:build !cli

package main

// Interactive login, signup, OTP verification, logout, and group switching.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func handleSwitchGroup(w http.ResponseWriter, r *http.Request, app *App) {
	mergeJSONBodyIntoForm(r)
	// A JSON client (bm.api, fetch with a JSON body or Accept:
	// application/json) gets JSON; fetch would follow a 303 and hand the
	// caller the home page's HTML. A browser form post keeps the redirect.
	jsonClient := wantsJSON(r)
	fail := func(msg string, code int) {
		if jsonClient {
			httpJSON(w, code, map[string]any{"error": msg})
			return
		}
		http.Error(w, msg, code)
	}
	session := getSession(app, r)
	if session == nil {
		fail("Unauthorized", http.StatusUnauthorized)
		return
	}
	// A cookie-less Bearer request carries its credential explicitly, as on
	// every other authenticated mutation; demanding a CSRF token here would
	// keep a native client's sign-in session from ever switching tenants.
	if !isBearerAuth(r) && !validateCSRF(r) {
		fail("Invalid CSRF token", http.StatusForbidden)
		return
	}
	newGroupID := r.FormValue("group_id")
	if newGroupID == "" {
		fail("group_id required", http.StatusBadRequest)
		return
	}
	// Platform admins can switch to any org; others must belong to the org
	if !session.IsAdmin() {
		// Email-keyed memberships count only for a verified address.
		if _, ok := groupMemberValue(app.Group, session); !ok {
			fail("Verify your email to join this organization", http.StatusForbidden)
			return
		}
		// Only a live membership row (not soft-deleted, active per
		// groups.active_field) lets the user into the organization.
		// A read that failed is not "not a member": the caller is told the
		// switch could not be checked, and nothing is written.
		live, err := groupMembershipLive(newCtxQuerier(r.Context(), app.DB), app.Group, session, newGroupID)
		if err != nil {
			if jsonClient {
				serverErrorJSON(w, r, app, "switch organization", err, "Could not switch organization")
			} else {
				serverError(w, r, app, "switch organization", err, "Could not switch organization")
			}
			return
		}
		if !live {
			fail("Not a member of this organization", http.StatusForbidden)
			return
		}
	}
	// Update session org_id. The tenant lives on the session row: an API
	// token has none, and reporting a switch that did not happen would
	// send the caller's next writes to the tenant it left.
	// Under the request's context: a switch whose caller has gone is not made.
	moved, err := storeTenantSwitch(r.Context(), app, session, newGroupID)
	if err != nil {
		if jsonClient {
			serverErrorJSON(w, r, app, "switch organization", err, "Could not switch organization")
		} else {
			serverError(w, r, app, "switch organization", err, "Could not switch organization")
		}
		return
	}
	if !moved {
		fail("Switching organization needs a sign-in session: an API token can't hold one", http.StatusBadRequest)
		return
	}
	invalidateRequestSession(r)
	announceSessionState(app, session.UserID)
	if jsonClient {
		httpJSON(w, http.StatusOK, map[string]any{"status": "switched", "group_id": newGroupID})
		return
	}
	http.Redirect(w, r, safeSameOriginReferer(r), http.StatusSeeOther)
}

// storeTenantSwitch moves the session to groupID and, in the same
// transaction, remembers the tenant for the account's next sign-in
// (ResolveGroupID). A session somebody else acts through (support, tooling)
// moves alone: where it goes is not the account's choice. false is a
// credential with no session row.
func storeTenantSwitch(ctx context.Context, app *App, session *Session, groupID string) (bool, error) {
	tx, err := app.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE _benmore_sessions SET group_id = ? WHERE id = ?", groupID, session.ID)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	own, err := directLoginSessionErr(tx, session, false)
	if err != nil {
		return false, err
	}
	if own {
		if _, err := tx.Exec("UPDATE _benmore_users SET "+lastSwitchedGroupColumn+" = ? WHERE id = ?", groupID, session.UserID); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// safeSameOriginReferer extracts a safe same-origin redirect path from the
// request's Referer header, falling back to "/" for empty, off-origin,
// protocol-relative, or malformed values so POST /api/_switch_group cannot be
// used as an open redirect.
func safeSameOriginReferer(r *http.Request) string {
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref == "" {
		return "/"
	}
	if isSafeNext(ref) {
		return ref
	}
	u, err := url.Parse(ref)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || r.Host == "" {
		return "/"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "/"
	}
	if billingHostKey(u.Host) != billingHostKey(r.Host) {
		return "/"
	}
	target := u.RequestURI()
	if !isSafeNext(target) {
		return "/"
	}
	return target
}

// authIdentifier returns the configured login field: "email" (default), "username", or "phone".
func authIdentifier(app *App) string {
	if app.Design != nil {
		if id := app.Design.Auth["identifier"]; id == "username" || id == "phone" {
			return id
		}
	}
	return "email"
}

func handleLogin(w http.ResponseWriter, r *http.Request, app *App) {
	// OAuth-only mode (app.yaml auth.oauth_only): refuse password login.
	if oauthOnly(app) {
		authRedirect(w, r, app.Paths.Login, authCodeSocialSignInOnly, "Please sign in with Google.")
		return
	}
	// SPA / TSX clients post application/json; native HTML forms post
	// application/x-www-form-urlencoded. Shim JSON into the form layer
	// so r.FormValue works for both shapes.
	mergeJSONBodyIntoForm(r)

	// CSRF validation - prevent cross-site login attacks
	if !validateCSRF(r) {
		authCSRFRefused(w, r, app.Paths.Login)
		return
	}

	identifier := authIdentifier(app)
	// Accept the identifier from form field "email" (legacy) or the configured field name
	loginValue := strings.TrimSpace(r.FormValue("email"))
	if loginValue == "" {
		loginValue = strings.TrimSpace(r.FormValue(identifier))
	}
	if identifier == "email" {
		loginValue = normalizeEmail(loginValue)
	}
	password := r.FormValue("password")

	if loginValue == "" || password == "" {
		authRedirect(w, r, app.Paths.Login, authCodeMissingFields, "Credentials are required")
		return
	}
	if len(password) > maxPasswordLength {
		authRedirect(w, r, app.Paths.Login, authCodeInvalidCredentials, "Invalid credentials")
		return
	}

	// Domain + allowlist restriction (only applies when identifier is
	// email). Multi-domain + exception-aware via emailAllowedForApp.
	if identifier == "email" {
		if ok, reason := emailAllowedForApp(app, loginValue); !ok {
			authRedirect(w, r, app.Paths.Login, authCodeEmailNotAllowed, reason)
			return
		}
	}

	// Brute force check (per-account). Stops a focused attack on one user.
	defer lockAttempt(loginAttemptKey(loginValue))() // serialize this account's check→verify→record (lockout race)
	if isAccountLocked(app.DB, loginAttemptKey(loginValue)) {
		auditSignInLockedOut(app, "password", "locked", loginValue)
		authRedirect(w, r, app.Paths.Login, authCodeTooManyAttempts, "Too many failed attempts. Try again in 15 minutes.")
		return
	}
	// Per-IP cap: the per-account lock above alone does not stop a spray
	// attack that rotates the username every request, so the source IP is
	// throttled too. clientIP honors trusted forwarded headers only when
	// configured (see platform_shims.clientIP).
	loginIP := clientIP(r)
	if authIsIPLocked(app.DB, loginIP) {
		auditSignInLockedOut(app, "password", "network_locked", loginValue)
		authRedirect(w, r, app.Paths.Login, authCodeTooManyAttempts, "Too many failed attempts from this network. Try again in 15 minutes.")
		return
	}

	var id int64
	var hash string
	var email string
	var deactivated bool
	// Look up user by configured identifier, also fetch email for session
	// creation. Email matches case-insensitively so a row stored with
	// uppercase letters is found.
	query := fmt.Sprintf("SELECT id, COALESCE(password_hash, ''), COALESCE(email, ''), "+accountDeactivatedSQL("")+" FROM _benmore_users WHERE %s = ?", identifier)
	if identifier == "email" {
		query += " COLLATE NOCASE"
	}
	err := app.DB.QueryRow(query, loginValue).Scan(&id, &hash, &email, &deactivated)
	if err != nil {
		// A lookup the database could not serve says nothing about the
		// credentials: never "Invalid credentials", nor a failed attempt that
		// counts towards locking the account.
		if !errors.Is(err, sql.ErrNoRows) {
			answerAuthFault(w, r, app, "sign-in", app.Paths.Login, "Server error", err)
			return
		}
		burnPasswordCheck(password) // same cost as a wrong password: no timing oracle for account existence
		recordLoginAttempt(app.DB, loginAttemptKey(loginValue), false)
		recordLoginAttempt(app.DB, authIPLockKey(loginIP), false) // per-IP counter
		auditSignInRefused(app, "password", "invalid_credentials", 0, loginValue)
		authRedirect(w, r, app.Paths.Login, authCodeInvalidCredentials, "Invalid credentials")
		return
	}

	// Capture the generation before checking the password. Challenge issuance
	// rechecks it while holding the writer, including same-hash resets. Its
	// error is acted on only after the password check below.
	_, proofHash, proofBinding, stateErr := mfaSetupAccountState(app, app.DB, id, email)
	// A deactivated account answers exactly as a wrong password does, even
	// when the password is right: the same bcrypt work, message and failed
	// attempt. A different answer would tell anyone without the password
	// that the address belongs to a deactivated account.
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil || deactivated {
		if hash == "" {
			burnPasswordCheck(password) // an account with no password takes as long
		}
		recordLoginAttempt(app.DB, loginAttemptKey(loginValue), false)
		recordLoginAttempt(app.DB, authIPLockKey(loginIP), false) // per-IP counter
		auditSignInRefused(app, "password", "invalid_credentials", id, email)
		authRedirect(w, r, app.Paths.Login, authCodeInvalidCredentials, "Invalid credentials")
		return
	}
	if respondDatabaseBusyText(w, r, "sign-in", stateErr) {
		return
	}
	if stateErr != nil || !hmac.Equal([]byte(hash), []byte(proofHash)) {
		authRedirect(w, r, app.Paths.Login, authCodeCredentialsChanged, "Credentials changed. Sign in again.")
		return
	}

	// Success
	recordLoginAttempt(app.DB, loginAttemptKey(loginValue), true)

	// A grandfathered, unverified account proves its email before any factor.
	if _, stop := grandfatheredSignInNeedsProof(app, r, id); stop {
		authRedirect(w, r, app.Paths.Login, authCodeEmailUnverified, grandfatheredVerifyMessage)
		return
	}
	// So does any unverified account under auth.require_verified (unless
	// the emailed OTP step below proves the address): its session would be
	// refused on every request, so none is issued, nor an MFA step or
	// enrollment grant that would end in one.
	if msg, stop := requireVerifiedSignInStop(app, r, id); stop {
		refuseUnverifiedSignIn(w, r, app, authCodeEmailUnverified, msg)
		return
	}

	// MFA check: if user has TOTP enabled, require code before creating session
	enrolled, err := accountMFAEnrolled(app.DB, id)
	if err != nil {
		answerAuthFault(w, r, app, "sign-in", app.Paths.Login, "Server error", err)
		return
	}
	if enrolled {
		mfaCode := strings.TrimSpace(r.FormValue("mfa_code"))
		if mfaCode == "" {
			// Keep the accepted password generation and exact OTP lookup key
			// in a one-use challenge; social sign-ins carry no OTP key.
			token, err := issueSignInChallenge(app, tempCookieMFA, id, email, loginValue, proofBinding)
			if err != nil {
				refuseSignInStep(w, r, app, "sign-in", err)
				return
			}
			setFlowCookie(w, flowCookieMFA, token, !app.DevMode, 300)
			sendMFAChallenge(w, r, app)
			return
		}
		completeInlineMFALogin(w, r, app, id, email, loginValue, hash, proofBinding, mfaCode)
		return
	} else {
		// MFA not enrolled. If the user's role appears in
		// `auth.require_mfa_for_roles`, redirect to the enrollment
		// page instead of issuing a session. The setup-token cookie
		// authorises /api/_auth/mfa/setup + /verify on this user's
		// behalf; verify mints the real session on successful enroll.
		//
		// With auth.otp on, the emailed code comes first: the setup token
		// ends in a full session, so minting it on the password alone would
		// skip the OTP. handleVerifyOTP starts enrollment once the code is
		// proven.
		if !otpLoginEnabled(app) {
			need, err := needsMFAEnrollmentWith(app, app.DB, id)
			if err != nil {
				refuseSignInStep(w, r, app, "sign-in", err)
				return
			}
			if need {
				redirectToMFAEnrollment(w, r, app, id, email, hash, proofBinding)
				return
			}
		}
	}

	// OTP check: if auth_otp is set, send a code before creating session
	// Supports email OTP and phone OTP (SMS) depending on identifier config
	if otpLoginEnabled(app) {
		if startLoginOTP(w, r, app, id, email, loginValue, proofBinding) {
			app.DB.Exec("UPDATE _benmore_users SET last_login_at=datetime('now') WHERE id=?", id)
			FireUserHooks(app, "update", id)
			syncPlatformUserFromDashboard(app, email, hash)
		}
		return
	}

	groupID := ResolveGroupID(app.DB, app.Group, email)
	sessionID, err := createPasswordSignInSession(app, id, email, groupID, proofBinding)
	if err != nil {
		refuseSignInStep(w, r, app, "sign-in", err)
		return
	}
	FireUserHooks(app, "update", id)
	// The account sync runs only after the accepted proof was rechecked.
	syncPlatformUserFromDashboard(app, email, hash)

	AttachSessionContext(app.DB, sessionID, r)
	http.SetCookie(w, sessionCookie(sessionID, app.DevMode, app.SessionDuration))

	answerSignedIn(w, r, app, id, signInDestination(app, r.FormValue("next")))
}

// refuseSignInStep answers a sign-in stopped after its password was accepted.
func refuseSignInStep(w http.ResponseWriter, r *http.Request, app *App, where string, err error) {
	if errors.Is(err, errSignInCredentialsChanged) {
		authRedirect(w, r, app.Paths.Login, authCodeCredentialsChanged, "Credentials changed. Sign in again.")
		return
	}
	answerAuthFault(w, r, app, where, app.Paths.Login, "Server error", err)
}

// refuseSignInChallenge answers a code whose half-finished sign-in is not
// there to complete.
func refuseSignInChallenge(w http.ResponseWriter, r *http.Request, app *App, path string, err error) {
	if errors.Is(err, errInvalidSignInChallenge) {
		authRedirect(w, r, path, authCodeStepExpired, "Invalid session. Please log in again.")
		return
	}
	answerAuthFault(w, r, app, "sign-in code", path, "Server error", err)
}

func generateOTP() string {
	b := make([]byte, 3)
	rand.Read(b)
	n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	return fmt.Sprintf("%06d", n%1000000)
}

// startLoginOTP sends the auth.otp sign-in code for an account whose
// password - and second factor, when one is enrolled - already passed, and
// routes the browser to the code step. No session exists until the code is
// proven (handleVerifyOTP). loginValue is the normalized identifier the
// account signed in with; the code row is keyed on it.
func startLoginOTP(w http.ResponseWriter, r *http.Request, app *App, id int64, email, loginValue string, expected ...string) bool {
	binding := ""
	if len(expected) > 0 {
		binding = expected[0]
	}
	code, token, err := prepareLoginOTP(app, id, email, loginValue, binding)
	if err != nil {
		refuseSignInStep(w, r, app, "sign-in code", err)
		return false
	}
	sendLoginOTP(w, r, app, id, email, loginValue, code, token)
	return true
}

func prepareLoginOTP(app *App, id int64, email, loginValue, binding string) (code, token string, err error) {
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	code, token, err = prepareLoginOTPTx(app, tx, id, email, loginValue, binding)
	if err == nil {
		err = tx.Commit()
	}
	return
}

func prepareLoginOTPTx(app *App, tx *sql.Tx, id int64, email, loginValue, binding string) (code, token string, err error) {
	token, err = mintSignInChallengeTx(app, tx, tempCookieOTP, id, email, loginValue, binding)
	if err != nil {
		return "", "", err
	}
	channel, err := loginOTPChannel(app, tx, id, email, loginValue)
	if err != nil {
		return "", "", err
	}
	code, err = storeOTPTx(tx, loginValue, channel)
	return
}

// storeOTPTx replaces the live code of a sign-in key with a new one, so the
// newest code is the only one that works. The row says how the code was sent:
// only a mailed one proves the address.
func storeOTPTx(tx *sql.Tx, key, channel string) (code string, err error) {
	code = generateOTP()
	// The table and its email index are created at startup (ensureOTPTable).
	if _, err = tx.Exec("DELETE FROM _benmore_otp WHERE email=?", key); err != nil {
		return "", err
	}
	_, err = tx.Exec("INSERT INTO _benmore_otp(email,code,attempts,expires_at,channel) VALUES (?,?,0,datetime('now','+10 minutes'),?)", key, code, channel)
	return code, err
}

func sendLoginOTP(w http.ResponseWriter, r *http.Request, app *App, id int64, email, loginValue, code, token string) {
	// A code that could not be sent is logged; the step page can ask for
	// another one.
	_ = deliverLoginOTP(app, r, id, email, loginValue, code)

	// The opaque cookie resolves to the account and exact send-time key in
	// SQLite; username/phone identifiers must not be replaced by the email.
	setFlowCookie(w, flowCookieOTP, token, !app.DevMode, 600)
	sendOTPChallenge(w, r, app)
}

// deliverLoginOTP sends the code of a pending step the way it was stored for
// (loginOTPChannel).
func deliverLoginOTP(app *App, r *http.Request, id int64, email, key, code string) error {
	var channel string
	if err := app.DB.QueryRow("SELECT channel FROM _benmore_otp WHERE email=? AND code=?", key, code).Scan(&channel); err != nil {
		// A newer code has replaced it, or the row cannot be read.
		log.Printf("auth: verification code not sent (user=%d): %v", id, err)
		return err
	}
	if channel == otpChannelSMS {
		phone, err := loginOTPPhone(app, app.DB, id)
		if err != nil {
			log.Printf("auth: verification code not sent (user=%d): %v", id, err)
			return err
		}
		if err := SendSMS(app.Dir, phone, fmt.Sprintf("Your verification code: %s", code)); err != nil {
			log.Printf("auth: SMS send failed for verification code (user=%d): %s", id, logSendError(err, phone))
			return err
		}
		return nil
	}
	// Custom emails/auth-otp.html if present, else branded shell + logo via
	// the shared template helper.
	brand := AppEmailBrand(app, r)
	subject, body := renderAuthOTPEmail(
		app, r, email, code,
		"Your verification code",
		fmt.Sprintf("Enter this code to finish signing in to %s. It expires in 10 minutes.", brand.SiteName),
		"If you didn't try to sign in, you can ignore this email - your account is safe.",
	)
	if err := sendAccountMail(app, email, subject, body, accountEmailProven(app, email)); err != nil {
		log.Printf("auth: email send failed for verification code (user=%d): %s", id, logSendError(err, email))
		return err
	}
	return nil
}

// sendOTPChallenge routes the caller to the OTP verification step after a code
// has been emailed/SMS'd + the _benmore_otp_uid cookie set. A JSON client (one
// that sends Content-Type: application/json, for example) gets a structured
// {otp_required, redirect} so it can navigate to the native /verify-otp page;
// a normal browser form submit gets a 303 to the same page.
func sendOTPChallenge(w http.ResponseWriter, r *http.Request, app *App) {
	// Preserve the post-auth destination across the OTP step. handleVerifyOTP
	// honors `next` on the verify POST, but only if the verify page receives
	// it to echo back as a hidden field - without this, a sign-up that began
	// with a ?next= destination ends at the default redirect instead.
	target := authStepTarget(app.Paths.VerifyOTP, r)
	if wantsJSON(r) {
		httpJSON(w, http.StatusOK, map[string]any{"ok": true, "otp_required": true, "redirect": target})
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// sendMFAChallenge routes the caller to the authenticator-code step once the
// password passed and the one-use MFA step cookie is set. As with the emailed
// code, a JSON client gets {mfa_required, redirect} and a form post a 303.
// fetch would follow a 303 to GET /verify-mfa and hand its caller that
// page's HTML as the result of the sign-in.
func sendMFAChallenge(w http.ResponseWriter, r *http.Request, app *App) {
	target := authStepTarget(app.Paths.VerifyMFA, r)
	if wantsJSON(r) {
		httpJSON(w, http.StatusOK, map[string]any{"ok": true, "mfa_required": true, "redirect": target})
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// authStepTarget is a sign-in step page carrying the request's post-sign-in
// destination (?next=, same-origin paths only), so the page can send it back
// with the step's form and the person lands where they were going.
func authStepTarget(path string, r *http.Request) string {
	next := r.FormValue("next")
	if !isSafeNext(next) {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "next=" + url.QueryEscape(next)
}

func handleVerifyOTP(w http.ResponseWriter, r *http.Request, app *App) {
	mergeJSONBodyIntoForm(r)
	code := strings.TrimSpace(r.FormValue("code"))

	// Keep `next` attached to every bounce back to the verify page so a
	// mistyped code doesn't drop the post-auth destination mid-flow.
	otpPath := authStepTarget(app.Paths.VerifyOTP, r)

	// The step cookie is the ambient credential here and the code is the only
	// secret, so the form carries no CSRF token; but another site (a sibling
	// subdomain is same-site, so SameSite=Lax doesn't stop it) must not be able
	// to post guesses through a visitor's half-finished sign-in and burn the
	// code or lock the step.
	if _, ok := csrfOriginReason(r); !ok {
		authRedirect(w, r, otpPath, authCodeCSRF, "This form expired. Reload the page and try again.")
		return
	}

	cookie, err := requestFlowCookie(r, flowCookieOTP)
	if err != nil || cookie.Value == "" {
		authRedirect(w, r, otpPath, authCodeStepExpired, "Session expired. Please log in again.")
		return
	}

	challenge, err := signInChallengeIdentity(app, app.DB, cookie.Value, tempCookieOTP)
	if err != nil {
		refuseSignInChallenge(w, r, app, otpPath, err)
		return
	}
	id, email, otpKey := challenge.UserID, challenge.Email, challenge.OTPKey

	// Every correct-password login issues a fresh code with 5 tries, so
	// failures must also count per account across codes, or holding the
	// password alone lets a caller keep guessing the second factor.
	otpLockKey := "otp:" + otpKey
	defer lockAttempt(otpLockKey)() // serialize this account's check→verify→record (lockout race)
	if isAccountLocked(app.DB, otpLockKey) {
		authRedirect(w, r, otpPath, authCodeTooManyAttempts, "Too many attempts. Try again in 15 minutes.")
		return
	}

	groupID := ResolveGroupID(app.DB, app.Group, email)
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		serverErrorJSON(w, r, app, "OTP sign-in", err, "Sign-in could not be saved")
		return
	}
	defer tx.Rollback()
	challenge, err = signInChallengeIdentity(app, tx, cookie.Value, tempCookieOTP)
	if err != nil {
		refuseSignInChallenge(w, r, app, otpPath, err)
		return
	}
	var storedCode, channel string
	var attempts int
	err = tx.QueryRow("UPDATE _benmore_otp SET attempts=attempts+1 WHERE email=? AND attempts<5 AND datetime(expires_at)>datetime('now') RETURNING code,attempts,channel", otpKey).Scan(&storedCode, &attempts, &channel)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverErrorJSON(w, r, app, "OTP sign-in", err, "Sign-in could not be saved")
		return
	}
	if err != nil {
		var exists int
		tx.QueryRow("SELECT COUNT(*) FROM _benmore_otp WHERE email=? AND datetime(expires_at)>datetime('now')", otpKey).Scan(&exists)
		if exists > 0 {
			if _, err = tx.Exec("DELETE FROM _benmore_otp WHERE email=?", otpKey); err == nil {
				err = tx.Commit()
			}
			if err != nil {
				serverErrorJSON(w, r, app, "OTP sign-in", err, "Sign-in could not be saved")
				return
			}
			authRedirect(w, r, otpPath, authCodeTooManyAttempts, "Too many attempts. Please log in again.")
			return
		}
		authRedirect(w, r, otpPath, authCodeCodeExpired, "Code expired. Please log in again.")
		return
	}
	if !SecureCompare(code, storedCode) {
		if err = tx.Commit(); err != nil {
			serverErrorJSON(w, r, app, "OTP sign-in", err, "Sign-in could not be saved")
			return
		}
		recordLoginAttempt(app.DB, otpLockKey, false)
		auditSignInRefused(app, "otp", "invalid_code", id, email)
		authRedirect(w, r, otpPath, authCodeInvalidCode, fmt.Sprintf("Invalid code. %d attempts remaining.", 5-attempts))
		return
	}
	needsEnrollment, err := needsMFAEnrollmentWith(app, tx, id)
	if err != nil {
		serverErrorJSON(w, r, app, "OTP sign-in", err, "Sign-in could not be saved")
		return
	}
	var sessionID, setupToken string
	if err = consumeSignInChallenge(tx, challenge); err == nil {
		_, err = tx.Exec("DELETE FROM _benmore_otp WHERE email=?", otpKey)
	}
	provesEmail := authIdentifier(app) != "phone" && channel != otpChannelSMS
	if err == nil && provesEmail {
		_, err = tx.Exec("UPDATE _benmore_users SET verified=1 WHERE id=? AND email=? COLLATE NOCASE", id, email)
	}
	if err == nil {
		if needsEnrollment {
			setupToken = mintMFASetupTokenWith(app, tx, id, email)
			if setupToken == "" {
				err = fmt.Errorf("could not issue enrollment grant")
			}
		} else {
			sessionID, err = createSignInSessionTx(tx, id, email, groupID, app.SessionDuration)
			if err == nil {
				err = auditSignIn(tx, app, "otp", id, email)
			}
		}
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverErrorJSON(w, r, app, "OTP sign-in", err, "Sign-in could not be saved")
		return
	}
	recordLoginAttempt(app.DB, otpLockKey, true)
	clearFlowCookie(w, flowCookieOTP)
	platformEmailProved(app, email, true)
	if provesEmail {
		// The sign-in is committed; a failed invite write is logged and
		// tried again at the next OTP sign-in.
		if err := activateEmailInvites(app, id, email); err != nil {
			log.Printf("auth: OTP sign-in of account %d did not attach its pending invites: %v", id, err)
		}
	}
	if setupToken != "" {
		setFlowCookie(w, flowCookieMFASetup, setupToken, !app.DevMode, int(mfaSetupTokenTTL.Seconds()))
		sendMFASetupStep(w, r, app)
		return
	}
	AttachSessionContext(app.DB, sessionID, r)
	http.SetCookie(w, sessionCookie(sessionID, app.DevMode, app.SessionDuration))

	redirectSignedIn(w, r, app, id, signInDestination(app, r.FormValue("next")))
}

// emailAllowedForApp enforces the app.yaml `auth.domain` + `auth.allow_emails`
// access gate. Returns (allowed, reason).
//
//   - auth.domain: comma-separated list of allowed email domains
//     ("example.com,example.org"). Empty → no domain restriction
//     (every email allowed). A single value is a list of one.
//   - auth.allow_emails: comma-separated exception allowlist of exact
//     addresses that bypass the domain check ("someone@example.net").
//     Useful for personal accounts that should keep access on an
//     otherwise domain-locked app.
//
// Matching is case-insensitive on both sides. Enforced identically on
// signup, login, AND the OAuth callback so no path bypasses the gate.
func emailAllowedForApp(app *App, email string) (bool, string) {
	if app == nil || app.Design == nil {
		return true, ""
	}
	return emailMatchesGate(email,
		app.Design.Auth["domain"], app.Design.Auth["allow_emails"])
}

// oauthOnly reports whether app.yaml set `auth.oauth_only: true` - social
// login is the ONLY path; password login + signup are refused. App-agnostic.
func oauthOnly(app *App) bool {
	if app == nil || app.Design == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(app.Design.Auth["oauth_only"]))
	return v == "true" || v == "1" || v == "yes"
}

// emailMatchesGate is the pure matching core shared by the app-level gate
// (emailAllowedForApp, driven by app.yaml) and any other caller that gates
// sign-up on an address. Sharing it keeps every such gate byte-identical in
// behavior.
//
//   - domainRaw: comma-separated allowed email domains ("a.com,b.org").
//   - allowRaw: comma-separated EXACT allowed addresses ("someone@example.net").
//
// Three modes, by which of the two are set:
//   - both empty  → OPEN (no restriction). The caller's default.
//   - domain set  → domain-locked; allowRaw addresses are exact-match
//     exceptions that bypass the domain check.
//   - domain empty, allow set → CLOSED exact-allowlist: ONLY the addresses in
//     allowRaw are permitted, nobody else (even same-domain addresses that
//     aren't listed are rejected).
//
// Case-insensitive on both sides.
func emailMatchesGate(email, domainRaw, allowRaw string) (bool, string) {
	domainRaw = strings.TrimSpace(domainRaw)
	allowRaw = strings.TrimSpace(allowRaw)
	if domainRaw == "" && allowRaw == "" {
		return true, "" // no restriction configured
	}
	email = strings.ToLower(strings.TrimSpace(email))
	// A gate compares the address, so it must be one address: a list or a
	// second "@" would let a foreign mailbox ride along with an allowed tail.
	if !validAuthEmail(email) {
		return false, "Enter a valid email address."
	}

	// Exact-address allowlist - bypasses the domain check (domain mode) AND is
	// the sole gate in closed exact-allowlist mode.
	if allowRaw != "" {
		for _, a := range strings.Split(allowRaw, ",") {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" && a == email {
				return true, ""
			}
		}
	}

	// Closed exact-allowlist mode: no domain configured, so a non-listed
	// address (regardless of its domain) is rejected.
	if domainRaw == "" {
		return false, "Access is restricted to approved accounts."
	}

	// Domain check - any one of the comma-separated domains matches.
	var domains []string
	for _, d := range strings.Split(domainRaw, ",") {
		if d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "@"))); d != "" {
			domains = append(domains, d)
			if strings.HasSuffix(email, "@"+d) {
				return true, ""
			}
		}
	}
	return false, "Only @" + strings.Join(domains, " / @") + " emails are allowed"
}

func handleSignup(w http.ResponseWriter, r *http.Request, app *App) {
	if refuseDisabledAuthFeature(w, r, app, "signup") {
		return
	}
	// OAuth-only mode (app.yaml auth.oauth_only): no password signup.
	if oauthOnly(app) {
		authRedirect(w, r, app.Paths.Signup, authCodeSocialSignInOnly, "Please sign up with Google.")
		return
	}
	// SPA / TSX clients post application/json; native HTML forms post
	// application/x-www-form-urlencoded. Shim JSON into the form layer
	// so r.FormValue works for both shapes - including signup_fields
	// like first_name, last_name, etc.
	mergeJSONBodyIntoForm(r)

	// CSRF validation - prevent cross-site signup attacks
	if !validateCSRF(r) {
		authCSRFRefused(w, r, app.Paths.Signup)
		return
	}

	email := normalizeEmail(r.FormValue("email"))
	password := r.FormValue("password")

	if email == "" || password == "" {
		authRedirect(w, r, app.Paths.Signup, authCodeMissingFields, "Email and password are required")
		return
	}
	// One plain mailbox: no list, display-name form, "|", control or
	// invisible characters (validAuthEmail, the rule OAuth sign-in and email
	// change share).
	if !validAuthEmail(email) {
		authRedirect(w, r, app.Paths.Signup, authCodeInvalidField, "Invalid email")
		return
	}

	// Domain + allowlist restriction from app.yaml (auth.domain /
	// auth.allow_emails). Multi-domain + exception-aware.
	if ok, reason := emailAllowedForApp(app, email); !ok {
		authRedirect(w, r, app.Paths.Signup, authCodeEmailNotAllowed, reason)
		return
	}
	if msg := undeliverableAddress(app, email); msg != "" {
		authRedirect(w, r, app.Paths.Signup, authCodeInvalidField, msg)
		return
	}

	profile, code, problem := readSignupProfile(app, r)
	if problem != "" {
		authRedirect(w, r, app.Paths.Signup, code, problem)
		return
	}

	if msg := validatePasswordComplexity(password); msg != "" {
		authRedirect(w, r, app.Paths.Signup, authCodeWeakPassword, msg)
		return
	}

	// Abuse limits (auth_signup_limits.go), before the bcrypt hash and the
	// account row: per client address, and per mailbox when this sign-up
	// sends mail (plus-addressing makes unlimited accounts for one inbox).
	if refusal, retry := signupRateLimited(app, r, email); refusal != "" {
		if wantsJSON(r) {
			setRetryAfter(w, retry)
		}
		authRedirect(w, r, app.Paths.Signup, authCodeTooManyAttempts, refusal)
		return
	}
	// After the limits: the answer depends on who was invited.
	if refusal := platformSignupRefusal(app, email); refusal != "" {
		authRedirect(w, r, app.Paths.Signup, authCodeEmailNotAllowed, refusal)
		return
	}

	hash, err := generateBcryptHash([]byte(password))
	if err != nil {
		answerAuthFault(w, r, app, "sign-up", app.Paths.Signup, "Server error", err)
		return
	}

	if profile.username == "" {
		profile.username = GenerateUniqueUsername(app.DB, strings.Split(email, "@")[0], 0)
	}
	fields := []string{"username", "email", "password_hash"}
	placeholders := []string{"?", "?", "?"}
	values := []any{profile.username, email, string(hash)}
	for _, col := range profile.columns {
		fields = append(fields, quoteIdent(col.name))
		placeholders = append(placeholders, "?")
		values = append(values, col.value)
	}

	insertSQL := fmt.Sprintf("INSERT INTO _benmore_users (%s) VALUES (%s)",
		strings.Join(fields, ", "), strings.Join(placeholders, ", "))
	result, err := app.DB.Exec(insertSQL, values...)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			authRedirect(w, r, app.Paths.Signup, authCodeSignupRefused, "Unable to complete sign-up. Try signing in or resetting your password.")
			return
		}
		answerAuthFault(w, r, app, "sign-up", app.Paths.Signup, "Server error", err)
		return
	}

	id, _ := result.LastInsertId()

	// The enrollment decision every other sign-in makes (/login, the token
	// exchange, the OTP step, social and passkey sign-in), taken for the
	// account as it was created: the on_insert hooks fired next are queued
	// jobs, and one that assigns a role may run at any moment from here on.
	// An account such a hook later moves into a listed role is held by the
	// credential gate (mfa_enrollment_gate.go).
	// When it cannot be read, the account exists and nobody is signed in: the
	// next sign-in decides again.
	mustEnrollMFA, enrollErr := needsMFAEnrollmentWith(app, app.DB, id)

	// Fire user hooks (on_insert: _benmore_users)
	FireUserHooks(app, "insert", id)

	// Account sync hook; does nothing unless a hosting build provides it.
	syncPlatformUserFromDashboard(app, email, string(hash))

	// Pending invites for this email (app-level user_roles table) are not
	// activated here: the address is unproven until the verification link,
	// an emailed OTP or a verified OAuth sign-in (markEmailVerified).

	// Email verification (opt-in via auth.verify_email in app.yaml).
	//
	// verify_email sends the verification link; it does not gate sign-in.
	// With verify_email alone this handler mints a full session below, so
	// an app can sign the person in at once and show a "please verify"
	// banner. The gate is a separate config key, auth.require_verified:
	// getSession() refuses every session whose user row is not verified, so
	// with it set this handler issues no session at all (one it couldn't
	// use) and answers email_verification_required; the account signs in
	// once the link is opened. So:
	//   - verify_email=true alone  → email sent, sign-in works unverified
	//   - require_verified=true    → no session until the email is verified
	// An app that needs a hard gate sets require_verified.
	linkSent := false
	if app.Design != nil && app.Design.Auth["verify_email"] == "true" {
		// Mailed only once it is stored: a link that cannot work would leave
		// the account waiting for one.
		if _, err := sendEmailVerificationLink(app, r, email, "Thanks for signing up for %s! Click below to verify your email address."); err != nil {
			log.Printf("auth: signup verification email failed (user=%d): %s", id, logSendError(err, email))
		} else {
			linkSent = true
		}
	}

	// Email 2FA: when auth.otp is on, verify the new account's email with a
	// 6-digit code BEFORE issuing a session. Google/OAuth signups go through
	// the OAuth callback, not here, so they're exempt by construction. The
	// account row already exists; the session is only minted once the code is
	// confirmed on /verify-otp (same flow login uses).
	if otpLoginEnabled(app) {
		code, token, err := prepareLoginOTP(app, id, email, email, "")
		if err != nil {
			serverErrorJSON(w, r, app, "OTP signup", err, "Sign-up could not be saved")
			return
		}
		// Signup proves the email, even when subsequent logins use a phone
		// identifier. Keep its delivery and message distinct from sign-in.
		brand := AppEmailBrand(app, r)
		subject, body := renderAuthOTPEmail(
			app, r, email, code,
			"Your verification code",
			fmt.Sprintf("Enter this code to finish creating your %s account. It expires in 10 minutes.", brand.SiteName),
			"If you didn't sign up, you can ignore this email.",
		)
		if err := sendAccountMail(app, email, subject, body, false); err != nil {
			log.Printf("auth: signup OTP email failed (user=%d): %s", id, logSendError(err, email))
		}
		setFlowCookie(w, flowCookieOTP, token, !app.DevMode, 600)
		sendOTPChallenge(w, r, app)
		return
	}

	// auth.require_verified: the new account is unverified, so a session
	// issued now would be refused on every request (the client saw "not
	// signed in" with no reason). Issue none and say why; the account
	// exists, and signs in once its email is verified.
	if requireVerifiedEmail(app) {
		msg := unverifiedSignupNoLinkMessage
		if linkSent {
			msg = unverifiedSignupLinkMessage
		}
		refuseUnverifiedSignIn(w, r, app, authCodeSignupReceived, msg)
		return
	}

	// A new account whose role is listed in auth.require_mfa_for_roles has no
	// factor: a session issued here would be held on every request and could
	// enroll only by typing the password again. Start the enrollment step
	// instead, as /login does: the setup cookie, and verify issues the
	// session. The password was set by this request. (With auth.otp the OTP
	// step above makes this decision once the code is proven.)
	if enrollErr != nil {
		answerAuthFault(w, r, app, "sign-up", app.Paths.Login, "Your account was created, but you could not be signed in. Sign in to continue.", enrollErr)
		return
	}
	if mustEnrollMFA {
		redirectToMFAEnrollment(w, r, app, id, email, string(hash))
		return
	}

	groupID := ResolveGroupID(app.DB, app.Group, email)
	sessionID := createAuditedSignInSession(app, "signup", id, email, groupID)
	if sessionID == "" {
		answerAuthFault(w, r, app, "sign-up", app.Paths.Login, "Your account was created, but you could not be signed in. Sign in to continue.",
			errors.New("the sign-in session could not be created"))
		return
	}

	AttachSessionContext(app.DB, sessionID, r)

	http.SetCookie(w, sessionCookie(sessionID, app.DevMode, app.SessionDuration))

	destination := signInDestination(app, "")
	if app.Design != nil && app.Design.Auth["signup_redirect"] != "" {
		destination = app.Design.Auth["signup_redirect"]
	}
	answerSignedIn(w, r, app, id, destination)
}

func handleLogout(w http.ResponseWriter, r *http.Request, app *App) {
	if !isBearerAuth(r) && !validateCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	// The session this request authenticates with: the cookie, or a Bearer
	// session token (persistent API tokens are revoked on their own route).
	if id := authRawSessionID(r); id != "" {
		// A session the database could not delete is still live: an error
		// with the cookie kept, never "signed out".
		if err := deleteSessionFromDB(app.DB, id); err != nil {
			if !respondDatabaseBusyText(w, r, "sign-out", err) {
				serverError(w, r, app, "sign-out", err, "You could not be signed out. Try again.")
			}
			return
		}
	}
	invalidateRequestSession(r)
	clearSessionCookies(w, app.DevMode)
	if wantsJSON(r) {
		httpJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	http.Redirect(w, r, app.Paths.Login, http.StatusSeeOther)
}

// handleTokenAuth exchanges email+password for a Bearer token (for native/API clients).
// POST /api/_auth/token with JSON body: {"email": "...", "password": "..."}
// Returns: {"token": "...", "user_id": N, "email": "..."}
func handleTokenAuth(w http.ResponseWriter, r *http.Request, app *App) {
	w.Header().Set("Cache-Control", "no-store")
	if refuseDisabledAuthFeature(w, r, app, "api_tokens") {
		return
	}
	// OAuth-only mode (app.yaml auth.oauth_only): the email+password →
	// Bearer exchange is a password sign-in path, so it must be refused
	// too - otherwise oauth_only would close the interactive login/signup
	// but leave this API path open as a silent password bypass.
	if oauthOnly(app) {
		httpError(w, "password auth is disabled - this app uses social sign-in only", http.StatusForbidden)
		return
	}
	if ok, retry, _ := tokenAuthIPLimiter.Check(appLimiterKey(app, "token", clientRateBucket(clientIP(r)))); !ok {
		httpRateLimited(w, limitSignIn, "rate limited", "sign-in attempts", retry, refusalSignInRateLimit)
		return
	}
	var body struct {
		Email    string `json:"email"` // also accepts username/phone depending on auth.identifier
		Password string `json:"password"`
		Scopes   string `json:"scopes"`   // optional: "contacts:read deals:write"
		MFACode  string `json:"mfa_code"` // required if user has MFA enabled
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httpError(w, "invalid request", http.StatusBadRequest)
		return
	}
	if body.Email == "" || body.Password == "" {
		httpError(w, "email and password required", http.StatusBadRequest)
		return
	}
	if len(body.Password) > maxPasswordLength {
		httpError(w, "password too long", http.StatusBadRequest)
		return
	}
	if authIdentifier(app) == "email" {
		body.Email = normalizeEmail(body.Email)
		// Same auth.domain / auth.allow_emails gate as interactive login.
		if ok, reason := emailAllowedForApp(app, body.Email); !ok {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": reason})
			return
		}
	}

	// Validate scopes if provided
	if body.Scopes != "" {
		if err := validateScopes(body.Scopes); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
	}

	// Check brute force lockout
	defer lockAttempt(loginAttemptKey(body.Email))() // serialize this account's check→verify→record (lockout race)
	if isAccountLocked(app.DB, loginAttemptKey(body.Email)) {
		auditSignInLockedOut(app, "token_exchange", "locked", body.Email)
		httpError(w, "too many attempts, try again later", http.StatusTooManyRequests)
		return
	}
	// The same per-IP failure cap as /login: this is a password sign-in
	// too, and without it a spray rotating identifiers here would dodge the
	// network lock the interactive form applies.
	loginIP := clientIP(r)
	if authIsIPLocked(app.DB, loginIP) {
		auditSignInLockedOut(app, "token_exchange", "network_locked", body.Email)
		httpError(w, "too many failed attempts from this network, try again later", http.StatusTooManyRequests)
		return
	}

	identifier := authIdentifier(app)
	var userID int64
	var pending int
	var hash, email string
	var deactivated bool
	query := fmt.Sprintf("SELECT id, COALESCE(password_hash, ''), COALESCE(email, ''), COALESCE(password_change_required,0), "+accountDeactivatedSQL("")+" FROM _benmore_users WHERE %s = ?", identifier)
	if identifier == "email" {
		query += " COLLATE NOCASE"
	}
	err := app.DB.QueryRow(query, body.Email).Scan(&userID, &hash, &email, &pending, &deactivated)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) { // no wrong password, as in handleLogin
			serverErrorJSON(w, r, app, "token sign-in", err, "sign-in failed")
			return
		}
		burnPasswordCheck(body.Password) // same cost as a wrong password: no timing oracle for account existence
		recordLoginAttempt(app.DB, loginAttemptKey(body.Email), false)
		recordLoginAttempt(app.DB, authIPLockKey(loginIP), false)
		auditSignInRefused(app, "token_exchange", "invalid_credentials", 0, body.Email)
		httpError(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	// Capture the credential generation before the ~250ms bcrypt check, as
	// /login does. The session is minted only while that generation is still
	// current (tokenExchangeSessionTx), so a reset, password change or
	// unverified-account claim that lands during the check (and revokes every
	// credential it can see) cannot be followed by a fresh 30-day Bearer
	// session issued on the old password. Its error is acted on only after the
	// password check, so it is no oracle for the account's state.
	_, proofHash, proofBinding, stateErr := mfaSetupAccountState(app, app.DB, userID, email)

	// A deactivated account is refused exactly like a wrong password, as
	// /login does: no token is issued that every later request would refuse.
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.Password)); err != nil || deactivated {
		if hash == "" {
			burnPasswordCheck(body.Password)
		}
		recordLoginAttempt(app.DB, loginAttemptKey(body.Email), false)
		recordLoginAttempt(app.DB, authIPLockKey(loginIP), false)
		auditSignInRefused(app, "token_exchange", "invalid_credentials", userID, email)
		httpError(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	if stateErr != nil || !hmac.Equal([]byte(hash), []byte(proofHash)) {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "credentials changed; sign in again"})
		return
	}

	recordLoginAttempt(app.DB, loginAttemptKey(body.Email), true)
	if _, stop := grandfatheredSignInNeedsProof(app, r, userID); stop {
		httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{"error": emailVerificationRequiredCode, "message": grandfatheredVerifyMessage}, emailVerificationRequiredCode))
		return
	}
	// auth.require_verified refuses an unverified account's token on every
	// request, so none is issued.
	if msg, stop := requireVerifiedSignInStop(app, r, userID); stop {
		httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{"error": emailVerificationRequiredCode, "message": msg}, emailVerificationRequiredCode))
		return
	}
	// Pending accounts must finish the interactive login path, including any
	// configured email OTP. A password-only token must not bypass that proof.
	if pending != 0 {
		httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{"error": "password_change_required", "redirect": app.Paths.Login}, "password_change_required"))
		return
	}
	// The same holds for every account when auth.otp is set: only the
	// interactive login proves the emailed code, so this exchange can't
	// issue a session on the password alone.
	if app.Design != nil && app.Design.Auth["otp"] == "true" {
		httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{"error": "otp_required", "redirect": app.Paths.Login}, "otp_required"))
		return
	}

	groupID := ResolveGroupID(app.DB, app.Group, email)
	var token string
	// MFA check: if user has TOTP enabled, require mfa_code
	enrolled, err := accountMFAEnrolled(app.DB, userID)
	if err != nil {
		serverErrorJSON(w, r, app, "token sign-in", err, "sign-in failed")
		return
	}
	if enrolled {
		if body.MFACode == "" {
			httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{"error": "mfa_required", "message": "MFA code required"}, "mfa_required"))
			return
		}
		mfaKey := mfaLockKey(userID)
		defer lockAttempt(mfaKey)()
		if isAccountLocked(app.DB, mfaKey) {
			httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many MFA attempts"})
			return
		}
		// The code is spent in the same writer transaction that re-checks the
		// password generation and inserts the session, as the inline /login
		// MFA path does: a storage failure cannot eat a backup code, and a
		// reset cannot be followed by a session from the earlier proof.
		var badCode bool
		token, badCode, err = tokenExchangeSessionTx(app, userID, email, groupID, body.Scopes, proofBinding, body.MFACode)
		if badCode {
			recordLoginAttempt(app.DB, mfaKey, false)
			if err != nil {
				serverErrorJSON(w, r, app, "token exchange MFA", err, mfaUncheckedText)
				return
			}
			auditSignInRefused(app, "token_exchange", "invalid_code", userID, email)
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid MFA code"})
			return
		}
		if err == nil {
			recordLoginAttempt(app.DB, mfaKey, true)
		}
	} else {
		// MFA not enrolled. If the user's role appears in
		// `auth.require_mfa_for_roles`, withhold the session and return
		// a short-lived setup token - the SPA then drives enrollment
		// via /api/_auth/mfa/setup + /verify, and verify mints the
		// real session on successful enrollment.
		var need bool
		if need, err = needsMFAEnrollmentWith(app, app.DB, userID); err != nil {
			serverErrorJSON(w, r, app, "token sign-in", err, "sign-in failed")
			return
		}
		if need {
			role := getUserRole(app.DB, userID)
			// Bound to the generation captured before bcrypt, not only the hash,
			// so an identical-hash reset during the check voids it too.
			setupToken := mintMFASetupToken(app, userID, email, hash, proofBinding)
			if setupToken == "" {
				httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "credentials changed; sign in again"})
				return
			}
			httpJSON(w, http.StatusOK, map[string]any{
				"mfa_setup_required": true,
				"setup_token":        setupToken, // the account's email, never the typed identifier
				"user_id":            userID,
				"email":              body.Email,
				"role":               role,
				"message":            "MFA enrollment is required for your role. Use setup_token via the X-MFA-Setup-Token header on /api/_auth/mfa/setup then /api/_auth/mfa/verify - a full session is returned on successful verify.",
			})
			return
		}
		token, _, err = tokenExchangeSessionTx(app, userID, email, groupID, body.Scopes, proofBinding, "")
	}
	if errors.Is(err, errSignInCredentialsChanged) {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "credentials changed; sign in again"})
		return
	}
	if err != nil || token == "" {
		if err == nil {
			err = errors.New("no session was created")
		}
		serverErrorJSON(w, r, app, "token sign-in", err, "session could not be created")
		return
	}
	FireUserHooks(app, "update", userID)
	// Each exchange leaves a session behind for the whole session lifetime;
	// the account keeps its newest ones (auth_credential_caps.go).
	trimTokenExchangeSessions(app.DB, userID)

	AttachSessionContext(app.DB, token, r)

	resp := map[string]any{
		"token":   token,
		"user_id": userID,
		"email":   body.Email,
	}
	if body.Scopes != "" {
		resp["scopes"] = body.Scopes
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}
