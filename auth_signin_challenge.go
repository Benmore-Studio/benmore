//go:build !cli

package main

import (
	"crypto/hmac"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Half-finished sign-ins are credentials too. Keep only a hashed, purpose-bound
// challenge in SQLite and bind it to the credential generation already rotated
// by every password write, including same-value operator resets. Signed step
// cookies carry neither revocation nor one-use state and fail closed.
const signInChallengePrefix = "signin-v1."

func ensureSignInChallenges(db *sql.DB) error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS _benmore_signin_challenges (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, purpose TEXT NOT NULL, email TEXT NOT NULL, otp_key TEXT NOT NULL, credential_binding TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_benmore_signin_challenges_user ON _benmore_signin_challenges(user_id,expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_benmore_signin_challenges_expiry ON _benmore_signin_challenges(expires_at)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("ensure sign-in challenges: %w", err)
		}
	}
	// How often, and when last, the code of a pending step was sent
	// (reissueLoginOTP). A step stored without them counts as never sent.
	for _, col := range []string{"code_resends INTEGER NOT NULL DEFAULT 0", "code_sent_at INTEGER NOT NULL DEFAULT 0"} {
		if _, err := db.Exec("ALTER TABLE _benmore_signin_challenges ADD COLUMN " + col); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("ensure sign-in challenges: %w", err)
		}
	}
	return nil
}

// ensureOTPTable creates the emailed/SMS sign-in code table once, with an
// index on the lookup key: every verify and re-issue reads by it.
// CleanExpiredSessions removes expired codes.
func ensureOTPTable(db *sql.DB) error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS _benmore_otp (email TEXT, code TEXT, attempts INTEGER DEFAULT 0, expires_at DATETIME, channel TEXT NOT NULL DEFAULT '')`,
		`CREATE INDEX IF NOT EXISTS idx_benmore_otp_email ON _benmore_otp(email)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("ensure sign-in codes: %w", err)
		}
	}
	if _, err := db.Exec("ALTER TABLE _benmore_otp ADD COLUMN channel TEXT NOT NULL DEFAULT ''"); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		return fmt.Errorf("ensure sign-in codes: %w", err)
	}
	return nil
}

type signInChallenge struct {
	UserID                       int64
	Email, OTPKey, Binding, Hash string
}

// errInvalidSignInChallenge is a half-finished sign-in that no longer counts.
// Any other error is the database's and says nothing about the person's step.
var errInvalidSignInChallenge = errors.New("invalid sign-in challenge")

func signInChallengeIdentity(app *App, q mfaSetupQuerier, raw, purpose string) (signInChallenge, error) {
	var c signInChallenge
	if !strings.HasPrefix(raw, signInChallengePrefix) || len(raw) > 200 {
		return c, errInvalidSignInChallenge
	}
	c.Hash = sessionStorageKey(raw)
	err := q.QueryRow(`SELECT user_id,email,otp_key,credential_binding FROM _benmore_signin_challenges WHERE token_hash=? AND purpose=? AND expires_at>?`, c.Hash, purpose, time.Now().Unix()).Scan(&c.UserID, &c.Email, &c.OTPKey, &c.Binding)
	if errors.Is(err, sql.ErrNoRows) {
		return c, errInvalidSignInChallenge
	}
	if err != nil {
		return c, err
	}
	email, err := credentialsUnchanged(app, q, c.UserID, c.Email, c.Binding)
	if errors.Is(err, errSignInCredentialsChanged) {
		return c, errInvalidSignInChallenge
	}
	if err != nil {
		return c, err
	}
	if allowed, _ := emailAllowedForApp(app, email); !allowed {
		return c, errInvalidSignInChallenge
	}
	c.Email = email
	return c, nil
}

// The caller holds the writer transaction. expected is the account binding from
// before password verification (or the preceding verified step), preventing a
// reset racing that proof from blessing the old proof with a fresh generation.
func mintSignInChallengeTx(app *App, tx *sql.Tx, purpose string, userID int64, email, key, expected string) (string, error) {
	current, _, binding, err := mfaSetupAccountState(app, tx, userID, email)
	if err != nil || (expected != "" && !hmac.Equal([]byte(binding), []byte(expected))) {
		return "", errSignInCredentialsChanged
	}
	if purpose != tempCookieMFA && purpose != tempCookieOTP {
		return "", errors.New("invalid sign-in purpose")
	}
	if _, err = tx.Exec("DELETE FROM _benmore_signin_challenges WHERE expires_at<=?", time.Now().Unix()); err != nil {
		return "", err
	}
	// Each authenticated issuance keeps at most 20 live steps for this account.
	if _, err = tx.Exec(`DELETE FROM _benmore_signin_challenges WHERE token_hash IN (SELECT token_hash FROM _benmore_signin_challenges WHERE user_id=? ORDER BY expires_at DESC, rowid DESC LIMIT -1 OFFSET 19)`, userID); err != nil {
		return "", err
	}
	token := signInChallengePrefix + generateToken(32)
	ttl := 5 * time.Minute
	if purpose == tempCookieOTP {
		ttl = otpStepLifetime
	}
	now := time.Now()
	_, err = tx.Exec(`INSERT INTO _benmore_signin_challenges(token_hash,user_id,purpose,email,otp_key,credential_binding,expires_at,code_sent_at) VALUES (?,?,?,?,?,?,?,?)`, sessionStorageKey(token), userID, purpose, current, key, binding, now.Add(ttl).Unix(), now.Unix())
	if err != nil {
		return "", err
	}
	return token, nil
}

func signInWriteTx(db *sql.DB) (*sql.Tx, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	// Acquire the SQLite writer before reads even on a deferred fixture DSN.
	if _, err = tx.Exec("UPDATE _benmore_users SET id=id WHERE 0"); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

// mintSignInChallenge is issueSignInChallenge for a caller that treats every
// failure alike: "" when no step was stored.
func mintSignInChallenge(app *App, purpose string, userID int64, email, key string, expected ...string) string {
	if app == nil || app.DB == nil {
		return ""
	}
	binding := ""
	if len(expected) > 0 {
		binding = expected[0]
	}
	token, err := issueSignInChallenge(app, purpose, userID, email, key, binding)
	if err != nil {
		return ""
	}
	return token
}

func issueSignInChallenge(app *App, purpose string, userID int64, email, key, binding string) (string, error) {
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	token, err := mintSignInChallengeTx(app, tx, purpose, userID, email, key, binding)
	if err != nil {
		return "", err
	}
	return token, tx.Commit()
}

func consumeSignInChallenge(tx *sql.Tx, c signInChallenge) error {
	res, err := tx.Exec("DELETE FROM _benmore_signin_challenges WHERE token_hash=?", c.Hash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("sign-in challenge already used")
	}
	return nil
}

func createPasswordSignInSession(app *App, id int64, email, groupID, binding string) (string, error) {
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := credentialsUnchanged(app, tx, id, email, binding); err != nil {
		return "", err
	}
	if err := passwordIsEnough(app, tx, id); err != nil {
		return "", err
	}
	token, err := createSignInSessionTx(tx, id, email, groupID, app.SessionDuration)
	if err == nil {
		err = auditSignIn(tx, app, "password", id, email)
	}
	if err == nil {
		_, err = tx.Exec("UPDATE _benmore_users SET last_login_at=datetime('now') WHERE id=?", id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return "", err
	}
	return token, nil
}

// errSignInCredentialsChanged reports that the account's credential
// generation moved between the password check and the session write.
var errSignInCredentialsChanged = errors.New("credentials changed")

// credentialsUnchanged returns the account's address while its credentials are
// still the ones binding was taken from, and errSignInCredentialsChanged when
// they moved. Any other error is a read that failed.
func credentialsUnchanged(app *App, q mfaSetupQuerier, id int64, email, binding string) (string, error) {
	current, _, now, err := mfaSetupAccountState(app, q, id, email)
	if errors.Is(err, errMFASetupState) || err == nil && (binding == "" || !hmac.Equal([]byte(binding), []byte(now))) {
		return "", errSignInCredentialsChanged
	}
	return current, err
}

// passwordIsEnough checks, in the transaction that issues the session, that
// the account has no second factor to prove and none to enroll. A factor that
// cannot be read is an error, never "none".
func passwordIsEnough(app *App, tx *sql.Tx, id int64) error {
	enrolled, err := accountMFAEnrolled(tx, id)
	if err != nil {
		return err
	}
	needsEnrollment, err := needsMFAEnrollmentWith(app, tx, id)
	if err != nil {
		return err
	}
	if enrolled || needsEnrollment {
		return errSignInCredentialsChanged
	}
	return nil
}

// tokenExchangeSessionTx is createPasswordSignInSession for POST
// /api/_auth/token. One writer transaction re-checks the generation captured
// before bcrypt, spends the MFA code when one is given (badCode reports a
// refused code, with nothing committed, and an error beside it a code that
// could not be checked), re-checks that no enrollment is due
// and inserts the exchange session (login_at = loginAtTokenExchange). Doing
// all of it in one transaction means a reset landing between the password
// check and the INSERT cannot leave a Bearer session its revocation never
// saw.
func tokenExchangeSessionTx(app *App, id int64, email, groupID, scopes, binding, mfaCode string) (token string, badCode bool, err error) {
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	if _, err := credentialsUnchanged(app, tx, id, email, binding); err != nil {
		return "", false, err
	}
	if mfaCode != "" {
		if ok, err := validateMFACodeWith(tx, id, mfaCode); !ok {
			return "", true, err
		}
	} else if err := passwordIsEnough(app, tx, id); err != nil {
		return "", false, err
	}
	token, err = insertSessionRow(tx, id, email, groupID, app.SessionDuration, scopes, loginAtTokenExchange)
	if err == nil {
		err = auditSignIn(tx, app, "token_exchange", id, email)
	}
	if err == nil {
		_, err = tx.Exec("UPDATE _benmore_users SET last_login_at=datetime('now') WHERE id=?", id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return "", false, err
	}
	return token, false, nil
}

// Inline password+MFA sign-in uses the same atomic successful-factor boundary
// as the separate MFA page. In particular a storage failure cannot eat a backup
// code, and a reset cannot create a new session from an earlier password proof.
func completeInlineMFALogin(w http.ResponseWriter, r *http.Request, app *App, id int64, email, key, passwordHash, binding, code string) {
	mfaKey := mfaLockKey(id)
	defer lockAttempt(mfaKey)()
	if isAccountLocked(app.DB, mfaKey) {
		authRedirect(w, r, app.Paths.Login, authCodeTooManyAttempts, "Too many MFA attempts. Try again in 15 minutes.")
		return
	}
	groupID := ResolveGroupID(app.DB, app.Group, email)
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		serverErrorJSON(w, r, app, "MFA sign-in", err, "Sign-in could not be saved")
		return
	}
	defer tx.Rollback()
	_, _, current, err := mfaSetupAccountState(app, tx, id, email)
	if err != nil || binding == "" || !hmac.Equal([]byte(binding), []byte(current)) {
		authRedirect(w, r, app.Paths.Login, authCodeCredentialsChanged, "Credentials changed. Sign in again.")
		return
	}
	if ok, err := validateMFACodeWith(tx, id, code); !ok {
		tx.Rollback()
		recordLoginAttempt(app.DB, mfaKey, false)
		if err != nil {
			serverErrorJSON(w, r, app, "MFA sign-in", err, mfaUncheckedText)
			return
		}
		auditSignInRefused(app, "totp", "invalid_code", id, email)
		authRedirect(w, r, app.Paths.Login, authCodeInvalidCode, "Invalid MFA code")
		return
	}
	var sessionID, otpCode, otpToken string
	if otpLoginEnabled(app) {
		otpCode, otpToken, err = prepareLoginOTPTx(app, tx, id, email, key, binding)
	} else {
		sessionID, err = createSignInSessionTx(tx, id, email, groupID, app.SessionDuration)
		if err == nil {
			err = auditSignIn(tx, app, "totp", id, email)
		}
	}
	if err == nil {
		_, err = tx.Exec("UPDATE _benmore_users SET last_login_at=datetime('now') WHERE id=?", id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverErrorJSON(w, r, app, "MFA sign-in", err, "Sign-in could not be saved")
		return
	}
	recordLoginAttempt(app.DB, mfaKey, true)
	FireUserHooks(app, "update", id)
	syncPlatformUserFromDashboard(app, email, passwordHash)
	if otpToken != "" {
		sendLoginOTP(w, r, app, id, email, key, otpCode, otpToken)
		return
	}
	AttachSessionContext(app.DB, sessionID, r)
	http.SetCookie(w, sessionCookie(sessionID, app.DevMode, app.SessionDuration))
	answerSignedIn(w, r, app, id, signInDestination(app, r.FormValue("next")))
}
