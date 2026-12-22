//go:build !cli

package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const passwordChangePagePath = "/auth/change-password"
const passwordChangeAPIPath = "/api/_auth/change-password"

// This identity deliberately is not a Session: it can only replace a temporary
// password. Normal session and API-token resolution deny pending users.
type passwordChangeIdentity struct {
	UserID                 int64
	Email, Hash, SessionID string
}

func pendingPasswordChange(app *App, r *http.Request) *passwordChangeIdentity {
	if app == nil || app.DB == nil {
		return nil
	}
	// An app whose sign-in a hosting router owns holds no password that
	// counts: the router's gate sends a pending account to its change page.
	if dashboardUsesRouterIdentity(app) {
		return nil
	}
	token := authRawSessionID(r)
	key, ok := presentedSessionKey(token)
	if !ok {
		return nil
	}
	// SessionID is the row's stored id (the hashed key, or a legacy raw id
	// not yet rekeyed); the later checks address the row by it.
	p := &passwordChangeIdentity{}
	err := app.DB.QueryRow(`SELECT s.id, u.id, COALESCE(u.email,''), COALESCE(u.password_hash,'')
		FROM _benmore_sessions s JOIN _benmore_users u ON u.id=s.user_id
		WHERE s.id IN (?, ?) AND datetime(s.expires_at)>datetime('now')
		AND COALESCE(u.password_change_required,0)<>0
		AND `+accountActiveSQL("u"), key, token).Scan(&p.SessionID, &p.UserID, &p.Email, &p.Hash)
	if err != nil {
		return nil
	}
	return p
}

// passwordChangeMiddleware routes an account that must replace a temporary
// password to the change page. It is a navigation gate: every session and API
// token lookup already refuses a pending account, so nothing behind
// it grants that account access. That makes two shortcuts safe:
//   - static assets (public, CDN-cached bundles and files) skip the check;
//   - a request whose credential resolves to a normal session is not
//     pending (getSession refuses pending accounts), and resolving it here
//     fills the per-request cache the handler and request log then use.
//
// Only a credential that resolves to nothing pays for the pending lookup.
func passwordChangeMiddleware(next http.Handler, app *App) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isStaticPath(r.URL.Path) || authRawSessionID(r) == "" || getSession(app, r) != nil || pendingPasswordChange(app, r) == nil {
			next.ServeHTTP(w, r)
			return
		}
		allowed := r.Method == http.MethodGet && (r.URL.Path == passwordChangePagePath || r.URL.Path == "/api/_csrf") ||
			r.Method == http.MethodPost && (r.URL.Path == passwordChangeAPIPath || r.URL.Path == app.Paths.Logout) ||
			(r.Method == http.MethodGet || r.Method == http.MethodPost) && r.URL.Path == app.Paths.ResetPassword
		if allowed {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/api/") || wantsJSON(r) || isBearerAuth(r) {
			httpJSON(w, http.StatusForbidden, passwordChangeRefusal())
			return
		}
		if isHTMX(r) {
			w.Header().Set("HX-Redirect", passwordChangePagePath)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.Redirect(w, r, passwordChangePagePath, http.StatusSeeOther)
	})
}

// passwordChangeRefusal is the 403 body for a session whose account must
// replace a temporary password.
func passwordChangeRefusal() map[string]any {
	body := map[string]any{"error": "password_change_required", "redirect": passwordChangePagePath}
	return withRefusalDocs(body, "password_change_required")
}

func registerPasswordChangeRoutes(mux *http.ServeMux, app *App) {
	EnsureAuditLogTable(app.DB)
	registerPasswordChangeHandlers(mux, app)
}

func registerPasswordChangeHandlers(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("GET "+passwordChangePagePath, func(w http.ResponseWriter, r *http.Request) {
		p := pendingPasswordChange(app, r)
		if p == nil {
			http.Redirect(w, r, app.Paths.Login, http.StatusSeeOther)
			return
		}
		renderPasswordChange(w, r, app, "", http.StatusOK)
	})
	mux.HandleFunc("POST "+passwordChangeAPIPath, func(w http.ResponseWriter, r *http.Request) {
		handleRequiredPasswordChange(w, r, app)
	})
}

func handleRequiredPasswordChange(w http.ResponseWriter, r *http.Request, app *App) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	mergeJSONBodyIntoForm(r)
	p := pendingPasswordChange(app, r)
	if p == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "password change requires a pending login session"})
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	fail := func(message string, status int) {
		if wantsJSON(r) {
			httpJSON(w, status, map[string]any{"error": message})
			return
		}
		renderPasswordChange(w, r, app, message, status)
	}
	failInternal := func(err error) {
		if respondDatabaseBusyText(w, r, "password change", err) {
			return
		}
		fail(serverErrorMessage(w, r, app, "password change", err, "Unable to change password"), http.StatusInternalServerError)
	}
	// Delegated, scoped and support sessions may not manage credentials.
	var valid int
	err := app.DB.QueryRow(`SELECT 1 FROM _benmore_sessions WHERE id=? AND user_id=?
		AND COALESCE(is_impersonation,0)=0 AND COALESCE(acting_as_group,'')=''
		AND COALESCE(scopes,'') IN ('','*')`, p.SessionID, p.UserID).Scan(&valid)
	if err != nil {
		fail("Sign in directly to change your password", http.StatusForbidden)
		return
	}
	current, newPass, confirm := r.FormValue("current_password"), r.FormValue("new_password"), r.FormValue("confirm_password")
	key := passwordProofKey(p.UserID)
	defer lockAttempt(key)() // serialize this account's check→verify→record (lockout race)
	if isAccountLocked(app.DB, key) {
		fail("Too many attempts. Try again in 15 minutes.", http.StatusTooManyRequests)
		return
	}
	if len(current) > maxPasswordLength || bcrypt.CompareHashAndPassword([]byte(p.Hash), []byte(current)) != nil {
		recordLoginAttempt(app.DB, key, false)
		fail("Current password is incorrect", http.StatusForbidden)
		return
	}
	if len(newPass) > maxBcryptBytes {
		fail("Password must be at most 72 bytes", http.StatusBadRequest)
		return
	}
	if newPass != confirm {
		fail("New passwords do not match", http.StatusBadRequest)
		return
	}
	if msg := validatePasswordComplexity(newPass); msg != "" {
		fail(msg, http.StatusBadRequest)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(p.Hash), []byte(newPass)) == nil {
		fail("Choose a different password from the temporary password", http.StatusBadRequest)
		return
	}
	hash, err := generateBcryptHash([]byte(newPass))
	if err != nil {
		failInternal(err)
		return
	}
	tx, err := app.DB.Begin()
	if err != nil {
		failInternal(err)
		return
	}
	defer tx.Rollback()
	// Recheck the proof after hashing: a concurrent reset, logout or expiry must
	// not authorize this write. The conditional update also makes replay fail.
	result, err := tx.Exec(`UPDATE _benmore_users SET password_hash=?,password_change_required=0
		WHERE id=? AND password_hash=? AND COALESCE(password_change_required,0)<>0
		AND `+accountActiveSQL("")+`
		AND EXISTS (SELECT 1 FROM _benmore_sessions WHERE id=? AND user_id=?
		AND datetime(expires_at)>datetime('now') AND COALESCE(is_impersonation,0)=0
		AND COALESCE(acting_as_group,'')='' AND COALESCE(scopes,'') IN ('','*'))`,
		string(hash), p.UserID, p.Hash, p.SessionID, p.UserID)
	if err != nil {
		failInternal(err)
		return
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		fail("Login expired or credentials changed. Sign in again.", http.StatusConflict)
		return
	}
	if err := revokePasswordCredentials(tx, p.UserID); err != nil {
		failInternal(err)
		return
	}
	// A temporary password means someone else reset this account (an
	// operator, or a flow that can't reach passkeys). Passkey sign-in is
	// refused only while the change is pending, so a key planted before the
	// reset would sign in again the moment the owner finished it.
	if _, err := revokeAccountPasskeys(tx, p.UserID); err != nil {
		failInternal(err)
		return
	}
	if _, err := tx.Exec(`INSERT INTO _benmore_audit_log(action,table_name,row_id,user_id,user_email)
		VALUES ('required_password_change','_benmore_users',?,?,?)`, p.UserID, p.UserID, p.Email); err != nil {
		failInternal(err)
		return
	}
	if err := tx.Commit(); err != nil {
		failInternal(err)
		return
	}
	recordLoginAttempt(app.DB, key, true)
	invalidateRequestSession(r)
	platformPasswordChanged(app, p.Email, string(hash), false)
	clearSessionCookies(w, app.DevMode)
	if wantsJSON(r) {
		httpJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": app.Paths.Login})
		return
	}
	http.Redirect(w, r, app.Paths.Login, http.StatusSeeOther)
}

// passwordProofKey is the per-account lockout key for current-password proofs
// made while signed in: the required change, settings changes, and
// impersonation / step-in re-auth share one budget.
func passwordProofKey(userID int64) string {
	return fmt.Sprintf("password-change:%d", userID)
}

// currentPasswordMatches checks a signed-in account's current password under
// passwordProofKey's lockout, so a stolen session can't guess the password
// without limit. locked means the proof was refused without being checked.
func currentPasswordMatches(app *App, userID int64, password string) (ok, locked bool) {
	hash, locked := currentPasswordProof(app, userID, password)
	return hash != "", locked
}

// Keep the verified hash so a credential write can compare it atomically after
// expensive bcrypt work. A boolean proof cannot detect an intervening reset.
func currentPasswordProof(app *App, userID int64, password string) (hash string, locked bool) {
	key := passwordProofKey(userID)
	defer lockAttempt(key)() // serialize this account's check→verify→record (lockout race)
	if isAccountLocked(app.DB, key) {
		return "", true
	}
	if err := app.DB.QueryRow("SELECT COALESCE(password_hash, '') FROM _benmore_users WHERE id = ?", userID).Scan(&hash); err != nil {
		// Not proven, but not a wrong guess either: it does not count toward
		// the lockout.
		log.Printf("auth: current password of user %d could not be checked: %v", userID, err)
		return "", false
	}
	if hash == "" || len(password) > maxPasswordLength || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		recordLoginAttempt(app.DB, key, false)
		return "", false
	}
	recordLoginAttempt(app.DB, key, true)
	return hash, false
}

// changeSignedInPassword stores a new password hash for the signed-in caller
// and, atomically with it, revokes every other credential the old password
// could have produced (revokePasswordCredentialsExcept keeps only the
// session that proved it). Returns the account email for the platform sync.
func changeSignedInPassword(app *App, session *Session, proofHash, newHash string) (string, error) {
	return changeSignedInPasswordWith(app, session, proofHash, newHash, false)
}

// changeSignedInPasswordWith is changeSignedInPassword that can also remove
// every passkey in the same transaction. Like the TOTP factor, passkeys
// survive an ordinary change made from a proven session; the person opts in
// (revoke_passkeys) when the change is a response to a suspected compromise.
func changeSignedInPasswordWith(app *App, session *Session, proofHash, newHash string, revokePasskeys bool) (string, error) {
	if session == nil || proofHash == "" {
		return "", fmt.Errorf("current password proof required")
	}
	tx, err := app.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var email string
	if err := tx.QueryRow("SELECT COALESCE(email, '') FROM _benmore_users WHERE id = ?", session.UserID).Scan(&email); err != nil {
		return "", err
	}
	result, err := tx.Exec(`UPDATE _benmore_users SET password_hash=?
		WHERE id=? AND password_hash=? AND COALESCE(password_change_required,0)=0
		AND `+accountActiveSQL("")+`
		AND EXISTS (SELECT 1 FROM _benmore_sessions WHERE id=? AND user_id=?
		AND datetime(expires_at)>datetime('now') AND COALESCE(is_impersonation,0)=0
		AND COALESCE(acting_as_group,'')='' AND COALESCE(scopes,'') IN ('','*'))`,
		newHash, session.UserID, proofHash, session.ID, session.UserID)
	if err != nil {
		return "", err
	}
	if n, err := result.RowsAffected(); err != nil {
		return "", err
	} else if n != 1 {
		return "", errSignInCredentialsChanged
	}
	if err := revokePasswordCredentialsExcept(tx, session.UserID, session.ID); err != nil {
		return "", err
	}
	if revokePasskeys {
		if _, err := revokeAccountPasskeys(tx, session.UserID); err != nil {
			return "", err
		}
	}
	if _, err := tx.Exec(`INSERT INTO _benmore_audit_log(action,table_name,row_id,user_id,user_email)
		VALUES ('password_change','_benmore_users',?,?,?)`, session.UserID, session.UserID, email); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return email, nil
}

// Password replacement invalidates all reusable app credentials. Optional OAuth
// tables may not exist in apps that do not expose an OAuth provider.
func revokePasswordCredentials(tx *sql.Tx, userID int64) error {
	return revokePasswordCredentialsExcept(tx, userID, "")
}

// revokePasswordCredentialsExcept is revokePasswordCredentials that keeps one
// login session alive: a signed-in password change keeps the session that
// proved the old password, and every other session, API token, OAuth code and
// connector grant the old password could have produced dies with it.
func revokePasswordCredentialsExcept(tx *sql.Tx, userID int64, keepSessionID string) error {
	if err := revokeUserAccessExcept(tx, userID, keepSessionID); err != nil {
		return err
	}
	return cancelPendingRecovery(tx, userID)
}

// revokeUserAccessExcept ends every way the account can act in this app: its
// sessions (but keepSessionID), the support sessions it started as an admin,
// API tokens, OAuth codes, MCP connector grants, and the phones registered from
// any of them, which would go on receiving its notifications. A phone's row
// does not name its session, so the kept session's phone goes too; the app
// registers it again. An approved command that
// removes a member uses it as is (app_mcp_command_revoke.go); a password
// change adds the recovery cleanup.
func revokeUserAccessExcept(tx *sql.Tx, userID int64, keepSessionID string) error {
	return revokeAccountRows(tx, userID, keepSessionID, "_benmore_sessions", "_benmore_signin_challenges", "_benmore_api_tokens", "_benmore_oauth_codes", "_benmore_devices")
}

// revokeOtherSignIns is revokeUserAccessExcept without the phones, for a
// verified address: the session kept is the account's own, nothing it proved
// is replaced, and its app would lose notifications on every sign-up.
func revokeOtherSignIns(tx *sql.Tx, userID int64, keepSessionID string) error {
	return revokeAccountRows(tx, userID, keepSessionID, "_benmore_sessions", "_benmore_signin_challenges", "_benmore_api_tokens", "_benmore_oauth_codes")
}

func revokeAccountRows(tx *sql.Tx, userID int64, keepSessionID string, tables ...string) error {
	for _, table := range tables {
		var exists int
		if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			continue
		}
		where, args := "user_id=?", []any{userID}
		if table == "_benmore_sessions" && keepSessionID != "" {
			where += " AND id<>?"
			args = append(args, keepSessionID)
		}
		if table != "_benmore_sessions" {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE "+where, args...); err != nil {
				return err
			}
		} else {
			if _, err := endSessions(tx, sessionEndedCredentials, where, args...); err != nil {
				return err
			}
			if err := endSupportSessionsStartedBy(tx, userID, keepSessionID); err != nil {
				return err
			}
		}
	}
	return revokeAppMCPUserGrants(tx, userID)
}

// endSupportSessionsStartedBy deletes the support (impersonation) sessions
// adminID started. Such a row is stored under the CUSTOMER's user id, so
// deleting the admin's sessions by user id does not reach it: without this,
// after the admin changes a compromised password a support session opened
// with the old one would keep acting as the customer until it expires. One
// started from
// keepSessionID stays with that session; one that names no starting session
// (an API-token start, a row from before the column) always goes.
func endSupportSessionsStartedBy(tx *sql.Tx, adminID int64, keepSessionID string) error {
	where, args := "is_impersonation = 1 AND impersonator_user_id = ?", []any{adminID}
	if keepSessionID != "" {
		where += " AND COALESCE(started_by_session_id, '') <> ?"
		args = append(args, keepSessionID)
	}
	// A session table from before these columns holds no support session.
	if _, err := endSessions(tx, sessionEndedCredentials, where, args...); err != nil && !strings.Contains(err.Error(), "no such column") {
		return err
	}
	return nil
}

// cancelPendingRecovery ends the account changes that were authorized by the
// old credential and are still waiting to complete: unused reset links and a
// pending email change. Without this, whoever held the old password keeps a
// way back in (confirm the email change, then reset through the new inbox).
func cancelPendingRecovery(x interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}, userID int64) error {
	for _, step := range []struct{ table, query string }{
		{"_benmore_password_resets", "UPDATE _benmore_password_resets SET used=1 WHERE type='reset' AND email=(SELECT email FROM _benmore_users WHERE id=?) COLLATE NOCASE"},
		{"_benmore_email_changes", "DELETE FROM _benmore_email_changes WHERE user_id=?"},
	} {
		var exists int
		if err := x.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", step.table).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			continue
		}
		if _, err := x.Exec(step.query, userID); err != nil {
			return err
		}
	}
	return nil
}

func renderPasswordChange(w http.ResponseWriter, r *http.Request, app *App, message string, status int) {
	writeAuthConfirmPage(w, app, status, passwordChangePage, "Choose your password", map[string]string{
		"Error":  message,
		"CSRF":   authMintCSRFToken(authRawSessionID(r)),
		"Action": passwordChangeAPIPath,
		"Logout": app.Paths.Logout,
	})
}

var passwordChangePage = authConfirmPageSet(`<div class="card"><h1>Choose your password</h1>
<p class="lead">Replace your temporary password to continue. Use at least 8 characters, including an uppercase letter and a special character.</p>
{{if .Data.Error}}<p class="note bad" role="alert">{{.Data.Error}}</p>{{end}}
<form method="post" action="{{.Data.Action}}"><input type="hidden" name="_csrf" value="{{.Data.CSRF}}">
<label class="field">Current password<input type="password" name="current_password" autocomplete="current-password" maxlength="72" required autofocus></label>
<label class="field">New password<input type="password" name="new_password" autocomplete="new-password" minlength="8" maxlength="72" required></label>
<label class="field">Confirm new password<input type="password" name="confirm_password" autocomplete="new-password" minlength="8" maxlength="72" required></label>
<div class="actions"><button class="btn btn-primary" type="submit">Save password and sign in</button></div></form>
<form class="auth-signout" method="post" action="{{.Data.Logout}}"><input type="hidden" name="_csrf" value="{{.Data.CSRF}}"><button class="btn-link" type="submit">Sign out</button></form></div>`)
