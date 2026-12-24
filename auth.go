//go:build !cli

package main

// Authentication route assembly, middleware, and process-wide initialization.
// The auth_*.go files own session, login, CSRF, credential, and recovery behavior.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// serverSecret is generated once on startup. Used for HMAC-based CSRF tokens.
// Persists for the lifetime of the process. CSRF tokens derived from session + secret.
var serverSecret string

func init() {
	// Prefer a stable env-provided secret so CSRF tokens and signed URLs
	// survive process restarts and (more importantly)
	// validate consistently across cluster instances. Falls back to a
	// random per-process value when the env var is missing - convenient
	// for single-instance dev, but a noisy warning lands so production
	// operators notice and provision one.
	// Use GetEnv (not os.Getenv) so the lookup falls through to
	// $CREDENTIALS_DIRECTORY/benmore_server_secret when the value is
	// provided via systemd LoadCredential= instead of Environment=.
	if s := GetEnv("", "BENMORE_SERVER_SECRET"); len(s) >= 32 {
		serverSecret = s
	} else {
		serverSecret = generateToken(32)
		// Warn only for long-running server commands (serve/host/router)
		// where an ephemeral secret breaks CSRF on restart and across
		// cluster instances. Short-lived CLI subcommands (push, pull,
		// whoami, deploy, apps, login, env, …) never reuse the secret
		// across processes, so the warning is just noise - and worse,
		// it pollutes JSON-shaped output that calling agents try to
		// parse. Setting BENMORE_SUPPRESS_SECRET_WARN silences it for a
		// server command too.
		if os.Getenv("BENMORE_SUPPRESS_SECRET_WARN") == "" && needsStableSecret(os.Args) {
			log.Printf("WARN: BENMORE_SERVER_SECRET not set (or <32 chars); using ephemeral per-process value. CSRF tokens and signed URLs will not survive restart and will fail across cluster instances. Set BENMORE_SERVER_SECRET to a 32+ char random string.")
		}
	}
}

// needsStableSecret returns true when the invocation is a long-running
// server command (serve / host / router) that needs CSRF + signed-URL
// tokens to survive process restarts. CLI subcommands, a request for help and
// a bare `benmore` (it prints the usage and exits) return false.
func needsStableSecret(args []string) bool {
	if len(args) < 2 || cliArgsRequestHelp(args[2:]) {
		return false
	}
	switch args[1] {
	case "serve", "host", "router", "dev":
		return true
	}
	return false
}

// AuthMiddleware checks authentication for pages that require it.
func AuthMiddleware(app *App, page *Page, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if page.Auth == "none" || page.Auth == "" {
			next(w, r)
			return
		}

		session := getSession(app, r)
		if session == nil {
			if isHTMX(r) {
				w.Header().Set("HX-Redirect", app.Paths.Login)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, app.Paths.Login, http.StatusSeeOther)
			return
		}

		next(w, r)
	}
}

// RegisterAuthRoutes adds login, signup, logout routes.
func RegisterAuthRoutes(mux appRouteRegistrar, app *App) {
	EnsureUsersTable(app.DB)
	EnsureSessionsTable(app.DB)
	EnsureLoginAttemptsTable(app.DB)
	EnsureUserRolesTable(app.DB)
	CleanExpiredSessions(app)
	StartRoleExpirySweeper(app)

	// Apply configurable session duration from app.yaml - stored per-app, not global
	app.SessionDuration = defaultSessionDuration
	if app.Design != nil {
		// A value that is not an accepted form is logged at load, so an app
		// that carries one still starts. The write gate and `benmore check`
		// refuse it (sessionDurationSetting).
		var problem string
		app.SessionDuration, problem = sessionDurationSetting(app.Design.Auth["session_duration"])
		if problem != "" {
			log.Printf("  WARNING: app.yaml: %s", problem)
		}
	}

	EnsurePasswordResetsTable(app.DB)
	EnsureAPITokensTable(app.DB)
	EnsureAuditLogTable(app.DB)
	registerAuthRoutes(mux, app)
}

// registerCSRFTokenRoute registers GET /api/_csrf. It belongs to every app,
// with sign-in or without: a mutation that carries no Bearer token needs a
// CSRF token, an anonymous create on an `anon` table included, and a page
// open longer than the token's 24 hours has nowhere else to get a new one
// (the bm SDK fetches it there). buildAppRouteMux registers it for apps
// without sign-in.
func registerCSRFTokenRoute(mux appRouteRegistrar) {
	mux.HandleFunc("GET /api/_csrf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Bind the issued token to THIS request's session id when one
		// is present, so a token fetched from this unauthenticated
		// endpoint only validates mutations from the same session. A
		// session-less caller (pre-login) still gets a back-compat
		// unbound token (sid="").
		httpJSON(w, http.StatusOK, map[string]any{"token": authMintCSRFToken(authRawSessionID(r))})
	})
}

func registerAuthRoutes(mux appRouteRegistrar, app *App) {
	// POST handlers registered at discovered paths - no auto-generated GET pages.
	// The developer creates their own pages with type="login", type="signup", etc.
	// Errors are returned via ?error= query param (shown with {{param_error}}).
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.Login), func(w http.ResponseWriter, r *http.Request) {
		handleLogin(w, r, app)
	})
	if login := configuredLoginPath(app.Design); login == app.Paths.Login && login != defaultLoginPath {
		// The page moved, the address bm.auth.signIn posts to did not.
		mux.HandleFunc("POST "+defaultLoginPath, func(w http.ResponseWriter, r *http.Request) {
			handleLogin(w, r, app)
		})
	}
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.Signup), func(w http.ResponseWriter, r *http.Request) {
		handleSignup(w, r, app)
	})
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.Logout), func(w http.ResponseWriter, r *http.Request) {
		handleLogout(w, r, app)
	})
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.VerifyOTP), func(w http.ResponseWriter, r *http.Request) {
		handleVerifyOTP(w, r, app)
	})
	mux.HandleFunc(fmt.Sprintf("POST %s"+otpResendSuffix, app.Paths.VerifyOTP), func(w http.ResponseWriter, r *http.Request) {
		handleResendOTP(w, r, app)
	})

	// Password reset
	registerPasswordChangeHandlers(mux, app)
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.ForgotPassword), func(w http.ResponseWriter, r *http.Request) {
		handleForgotPassword(w, r, app)
	})
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.ResetPassword), func(w http.ResponseWriter, r *http.Request) {
		handleResetPassword(w, r, app)
	})
	mux.HandleFunc("GET /api/_auth/reset-password", func(w http.ResponseWriter, r *http.Request) {
		handleResetLinkCheck(w, r, app)
	})
	mux.HandleFunc(fmt.Sprintf("GET %s", app.Paths.VerifyEmail), func(w http.ResponseWriter, r *http.Request) {
		handleVerifyEmail(w, r, app)
	})
	// A link opened outside the account's session proves the password here.
	mux.HandleFunc(fmt.Sprintf("POST %s", app.Paths.VerifyEmail), func(w http.ResponseWriter, r *http.Request) {
		handleVerifyEmailConfirm(w, r, app)
	})
	mux.HandleFunc("POST /api/_auth/resend-verification", func(w http.ResponseWriter, r *http.Request) {
		handleResendVerification(w, r, app)
	})
	mux.HandleFunc("POST /api/_auth/users", func(w http.ResponseWriter, r *http.Request) {
		handleCreateAccount(w, r, app)
	})

	// CSRF token fetch - for vanilla-HTML apps that prefer fetching the
	// token over reading the auto-injected <meta> tag, or for cases where
	// the meta tag has gone stale (page open for 24h+). Tokens are
	// stateless HMACs so this endpoint is read-only and side-effect-free.
	registerCSRFTokenRoute(mux)

	// Token auth: native/API clients exchange email+password for a Bearer token
	mux.HandleFunc("POST /api/_auth/token", func(w http.ResponseWriter, r *http.Request) {
		handleTokenAuth(w, r, app)
	})

	// Persistent API tokens (hash-stored, prefixed with bmr_)
	mux.HandleFunc("POST /api/_auth/api-tokens", func(w http.ResponseWriter, r *http.Request) {
		handleCreateAPIToken(w, r, app)
	})
	mux.HandleFunc("GET /api/_auth/api-tokens", func(w http.ResponseWriter, r *http.Request) {
		handleListAPITokens(w, r, app)
	})
	mux.HandleFunc("DELETE /api/_auth/api-tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		handleRevokeAPIToken(w, r, app)
	})

	// Session management: list and revoke active sessions
	mux.HandleFunc("GET /api/_auth/sessions", func(w http.ResponseWriter, r *http.Request) {
		if accountSettingsDisabled(w, r, app) {
			return
		}
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !requireOwnAccountManagement(w, app, session) {
			return
		}
		// The list is the person's own sign-ins. A support impersonation
		// session, or one platform tooling minted to act as the user, is a
		// row under the same user id but carries the support admin's address
		// and browser; it is neither shown here nor revocable below
		// (userOwnSessionsSQL). The audit log is where support access is
		// recorded.
		rows, err := queryMetadataRows(app.DB,
			"SELECT id, created_at, expires_at, COALESCE(ip, '') AS ip, COALESCE(user_agent, '') AS user_agent FROM _benmore_sessions WHERE "+userOwnSessionsSQL+" ORDER BY created_at DESC",
			session.UserID)
		if err != nil {
			serverErrorJSON(w, r, app, "sessions", err, "query failed")
			return
		}
		// List a short, stable id rather than the stored key: the first 12
		// hex digits of the credential's SHA-256 (sessionOpaqueID).
		for _, row := range rows {
			storedID, _ := row["id"].(string)
			row["id"] = sessionOpaqueID(storedID)
			row["current"] = storedID == session.ID
		}
		noStorePrivate(w)
		httpJSON(w, http.StatusOK, map[string]any{"sessions": rows})
	})

	mux.HandleFunc("DELETE /api/_auth/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if accountSettingsDisabled(w, r, app) {
			return
		}
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !requireOwnAccountManagement(w, app, session) {
			return
		}
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}
		targetHash := r.PathValue("id")
		// Look up real session ID by matching the opaque hash against user's sessions
		sessRows, err := queryMetadataRows(app.DB,
			"SELECT id FROM _benmore_sessions WHERE "+userOwnSessionsSQL,
			session.UserID)
		if err != nil {
			serverErrorJSON(w, r, app, "sessions", err, "revoke failed")
			return
		}
		var realID string
		for _, sr := range sessRows {
			storedID, _ := sr["id"].(string)
			if sessionOpaqueID(storedID) == targetHash {
				realID = storedID
				break
			}
		}
		if realID == "" {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
			return
		}
		// The answer is what the DELETE did: a write that failed, or one
		// that removed nothing, is not answered "revoked".
		// The audit row is written with the delete. It names the session by
		// the id the list shows, never by its stored key.
		tx, err := app.DB.Begin()
		if err != nil {
			serverErrorJSON(w, r, app, "sessions", err, "revoke failed")
			return
		}
		defer tx.Rollback()
		n, err := endSessions(tx, sessionEndedRevoked, "id = ? AND user_id = ?", realID, session.UserID)
		if err != nil {
			serverErrorJSON(w, r, app, "sessions", err, "revoke failed")
			return
		}
		if n == 0 {
			// Listed a moment ago, gone now: it ended some other way.
			invalidateRequestSession(r)
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
			return
		}
		err = auditAccountEvent(tx, app, accountAuditSessionRevoked, targetHash, session, nil, map[string]any{"current": realID == session.ID})
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			serverErrorJSON(w, r, app, "sessions", err, "revoke failed")
			return
		}
		invalidateRequestSession(r) // the revoked session may be this one
		httpJSON(w, http.StatusOK, map[string]any{"status": "revoked"})
	})

	// Impersonation: admin logs in as another user for support
	mux.HandleFunc("POST /api/_auth/impersonate", func(w http.ResponseWriter, r *http.Request) {
		// The result is a full-access session as someone else, so a scoped
		// credential can't start it (same rule as role grants). The
		// credential's own scopes decide (IsAdminConsole), not the
		// role-derived session scopes: a roles: block that declares admin
		// with narrow scopes narrows those for the app's own admin.
		session := adminConsoleSession(w, r, app, "admin with a full-access session required")
		if session == nil {
			return
		}
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}

		var body struct {
			UserID   int64  `json:"user_id"`
			Password string `json:"password"` // re-auth: admin must confirm their own password
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.UserID == 0 {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "user_id required"})
			return
		}

		// Re-authentication: require admin's own password to prevent stolen-session abuse
		if body.Password == "" {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "password required for impersonation"})
			return
		}
		if ok, locked := currentPasswordMatches(app, session.UserID, body.Password); !ok {
			if locked {
				httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many attempts, try again in 15 minutes"})
				return
			}
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid password"})
			return
		}

		// Look up target user
		var email, role string
		var deactivatedAt sql.NullString
		var passwordChangeRequired int
		err := app.DB.QueryRow("SELECT COALESCE(email, ''), COALESCE(role, 'user'), deactivated_at, COALESCE(password_change_required, 0) FROM _benmore_users WHERE id = ?", body.UserID).Scan(&email, &role, &deactivatedAt, &passwordChangeRequired)
		if err != nil {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "user not found"})
			return
		}
		// Support impersonation is for seeing what a user sees, not for
		// borrowing another administrator's identity: that would let one
		// admin act (and be audited) as another. Refuse admin targets -
		// the primary role or a global admin grant, the same test IsAdmin
		// applies.
		if role == "admin" || UserHasGlobalAdminGrant(app.DB, body.UserID) {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "administrators cannot be impersonated"})
			return
		}
		// Deactivated accounts and accounts held at a mandatory password change
		// never resolve in GetSessionFromDB; minting an impersonation session
		// for them would hand out a dead credential and overwrite the admin's
		// browser cookie with an unusable session.
		if accountDeactivated(deactivatedAt) {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "deactivated accounts cannot be impersonated"})
			return
		}
		if passwordChangeRequired != 0 {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "accounts awaiting a password change cannot be impersonated"})
			return
		}

		// Record the admin's cookie session so it can be restored later AND
		// bound to the impersonation record. This is the session's
		// stored key, never the cookie value: the row must not hold a
		// credential.
		adminSessionID := ""
		if cookie, err := requestSessionCookie(r); err == nil {
			if key, ok := presentedSessionKey(cookie.Value); ok && (key == session.ID || cookie.Value == session.ID) {
				adminSessionID = session.ID
			}
		}
		// The session this one is started from, cookie or Bearer: the
		// support session ends when it does (supportSessionStarterLive). An
		// API token is not a session row and names none.
		startedBy := ""
		if isSessionStorageKey(session.ID) {
			startedBy = session.ID
		}

		// Create impersonation session with 1-hour TTL (shorter than normal sessions)
		groupID := ResolveGroupID(app.DB, app.Group, email)
		impersonationDuration := 1 * time.Hour
		// Mark session as impersonation AND record the originating admin
		// session id. end-impersonation restores this exact session - not
		// merely "some valid admin session".
		// The admin's own identity is stored on the row too, so every audit
		// entry written through this session names the real actor even after
		// the originating admin session is gone. Without the marker the
		// session must not be handed out: its actions would read as the
		// target's alone.
		// The session row, its marker and the audit row of who impersonated
		// whom commit together: a support session whose audit row cannot be
		// written is never created.
		tx, err := app.DB.Begin()
		if err != nil {
			serverErrorJSON(w, r, app, "impersonation", err, "could not start impersonation")
			return
		}
		defer tx.Rollback()
		if refuseLapsedAdmin(w, r, app, tx, session) {
			return
		}
		impersonatedSessionID, err := createSessionWith(tx, body.UserID, email, groupID, impersonationDuration)
		if err == nil && impersonatedSessionID == "" {
			err = errors.New("the impersonation session could not be created")
		}
		if err == nil {
			_, err = tx.Exec("UPDATE _benmore_sessions SET is_impersonation = 1, impersonator_session_id = ?, impersonator_user_id = ?, impersonator_email = ?, started_by_session_id = ? WHERE id = ?",
				adminSessionID, session.UserID, session.Email, startedBy, sessionStorageKey(impersonatedSessionID))
		}
		if err == nil {
			// An UPDATE that matches no row is not an error, so read the
			// marker back: a session row that does not carry it (and the
			// admin's id) is rolled back, never handed out as an ordinary
			// session as the target.
			var marked int
			err = tx.QueryRow("SELECT COUNT(*) FROM _benmore_sessions WHERE id = ? AND is_impersonation = 1 AND impersonator_user_id = ?",
				sessionStorageKey(impersonatedSessionID), session.UserID).Scan(&marked)
			if err == nil && marked != 1 {
				err = errors.New("the impersonation session row does not carry its marker")
			}
		}
		if err == nil {
			err = auditAccountEvent(tx, app, accountAuditImpersonate, fmt.Sprintf("%d", body.UserID),
				session, nil, map[string]any{"impersonated_by": session.Email, "target_user": email})
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			serverErrorJSON(w, r, app, "impersonation", err, "could not start impersonation")
			return
		}
		AttachSessionContext(app.DB, impersonatedSessionID, r)
		invalidateRequestSession(r)

		// Set the impersonation session cookie server-side (replaces admin
		// session), under the name sign-in used: named by the request's
		// scheme it could land next to the admin's cookie (plain HTTP in
		// production mode), and the browser would stay the admin.
		replaceSessionCookie(w, app, impersonatedSessionID, impersonationDuration)

		// NOTE: the originating admin session id is NOT returned. end-impersonation
		// restores it server-side from impersonator_session_id on the impersonation
		// row, so echoing the raw admin token here would only be an exfil risk.
		httpJSON(w, http.StatusOK, map[string]any{
			"token":      impersonatedSessionID,
			"user_id":    body.UserID,
			"email":      email,
			"role":       role,
			"expires_in": "1h",
			"admin_note": "Impersonated session - 1h TTL, all actions audited",
		})
	})

	// End impersonation: restore admin session
	mux.HandleFunc("POST /api/_auth/end-impersonation", func(w http.ResponseWriter, r *http.Request) {
		// CSRF protection
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}
		// Restore the ORIGINATING admin session recorded on this impersonation
		// session row (impersonator_session_id, set at start). Driven entirely
		// server-side from the caller's impersonation cookie - the client never
		// supplies, and the impersonate response never echoes, the admin token.
		// A leaked admin token plus some other valid admin session therefore
		// cannot restore into that admin.
		cookie, cookieErr := requestSessionCookie(r)
		if cookieErr != nil || cookie.Value == "" {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "not in an impersonation session"})
			return
		}
		// The support cookie must be a live credential the way any session
		// cookie is: an expired or idle one (auth.idle_timeout), or one whose
		// admin or starting session is gone, ends nothing and restores
		// nothing. Its row just awaits cleanup.
		var impersonationID string
		if support := getAppSession(app, r, cookie.Value); support != nil {
			impersonationID = support.ID
		} else if id, ok := supportSessionOfBlockedCustomer(app, cookie.Value); ok {
			// The customer was deactivated or sent to a password change
			// while the support session ran, which stops the session
			// resolving. It still ends, and the admin's own session is
			// restored under every check below; otherwise the admin would
			// be left holding a dead cookie.
			impersonationID = id
		} else {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "not in an impersonation session"})
			return
		}
		var impersonatorSessionID string
		app.DB.QueryRow(
			"SELECT COALESCE(impersonator_session_id, '') FROM _benmore_sessions WHERE id = ? AND COALESCE(is_impersonation, 0) = 1",
			impersonationID,
		).Scan(&impersonatorSessionID)
		if impersonatorSessionID == "" {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "not in an impersonation session"})
			return
		}
		// The originating admin session must still be a valid, non-expired admin.
		adminSession := getSessionByStoredID(app.DB, impersonatorSessionID)
		if adminSession == nil || !adminSession.IsAdmin() {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "originating admin session is no longer valid - please log in again"})
			return
		}
		// Authorized: tear down the impersonation session and hand the admin
		// session back under a fresh token. Only its hash is stored, so the
		// admin's original cookie value can't be recovered; rekeying the row
		// keeps everything else about the session (expiry, tenant, act-as).
		restoredToken := generateToken(32)
		tx, err := app.DB.Begin()
		if err != nil {
			serverErrorJSON(w, r, app, "impersonation", err, "could not end impersonation")
			return
		}
		defer tx.Rollback()
		// Both statements must hit exactly their row: a concurrent end (a
		// double submit) already moved the admin session, and handing out a
		// second token would replace the first with one that matches nothing.
		n, err := endSessions(tx, sessionEndedByAdmin, "id = ?", impersonationID)
		if err != nil {
			serverErrorJSON(w, r, app, "impersonation", err, "could not end impersonation")
			return
		}
		if n != 1 {
			httpJSON(w, http.StatusConflict, map[string]any{"error": "impersonation already ended"})
			return
		}
		if moved, err := rekeySession(tx, impersonatorSessionID, sessionStorageKey(restoredToken)); err != nil || !moved {
			httpJSON(w, http.StatusConflict, map[string]any{"error": "originating admin session is no longer valid - please log in again"})
			return
		}
		// The admin was at work in the support session, which no request
		// counted on their own row: under auth.idle_timeout the restored
		// session would be idle on its first request. The live support
		// session checked above is the activity; an idle one never gets here.
		if _, err := tx.Exec("UPDATE _benmore_sessions SET last_seen_at = ? WHERE id = ?", time.Now().Unix(), sessionStorageKey(restoredToken)); err != nil {
			serverErrorJSON(w, r, app, "impersonation", err, "could not end impersonation")
			return
		}
		if err := tx.Commit(); err != nil {
			serverErrorJSON(w, r, app, "impersonation", err, "could not end impersonation")
			return
		}
		invalidateRequestSession(r) // this request's session row is gone
		// Restore the admin session cookie, under the name sign-in used.
		replaceSessionCookie(w, app, restoredToken, app.SessionDuration)
		httpJSON(w, http.StatusOK, map[string]any{"status": "restored", "email": adminSession.Email})
	})

	// Group switching: allows users who belong to multiple groups to switch context
	if app.Group != nil {
		mux.HandleFunc("POST /api/_switch_group", func(w http.ResponseWriter, r *http.Request) {
			handleSwitchGroup(w, r, app)
		})
	}

	// Admin step-in (act-as-group). Lets a platform admin opt INTO
	// per-tenant scoping for the duration of one session: while the
	// session is "acting as" a tenant, every read filters to that
	// tenant and every write auto-injects its group_key, exactly as
	// it would for an ordinary member of that group. The admin's
	// Role stays "admin" so /platform and /admin remain reachable;
	// only the data-scoping rule changes. Tenants are unaffected -
	// their isolation never depended on admins behaving.
	//
	//   GET    /api/_auth/act_as                     → { acting_as_group, role }
	//   POST   /api/_auth/act_as  { group_id: "7" }  → 200 {status:"acting_as", ...}
	//   DELETE /api/_auth/act_as                     → 200 {status:"cleared"}
	//
	// Admin-only. Persisted on _benmore_sessions.acting_as_group so it
	// survives router restarts and is visible in the audit trail.
	if app.Group != nil {
		mux.HandleFunc("GET /api/_auth/act_as", func(w http.ResponseWriter, r *http.Request) {
			session := getSession(app, r)
			if session == nil {
				httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
				return
			}
			httpJSON(w, http.StatusOK, map[string]any{
				"role":            session.Role,
				"group_id":        session.GroupID,
				"acting_as_group": session.ActingAsGroup,
				"effective_group": session.EffectiveGroupID(),
				"bypass":          session.IsAdminBypass(),
			})
		})

		mux.HandleFunc("POST /api/_auth/act_as", func(w http.ResponseWriter, r *http.Request) {
			session := getSession(app, r)
			if session == nil {
				httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
				return
			}
			if !session.IsAdmin() {
				httpJSON(w, http.StatusForbidden, map[string]any{"error": "admin required"})
				return
			}
			if !isBearerAuth(r) && !validateCSRF(r) {
				writeCSRFRefused(w, "invalid CSRF token")
				return
			}
			var body struct {
				GroupID  string `json:"group_id"`
				Password string `json:"password"` // re-auth: admin must confirm their own password (mirrors /impersonate)
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			target := strings.TrimSpace(body.GroupID)
			if target == "" || target == "0" {
				httpJSON(w, http.StatusBadRequest, map[string]any{"error": "group_id required (use DELETE to clear)"})
				return
			}
			// Re-authentication: require the admin's own password to
			// start step-in. Closes the stolen-cookie attack - even with
			// a valid session, the attacker also needs the admin's
			// password to scope themselves into a tenant. Same shape as
			// /api/_auth/impersonate. The DELETE (exit step-in) endpoint
			// doesn't need re-auth - exiting only RESTORES admin bypass,
			// which the attacker already had via the stolen cookie.
			if strings.TrimSpace(body.Password) == "" {
				httpJSON(w, http.StatusBadRequest, map[string]any{"error": "password required to start step-in"})
				return
			}
			if ok, locked := currentPasswordMatches(app, session.UserID, body.Password); !ok {
				log.Printf("act_as: bad password re-auth from user_id=%d", session.UserID)
				if locked {
					httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many attempts, try again in 15 minutes"})
					return
				}
				httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid password"})
				return
			}
			// Liveness check: the group_id must show up at least once
			// in the configured groups.table (under the configured
			// group key). Avoids stepping into a nonexistent tenant.
			// "No such tenant" is a read that completed and found no row. A
			// read that failed says nothing about the tenant: the admin is
			// told the step-in could not be checked (as _switch_group
			// answers), and nothing is written.
			var exists int
			if err := app.DB.QueryRowContext(r.Context(),
				"SELECT 1 FROM "+quoteIdent(app.Group.Table)+" WHERE "+quoteColumn(app.Group.Table, app.Group.Key)+" = ? LIMIT 1",
				target,
			).Scan(&exists); err != nil && !errors.Is(err, sql.ErrNoRows) {
				serverErrorJSON(w, r, app, "act_as", err, "failed to set act_as")
				return
			}
			if exists != 1 {
				httpJSON(w, http.StatusNotFound, map[string]any{"error": "no tenant with that group_id"})
				return
			}
			// Step-in lives on the session row. An API token has none, so
			// the UPDATE matches nothing: answering "acting_as" then
			// would leave the caller with its cross-tenant bypass while
			// it believes it is scoped to one tenant.
			// The audit row is written with the step-in: one whose row
			// cannot be written does not happen.
			tx, err := app.DB.Begin()
			if err != nil {
				serverErrorJSON(w, r, app, "act_as", err, "failed to set act_as")
				return
			}
			defer tx.Rollback()
			res, err := tx.Exec("UPDATE _benmore_sessions SET acting_as_group = ? WHERE id = ?", target, session.ID)
			if err != nil {
				serverErrorJSON(w, r, app, "act_as", err, "failed to set act_as")
				return
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				httpJSON(w, http.StatusBadRequest, map[string]any{"error": "step-in needs a sign-in session: an API token can't hold it (sign in, or exchange the password at POST /api/_auth/token for a session token)"})
				return
			}
			err = auditAccountEvent(tx, app, accountAuditActAsStart, session.ID, session, nil,
				map[string]any{"target_group_id": target, "admin_email": session.Email})
			if err == nil {
				err = tx.Commit()
			}
			if err != nil {
				serverErrorJSON(w, r, app, "act_as", err, "failed to set act_as")
				return
			}
			invalidateRequestSession(r)
			log.Printf("act_as: admin user_id=%d stepped into group_id=%s", session.UserID, target)
			httpJSON(w, http.StatusOK, map[string]any{
				"status":          "acting_as",
				"acting_as_group": target,
			})
		})

		// DELETE /api/_auth/act_as - step OUT of an active impersonation.
		//
		// This does NOT require admin role. Stepping out is the
		// operation that RESTORES the caller's native authority, not
		// one that grants new authority. Requiring admin here would
		// lock out a group-scoped admin who has stepped into a tenant
		// where they have no admin grants: session.IsAdmin() is false
		// in the new context, so they could never step out. Anyone
		// with an active ActingAsGroup can clear it.
		//
		// We still verify ActingAsGroup is non-empty so this can't
		// be used as a no-op pivot or trigger spurious audit entries.
		mux.HandleFunc("DELETE /api/_auth/act_as", func(w http.ResponseWriter, r *http.Request) {
			session := getSession(app, r)
			if session == nil {
				httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
				return
			}
			if !isBearerAuth(r) && !validateCSRF(r) {
				writeCSRFRefused(w, "invalid CSRF token")
				return
			}
			if session.ActingAsGroup == "" {
				// Idempotent - already not in step-in. Not an error;
				// matches the "DELETE on a clean slate is fine"
				// REST convention.
				httpJSON(w, http.StatusOK, map[string]any{"status": "already_cleared"})
				return
			}
			prev := session.ActingAsGroup
			// The audit row and "cleared" follow the UPDATE's result: a
			// failed write must not tell a session it has left the tenant
			// while it is still scoped to it.
			// The audit row commits with the UPDATE; when it cannot be
			// written the session stays scoped to the tenant and says so.
			tx, err := app.DB.Begin()
			if err != nil {
				serverErrorJSON(w, r, app, "act_as", err, "failed to clear act_as")
				return
			}
			defer tx.Rollback()
			res, err := tx.Exec("UPDATE _benmore_sessions SET acting_as_group = '' WHERE id = ?", session.ID)
			if err != nil {
				serverErrorJSON(w, r, app, "act_as", err, "failed to clear act_as")
				return
			}
			invalidateRequestSession(r)
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				// No row: the session ended after this request resolved it,
				// so there is no step-in left to end and nobody signed in.
				httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
				return
			}
			err = auditAccountEvent(tx, app, accountAuditActAsEnd, session.ID, session, nil,
				map[string]any{"prior_group_id": prev, "user_email": session.Email})
			if err == nil {
				err = tx.Commit()
			}
			if err != nil {
				serverErrorJSON(w, r, app, "act_as", err, "failed to clear act_as")
				return
			}
			log.Printf("act_as: user_id=%d exited group_id=%s", session.UserID, prev)
			httpJSON(w, http.StatusOK, map[string]any{"status": "cleared"})
		})
	}
}

// authFeatureDisabled keeps direct handler calls and route aliases behind the
// same app.yaml opt-out; an omitted setting leaves the feature on.
func authFeatureDisabled(app *App, key string) bool {
	return app != nil && app.Design != nil && app.Design.Auth[key] == "false"
}

func refuseDisabledAuthFeature(w http.ResponseWriter, r *http.Request, app *App, key string) bool {
	if !authFeatureDisabled(app, key) {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		httpJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	} else {
		http.NotFound(w, r)
	}
	return true
}

// userOwnSessionsSQL selects the live sessions a user started themselves (one
// argument: the user id). Rows marked is_impersonation - an admin's support
// session as the user, or a delegated session minted by platform tooling -
// belong to someone else acting as the user and are not theirs to list or
// revoke one by one; a password change or reset still ends them with the rest.
const userOwnSessionsSQL = "user_id = ? AND datetime(expires_at) > datetime('now') AND COALESCE(is_impersonation, 0) = 0"

// tokenAuthIPLimiter caps password attempts at the endpoint level so
// distributed spray (many emails × 5 attempts each) can't bypass the
// per-email lockout. 30 attempts/min/IP is generous for any legitimate
// SDK / CI rotation flow.
var tokenAuthIPLimiter = NewRateLimiter(30, time.Minute)

// forgotPasswordLimiter caps password-reset emails per target mailbox
// (3 per 15 minutes) so a known email can't be inbox-bombed and the
// _benmore_password_resets table can't be flooded. Per mailbox
// (mailboxRateKey: plus-variants of one inbox share the budget), distinct
// from the per-IP request limiter.
var forgotPasswordLimiter = NewRateLimiter(recipientMailRate, recipientMailWindow)

// NeedsAuth returns true if the app uses authentication - either a page
// is explicitly gated with auth="required", or the app declares an auth
// block in app.yaml. The latter covers SPAs (engine: raw) that handle
// login/signup inside the bundle and so never set auth="required" on a
// page, but still need POST /login + POST /signup endpoints registered.
func NeedsAuth(app *App) bool {
	if app == nil {
		return false
	}
	for _, p := range app.Pages {
		if p.Auth == "required" {
			return true
		}
	}
	if app.Design != nil && len(app.Design.Auth) > 0 {
		return true
	}
	return false
}

// Ensure imports are used
var _ = sql.ErrNoRows

// supportSessionOfBlockedCustomer is the stored id of the unexpired support
// (impersonation) session the cookie names when only its customer's state
// keeps it from resolving: the customer is deactivated or must change their
// password. End-impersonation then still ends it; the admin and starting
// session checks that follow are unchanged.
func supportSessionOfBlockedCustomer(app *App, cookieValue string) (string, bool) {
	key, ok := presentedSessionKey(cookieValue)
	if !ok {
		return "", false
	}
	var id string
	err := app.DB.QueryRow(`SELECT s.id FROM _benmore_sessions s JOIN _benmore_users u ON u.id = s.user_id
		WHERE s.id = ? AND COALESCE(s.is_impersonation, 0) = 1 AND datetime(s.expires_at) > datetime('now')
		  AND (`+accountDeactivatedSQL("u")+` OR COALESCE(u.password_change_required, 0) = 1)`, key).Scan(&id)
	if err != nil || id == "" {
		return "", false
	}
	// auth.idle_timeout holds here as for any session: an idle support
	// cookie is never traded for the admin's session.
	if timeout := idleTimeoutFor(app); timeout > 0 {
		last, err := sessionIdleLast(app.DB, "_benmore_sessions", id)
		if err != nil || time.Now().Unix()-last > int64(timeout.Seconds()) {
			return "", false
		}
	}
	return id, true
}
