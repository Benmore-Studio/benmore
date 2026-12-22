//go:build !cli

package main

// Persistent API token storage, authentication, and management handlers.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// EnsureAPITokensTable creates the persistent API tokens table.
func EnsureAPITokensTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		token_hash TEXT UNIQUE NOT NULL,
		scopes TEXT NOT NULL,
		last_used_at DATETIME,
		expires_at DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (user_id) REFERENCES _benmore_users(id)
	)`)
	db.Exec("CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON _benmore_api_tokens(token_hash)")
	// A token is minted and revoked with its audit row in one transaction
	// (account_audit.go), so the log exists wherever this table does.
	EnsureAuditLogTable(db)
}

// hashToken computes SHA-256 of a raw token for storage.
// The raw token is returned once on creation, never stored.
func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// GetSessionFromAPIToken resolves a Bearer token as a persistent API token.
// Returns nil if not found or expired.
func GetSessionFromAPIToken(db *sql.DB, rawToken string) *Session {
	return GetSessionFromAPITokenContext(context.Background(), db, rawToken)
}

// GetSessionFromAPITokenContext is GetSessionFromAPIToken under ctx: a
// request's lookup stops when the request does, and answers no session
// (auth_session_ctx.go).
func GetSessionFromAPITokenContext(ctx context.Context, sqlDB *sql.DB, rawToken string) *Session {
	db := newCtxQuerier(ctx, sqlDB)
	tokenHash := hashToken(rawToken)

	var userID int64
	var scopes string
	var expiresAt sql.NullString
	err := db.QueryRow(
		"SELECT user_id, scopes, expires_at FROM _benmore_api_tokens WHERE token_hash = ?",
		tokenHash,
	).Scan(&userID, &scopes, &expiresAt)
	if err != nil {
		return nil
	}

	// Check expiry
	if expiresAt.Valid && expiresAt.String != "" {
		t, err := time.Parse(time.RFC3339, expiresAt.String)
		if err != nil || !t.After(time.Now()) {
			return nil // invalid or expired
		}
	}

	// Look up user details + deactivation status in one query
	// email_grandfathered is part of the identity: without it an account that
	// predates verified-only email grants is treated as unproven on this
	// credential alone and loses its email-keyed tenant, rooms and shares.
	var email, role string
	var deactivatedAt sql.NullString
	var verified, grandfathered int
	err = db.QueryRow("SELECT COALESCE(email, ''), COALESCE(role, 'user'), deactivated_at, COALESCE(verified, 0), COALESCE(email_grandfathered, 0) FROM _benmore_users WHERE id = ? AND COALESCE(password_change_required, 0) = 0", userID).Scan(&email, &role, &deactivatedAt, &verified, &grandfathered)
	if err != nil {
		return nil // user deleted
	}
	if accountDeactivated(deactivatedAt) {
		return nil // deactivated users blocked
	}

	// Update last_used_at (fire-and-forget)
	_, _ = db.Exec("UPDATE _benmore_api_tokens SET last_used_at = datetime('now') WHERE token_hash = ? AND (last_used_at IS NULL OR datetime(last_used_at) < datetime('now', '-5 minutes'))", tokenHash)

	globalAdmin := role == "admin"
	if !globalAdmin && userID != 0 {
		globalAdmin, _ = userHasGlobalAdminGrantWith(db, userID)
	}
	roles, _ := loadSessionRolesWith(db, userID, role, "")
	if ctx.Err() != nil {
		return nil
	}
	return &Session{
		ID:                 fmt.Sprintf("apitoken:%s", tokenHash[:16]),
		UserID:             userID,
		Email:              email,
		GroupID:            "", // resolved lazily by getSession
		Role:               role,
		Scopes:             scopes,
		CredentialScopes:   scopes,
		Verified:           verified == 1,
		EmailGrandfathered: grandfathered == 1,
		GlobalAdmin:        globalAdmin,
		Roles:              roles,
	}
}

// Credential changes require an actual login, not delegated or support identity.
func credentialManagementSession(app *App, session *Session) bool {
	if app == nil || app.DB == nil {
		return false
	}
	return credentialManagementSessionWith(app.DB, session, false)
}

func credentialManagementSessionWith(db rowQuerier, session *Session, strict bool) bool {
	ok, _ := credentialManagementSessionErr(db, session, strict)
	return ok
}

// credentialManagementSessionErr is credentialManagementSessionWith, but a
// database failure is returned instead of being folded into "not allowed", so
// a caller can tell a refusal from an unhealthy store.
func credentialManagementSessionErr(db rowQuerier, session *Session, strict bool) (bool, error) {
	if session == nil || session.ActingAsGroup != "" || strings.HasPrefix(session.ID, "apitoken:") {
		return false, nil
	}
	var valid int
	table := "_benmore_sessions"
	if strict {
		table = "main." + table
	}
	err := db.QueryRow("SELECT 1 FROM "+table+" WHERE id=? AND user_id=? AND COALESCE(is_impersonation,0)=0", session.ID, session.UserID).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// IsAdminConsole reports whether s may use the app's admin-only management
// surfaces (admin panel, audit log, webhooks, jobs, schema fields, analytics,
// key rotation, test reset): an admin whose credential is not delegated. A
// scoped API token or Bearer session carries only the scopes it was minted
// with, even when an admin minted it. Row visibility
// keeps using IsAdmin, so an admin's orders:read token still reads all orders.
func (s *Session) IsAdminConsole() bool {
	return s != nil && s.IsAdmin() && accountManagementSession(s)
}

// adminConsoleSession resolves the caller of an admin-only management
// endpoint and answers the two refusals in order: a request with no valid
// credential (signed out, an expired or idle-ended session, a revoked token)
// is unauthenticated, 401 `authentication required`, as on every other route;
// a signed-in caller who is not an admin console (IsAdminConsole) is
// forbidden, 403 with forbidden as its error ("admin required" when empty).
// Returns nil after answering. A 403 for both would tell a signed-out client
// it lacks a role instead of telling it to sign in.
func adminConsoleSession(w http.ResponseWriter, r *http.Request, app *App, forbidden string) *Session {
	session := getSession(app, r)
	if session == nil {
		httpError(w, "authentication required", http.StatusUnauthorized)
		return nil
	}
	if !session.IsAdminConsole() {
		if forbidden == "" {
			forbidden = "admin required"
		}
		httpError(w, forbidden, http.StatusForbidden)
		return nil
	}
	return session
}

// refuseEndedCredential answers a caller whose session or API token ended
// after the request was let in, and reports whether it did. The request body
// arrives after that check and the write then waits its turn, so a stolen
// session could outlive the password reset or sign-out meant to end it. A
// route that stores something lasting for the account, such as a passkey, a
// second factor or an API token, calls this through the transaction that
// stores it: the transaction holds the write lock, so nothing can end the
// credential between the two.
func refuseEndedCredential(w http.ResponseWriter, r *http.Request, app *App, tx rowQuerier, session *Session) bool {
	// The platform router owns this app's sessions and roles.
	if dashboardUsesRouterIdentity(app) {
		return false
	}
	live, err := credentialLive(tx, session)
	if err != nil {
		serverErrorJSON(w, r, app, "credential check", err, "could not check your access")
		return true
	}
	if !live {
		httpError(w, "authentication required", http.StatusUnauthorized)
	}
	return !live
}

// refuseLapsedAdmin is refuseEndedCredential for a route that hands out
// authority over other accounts: the caller must also still be an active
// admin, or one demoted meanwhile could make a new admin. The answers are
// adminConsoleSession's.
func refuseLapsedAdmin(w http.ResponseWriter, r *http.Request, app *App, tx rowQuerier, session *Session) bool {
	if dashboardUsesRouterIdentity(app) {
		return false
	}
	if refuseEndedCredential(w, r, app, tx, session) {
		return true
	}
	admin, err := accountIsActiveAdmin(tx, session.UserID)
	if err != nil {
		serverErrorJSON(w, r, app, "admin check", err, "could not check your access")
		return true
	}
	if !admin {
		httpError(w, "admin required", http.StatusForbidden)
	}
	return !admin
}

// credentialLive reports whether the session row or API token behind
// session is still stored and unexpired.
func credentialLive(q rowQuerier, session *Session) (live bool, err error) {
	if session == nil {
		return false, nil
	}
	query := "SELECT EXISTS(SELECT 1 FROM main._benmore_sessions WHERE id = ? AND user_id = ? AND datetime(expires_at) > datetime('now'))"
	key := session.ID
	if prefix, ok := strings.CutPrefix(session.ID, "apitoken:"); ok {
		query = `SELECT EXISTS(SELECT 1 FROM main._benmore_api_tokens WHERE substr(token_hash, 1, 16) = ? AND user_id = ?
			AND (COALESCE(expires_at, '') = '' OR datetime(expires_at) > datetime('now')))`
		key = prefix
	}
	err = q.QueryRow(query, key, session.UserID).Scan(&live)
	return live, err
}

// accountManagementSession reports whether session may manage the account
// itself: profile edits, sessions, API tokens, MFA, password. A scoped
// credential (an API token or Bearer session narrowed to, say, notes:read)
// is delegated access - handing one to an integration must not let it
// rewrite the profile or list and revoke the owner's other credentials. Unscoped ("" / "*") credentials qualify;
// endpoints that also exclude API tokens or support sessions add
// credentialManagementSession / directLoginSession on top. (Minting stays
// open to scoped sessions: scopesWithin already caps it at a subset.)
func accountManagementSession(session *Session) bool {
	if session == nil {
		return false
	}
	return session.CredentialScopes == "" || session.CredentialScopes == "*"
}

// requireAccountManagement writes the 403 for a caller that fails
// accountManagementSession and reports whether the handler may continue.
func requireAccountManagement(w http.ResponseWriter, session *Session) bool {
	if accountManagementSession(session) {
		return true
	}
	httpJSON(w, http.StatusForbidden, map[string]any{"error": "account management requires a full-access sign-in: scoped API tokens and delegated sessions cannot change the profile, sessions, tokens, MFA or password"})
	return false
}

// delegatedIdentitySession reports whether session is a row someone other
// than the account's owner is driving: a support impersonation session (an
// admin acting as the customer) or one developer tooling minted to act as the
// user (createDelegatedSession). Both are stored with is_impersonation = 1.
// They see and do what the user can in the app, but the account's
// credentials stay the owner's: such a session may not list or end the
// owner's sign-ins, revoke tokens, disconnect providers, register a push
// device, or reach the forms that test the account's password. The stored
// row decides (a delegated session names no impersonator); a database
// failure counts as delegated.
func delegatedIdentitySession(app *App, session *Session) bool {
	if session == nil {
		return false
	}
	if session.ImpersonatorUserID != 0 {
		return true
	}
	if strings.HasPrefix(session.ID, "apitoken:") {
		return false
	}
	if app == nil || app.DB == nil {
		return true
	}
	var flag int
	err := app.DB.QueryRow("SELECT COALESCE(is_impersonation, 0) FROM _benmore_sessions WHERE id = ?", session.ID).Scan(&flag)
	if errors.Is(err, sql.ErrNoRows) {
		return false // not a stored session: the other gates judge it
	}
	return err != nil || flag != 0
}

const delegatedIdentityRefusal = "a support session cannot manage this account's sign-ins, tokens, devices, password or email: the account's owner does that from their own sign-in"

// requireOwnAccountManagement is requireAccountManagement for the handlers
// that manage the account's credentials: it also refuses a support or
// delegated session (delegatedIdentitySession).
func requireOwnAccountManagement(w http.ResponseWriter, app *App, session *Session) bool {
	if !requireAccountManagement(w, session) {
		return false
	}
	if delegatedIdentitySession(app, session) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": delegatedIdentityRefusal})
		return false
	}
	return true
}

// directLoginSession is credentialManagementSession plus an unscoped session
// row, for actions that issue a full-access credential or can't be undone: a
// narrowed Bearer session must not widen itself through them.
func directLoginSession(app *App, session *Session) bool {
	if app == nil || app.DB == nil {
		return false
	}
	return directLoginSessionWith(app.DB, session, false)
}

func directLoginSessionWith(db rowQuerier, session *Session, strict bool) bool {
	ok, _ := directLoginSessionErr(db, session, strict)
	return ok
}

// directLoginSessionErr is directLoginSessionWith with database failures
// returned (see credentialManagementSessionErr).
func directLoginSessionErr(db rowQuerier, session *Session, strict bool) (bool, error) {
	if ok, err := credentialManagementSessionErr(db, session, strict); !ok || err != nil {
		return false, err
	}
	var valid int
	table := "_benmore_sessions"
	if strict {
		table = "main." + table
	}
	err := db.QueryRow("SELECT 1 FROM "+table+" WHERE id=? AND COALESCE(scopes,'') IN ('','*')", session.ID).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// handleCreateAPIToken creates a persistent API token.
// POST /api/_auth/api-tokens {name, scopes, expires_in?}
func handleCreateAPIToken(w http.ResponseWriter, r *http.Request, app *App) {
	if refuseDisabledAuthFeature(w, r, app, "api_tokens") {
		return
	}
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	// Persistent credentials cannot mint descendants that survive revocation
	// or expiry of the original token. Mint from an interactive login session.
	if !credentialManagementSession(app, session) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "create API tokens from a login session outside act-as mode"})
		return
	}
	// CSRF: this mint is a cookie-session mutation like its siblings
	// (settings/mfa/profile, and handleRevokeAPIToken below). Without it a
	// logged-in victim could be navigated to a page that mints on load (or
	// have this endpoint POSTed cross-site) and a full-scope bmr_ token
	// minted on their behalf. requireCSRF exempts Bearer callers, so the
	// CLI/MCP/SDK are unaffected; a legitimate browser caller sends
	// X-CSRF-Token from the page's csrf-token meta tag.
	if !requireCSRF(w, r) {
		return
	}

	var body struct {
		Name      string `json:"name"`
		Scopes    string `json:"scopes"`
		ExpiresIn string `json:"expires_in"` // "30d", "90d", "1y", "" for no expiry
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "name required"})
		return
	}
	if body.Scopes == "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "scopes required (use '*' for full access)"})
		return
	}
	if err := validateScopes(body.Scopes); err != nil {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !scopesWithin(session.Scopes, body.Scopes) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "requested scopes exceed your permissions"})
		return
	}

	// Generate raw token with identifiable prefix
	rawToken := "bmr_" + generateToken(32)
	tokenHash := hashToken(rawToken)

	// Parse expiry
	var expiresAt *string
	if body.ExpiresIn != "" {
		dur := parseTokenExpiry(body.ExpiresIn)
		if dur == 0 {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid expires_in (use 30d, 90d, 1y)"})
			return
		}
		t := time.Now().Add(dur).UTC().Format(time.RFC3339)
		expiresAt = &t
	}
	tx, err := app.DB.Begin()
	if err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "failed to create token")
		return
	}
	defer tx.Rollback()
	if refuseEndedCredential(w, r, app, tx, session) {
		return
	}
	// A token minted from a narrowed session (app scopes, embed) or from a
	// password-for-Bearer exchange session expires no later than that
	// session. Those sessions are not a person's interactive sign-in, and a
	// token without an expiry would turn one bounded credential into a
	// permanent one. Ordinary sign-in sessions keep the caller's expiry.
	capped, err := apiTokenExpiryForSession(tx, session, expiresAt)
	if err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "failed to create token")
		return
	}
	expiresAt = capped

	stored, err := storeAPITokenAudited(tx, app, session, body.Name, tokenHash, body.Scopes, expiresAt)
	if err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "failed to create token")
		return
	}
	if !stored {
		httpJSON(w, http.StatusConflict, withRefusalDocs(map[string]any{"error": "api_token_limit", "message": apiTokenCapMessage, "limit": maxAPITokensPerUser}, "api_token_limit"))
		return
	}
	if err := tx.Commit(); err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "failed to create token")
		return
	}

	// Return raw token ONCE - it's never stored or retrievable again
	httpJSON(w, http.StatusOK, map[string]any{
		"token":  rawToken,
		"name":   body.Name,
		"scopes": body.Scopes,
		"expires_at": func() any {
			if expiresAt == nil {
				return nil
			}
			return *expiresAt
		}(),
	})
}

// storeAPITokenAudited stores a token the account mints for itself, with its
// audit row, through tx. It reports false, with no error and nothing written,
// when the account is at its token cap.
func storeAPITokenAudited(tx *sql.Tx, app *App, session *Session, name, tokenHash, scopes string, expiresAt *string) (bool, error) {
	stored, err := insertAPITokenWithinCap(tx, session.UserID, name, tokenHash, scopes, expiresAt)
	if err != nil || !stored {
		return false, err
	}
	return true, auditAPITokenCreated(tx, app, session, tokenHash, name, scopes, expiresAt)
}

// auditAPITokenCreated records the token just stored under tokenHash through
// tx: its id, name, scopes and expiry. The token and its hash are not values
// of the row.
func auditAPITokenCreated(tx *sql.Tx, app *App, actor *Session, tokenHash, name, scopes string, expiresAt *string) error {
	var id int64
	if err := tx.QueryRow("SELECT id FROM _benmore_api_tokens WHERE token_hash = ?", tokenHash).Scan(&id); err != nil {
		return fmt.Errorf("audit %s: %w", accountAuditAPITokenCreated, err)
	}
	values := map[string]any{"name": name, "scopes": scopes}
	if expiresAt != nil {
		values["expires_at"] = *expiresAt
	}
	return auditAccountEvent(tx, app, accountAuditAPITokenCreated, strconv.FormatInt(id, 10), actor, nil, values)
}

// apiTokenExpiryForSession caps a new API token's expiry at the minting
// session's own expiry when that session is scoped (not ” or '*') or came
// from the token exchange (login_at = loginAtTokenExchange). A failed read or
// an unparseable expiry is an error: the mint fails closed.
func apiTokenExpiryForSession(db rowQuerier, session *Session, requested *string) (*string, error) {
	var sessExpires, scopes string
	var loginAt int64
	if err := db.QueryRow("SELECT COALESCE(expires_at,''), COALESCE(scopes,''), COALESCE(login_at,0) FROM _benmore_sessions WHERE id=?", session.ID).Scan(&sessExpires, &scopes, &loginAt); err != nil {
		return nil, fmt.Errorf("read minting session: %w", err)
	}
	if (scopes == "" || scopes == "*") && loginAt != loginAtTokenExchange {
		return requested, nil
	}
	limit, err := time.Parse(time.RFC3339, sessExpires)
	if err != nil {
		if limit, err = time.Parse("2006-01-02 15:04:05", sessExpires); err != nil {
			return nil, fmt.Errorf("minting session expiry %q: %w", sessExpires, err)
		}
	}
	if requested != nil {
		if want, err := time.Parse(time.RFC3339, *requested); err == nil && !want.After(limit) {
			return requested, nil
		}
	}
	capped := limit.UTC().Format(time.RFC3339)
	return &capped, nil
}

// handleListAPITokens lists the authenticated user's API tokens.
// GET /api/_auth/api-tokens
func handleListAPITokens(w http.ResponseWriter, r *http.Request, app *App) {
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if !requireAccountManagement(w, session) {
		return
	}

	rows, err := queryMetadataRows(app.DB,
		"SELECT id, name, scopes, last_used_at, expires_at, created_at FROM _benmore_api_tokens WHERE user_id = ? ORDER BY created_at DESC",
		session.UserID,
	)
	if err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "query failed")
		return
	}

	httpJSON(w, http.StatusOK, map[string]any{"tokens": rows})
}

// handleRevokeAPIToken deletes a persistent API token.
// DELETE /api/_auth/api-tokens/{id}
func handleRevokeAPIToken(w http.ResponseWriter, r *http.Request, app *App) {
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	if !requireOwnAccountManagement(w, app, session) {
		return
	}
	if !isBearerAuth(r) && !validateCSRF(r) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid CSRF token"})
		return
	}

	id := r.PathValue("id")
	if id == "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "token id required"})
		return
	}

	// SECURITY: users can only revoke their own tokens. The audit row is
	// written with the delete, naming the token by id, name and scopes.
	tx, err := app.DB.Begin()
	if err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "revoke failed")
		return
	}
	defer tx.Rollback()
	var tokenID int64
	var name, scopes string
	err = tx.QueryRow(
		"DELETE FROM _benmore_api_tokens WHERE id = ? AND user_id = ? RETURNING id, name, scopes",
		id, session.UserID,
	).Scan(&tokenID, &name, &scopes)
	if errors.Is(err, sql.ErrNoRows) {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "token not found"})
		return
	}
	if err == nil {
		err = auditAccountEvent(tx, app, accountAuditAPITokenRevoked, strconv.FormatInt(tokenID, 10), session,
			map[string]any{"name": name, "scopes": scopes}, nil)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverErrorJSON(w, r, app, "api tokens", err, "revoke failed")
		return
	}

	httpJSON(w, http.StatusOK, map[string]any{"status": "revoked"})
}

// parseTokenExpiry parses "30d", "90d", "1y" into a time.Duration.
func parseTokenExpiry(s string) time.Duration {
	s = strings.TrimSpace(strings.ToLower(s))
	if raw, ok := strings.CutSuffix(s, "d"); ok {
		if days, err := strconv.Atoi(raw); err == nil && days > 0 && days <= 365 {
			return time.Duration(days) * 24 * time.Hour
		}
		return 0
	}
	if raw, ok := strings.CutSuffix(s, "y"); ok {
		if years, err := strconv.Atoi(raw); err == nil && years > 0 && years <= 5 {
			return time.Duration(years) * 365 * 24 * time.Hour
		}
		return 0
	}
	return 0
}
