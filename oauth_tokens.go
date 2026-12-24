//go:build !cli

package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// OAuth token storage: stores access and refresh tokens per user per provider.
// Tokens are encrypted at rest (reuses field-level encryption from encryption.go).
// A flow uses its caller's own token through `run: oauth_token`.

// EnsureOAuthTokensTable creates the token storage table.
func EnsureOAuthTokensTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_oauth_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		provider TEXT NOT NULL,
		access_token TEXT NOT NULL,
		refresh_token TEXT,
		token_type TEXT DEFAULT 'Bearer',
		expires_at DATETIME,
		scopes TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(user_id, provider),
		FOREIGN KEY (user_id) REFERENCES _benmore_users(id)
	)`)
}

// StoreOAuthToken saves or updates an OAuth token for a user+provider.
func StoreOAuthToken(db *sql.DB, userID int64, provider, accessToken, refreshToken, tokenType string, expiresIn int, scopes string) {
	var expiresAt *string
	if expiresIn > 0 {
		t := time.Now().Add(time.Duration(expiresIn) * time.Second).UTC().Format(time.RFC3339)
		expiresAt = &t
	}
	if tokenType == "" {
		tokenType = "Bearer"
	}

	err := inSealingTx(db, func(tx *sql.Tx) error {
		encAccess, encRefresh, err := sealOAuthTokens(tx, accessToken, refreshToken)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`
		INSERT INTO _benmore_oauth_tokens (user_id, provider, access_token, refresh_token, token_type, expires_at, scopes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
		ON CONFLICT(user_id, provider) DO UPDATE SET
			access_token = ?, refresh_token = COALESCE(?, refresh_token),
			token_type = ?, expires_at = ?, scopes = ?, updated_at = datetime('now')`,
			userID, provider, encAccess, encRefresh, tokenType, expiresAt, scopes,
			encAccess, encRefresh, tokenType, expiresAt, scopes)
		return err
	})
	if err != nil {
		log.Printf("OAUTH TOKEN: not stored for user %d provider %s: %v", userID, provider, err)
	}
}

// sealOAuthTokens seals a provider's answer under a key that survives a
// restart (an app without a configured ENCRYPTION_KEY saves its generated one
// first); when there is none it fails and nothing is stored (fieldEncryptForDB).
// No refresh token in the answer (providers send one on the first consent and
// usually none later) is NULL, which the writers read as "keep the stored one".
func sealOAuthTokens(tx *sql.Tx, access, refresh string) (encAccess string, encRefresh any, err error) {
	if encAccess, err = fieldEncryptForDB(tx, access); err != nil || refresh == "" {
		return encAccess, nil, err
	}
	sealed, err := fieldEncryptForDB(tx, refresh)
	return encAccess, sealed, err
}

// GetOAuthToken retrieves the access token for a user+provider.
// Auto-refreshes if expired and a refresh token is available; an expired token
// that cannot be refreshed is "", like a missing one.
func GetOAuthToken(db *sql.DB, appDir string, userID int64, provider string) string {
	var accessToken, refreshToken, tokenURL string
	var expiresAt sql.NullString

	err := db.QueryRow(
		"SELECT access_token, COALESCE(refresh_token, ''), expires_at FROM _benmore_oauth_tokens WHERE user_id = ? AND provider = ?",
		userID, provider).Scan(&accessToken, &refreshToken, &expiresAt)
	if err != nil {
		return ""
	}
	stored := accessToken
	// Decrypt if encrypted. A token sealed under a key the app no longer has
	// (one generated for an earlier process) opens to nothing: say so, since
	// the flow that wanted it only sees an empty value.
	var accessErr, refreshErr error
	accessToken, accessErr = fieldDecryptForDB(db, accessToken)
	refreshToken, refreshErr = fieldDecryptForDB(db, refreshToken)
	if accessErr != nil || refreshErr != nil {
		logOAuthTokenUnreadable(provider, userID)
	}

	// Check if expired
	if expiresAt.Valid && expiresAt.String != "" {
		t, err := time.Parse(time.RFC3339, expiresAt.String)
		if err == nil && t.Before(time.Now()) {
			if refreshToken == "" {
				return ""
			}
			p, ok := oauthProvidersForApp(appDir)[provider]
			if ok {
				tokenURL = p.TokenURL
			}
			if tokenURL != "" {
				clientID := GetEnv(appDir, strings.ToUpper(provider)+"_CLIENT_ID")
				clientSecret := GetEnv(appDir, strings.ToUpper(provider)+"_CLIENT_SECRET")
				if refreshed, ok := oauthRefreshExchange(tokenURL, clientID, clientSecret, refreshToken); ok {
					storeRefreshedOAuthToken(db, userID, provider, stored, accessToken, refreshed)
					return refreshed.AccessToken
				}
			}
			return ""
		}
	}

	return accessToken
}

// oauthTokenUnreadableLastLog throttles logOAuthTokenUnreadable (unix seconds):
// every flow run that reads the token would otherwise log again.
var oauthTokenUnreadableLastLog atomic.Int64

func logOAuthTokenUnreadable(provider string, userID int64) {
	now := time.Now().Unix()
	last := oauthTokenUnreadableLastLog.Load()
	if now-last < 30 || !oauthTokenUnreadableLastLog.CompareAndSwap(last, now) {
		return
	}
	log.Printf("OAUTH TOKEN: the stored %q token for user %d cannot be decrypted with this app's ENCRYPTION_KEY (sealed under a key the app no longer has); flows read it as empty until the user signs in with that provider again (throttled: at most one line per 30s)", provider, userID)
}

// storeRefreshedOAuthToken keeps what a refresh returned: the new access
// token and its expiry, and the new refresh token when the provider rotated
// it. A row left expired would be refreshed again on every call, and a
// provider that rotates refresh tokens accepts each one only once, so a later
// call would send a spent one. The update applies only to the row the refresh
// started from: a connection the user removed, or one a sign-in replaced while
// the provider was answering, is left as it is. A key rotation meanwhile seals
// the same token again, so the row is recognised by the token it holds.
func storeRefreshedOAuthToken(db *sql.DB, userID int64, provider, stored, access string, refreshed oauthRefreshResult) {
	var expiresAt any
	if refreshed.ExpiresIn > 0 {
		expiresAt = time.Now().Add(time.Duration(refreshed.ExpiresIn) * time.Second).UTC().Format(time.RFC3339)
	}
	err := inSealingTx(db, func(tx *sql.Tx) error {
		var now string
		err := tx.QueryRow("SELECT access_token FROM _benmore_oauth_tokens WHERE user_id = ? AND provider = ?", userID, provider).Scan(&now)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if now != stored {
			if plain, err := fieldDecryptForDB(tx, now); err != nil || plain != access {
				return nil
			}
		}
		encAccess, encRefresh, err := sealOAuthTokens(tx, refreshed.AccessToken, refreshed.RefreshToken)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE _benmore_oauth_tokens
			SET access_token = ?, refresh_token = COALESCE(?, refresh_token), expires_at = ?, updated_at = datetime('now')
			WHERE user_id = ? AND provider = ?`, encAccess, encRefresh, expiresAt, userID, provider)
		return err
	})
	if err != nil {
		log.Printf("OAUTH TOKEN: refreshed token not stored for user %d provider %s: %v", userID, provider, err)
	}
}

// oauthRefreshResult is what a provider's token endpoint answered a refresh
// with. RefreshToken is empty unless the provider rotated it.
type oauthRefreshResult struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int
}

// oauthRefreshExchange performs the refresh. A variable so a test can stand
// in for the provider: the real exchange refuses loopback and private hosts.
var oauthRefreshExchange = refreshOAuthToken

// refreshOAuthToken exchanges a refresh token for a new access token.
func refreshOAuthToken(tokenURL, clientID, clientSecret, refreshToken string) (oauthRefreshResult, bool) {
	none := oauthRefreshResult{}
	if isPrivateURL(tokenURL) {
		log.Printf("OAUTH REFRESH: refusing to send credentials to private/internal URL %q", tokenURL)
		return none, false
	}
	data := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
	}

	// Route the refresh through the SSRF-safe strict client rather than
	// http.PostForm (the default client follows redirects with no private-IP
	// guard and re-resolves DNS at dial time). isPrivateURL above blocks the
	// host up front; safeHTTPClientStrict additionally validates the ACTUAL
	// resolved dial IP, closing the DNS-rebinding TOCTOU so a hostile token
	// endpoint can't redirect/rebind these long-lived OAuth credentials to an
	// internal address.
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		log.Printf("OAUTH REFRESH: build request failed: %s", err)
		return none, false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := safeHTTPClientStrict(10 * time.Second).Do(req)
	if err != nil {
		log.Printf("OAUTH REFRESH: request failed: %s", err)
		return none, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		log.Printf("OAUTH REFRESH: server returned %d", resp.StatusCode)
		return none, false
	}

	var result struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		TokenType    string `json:"token_type"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.AccessToken == "" {
		return none, false
	}
	return oauthRefreshResult{AccessToken: result.AccessToken, RefreshToken: result.RefreshToken, TokenType: result.TokenType, ExpiresIn: result.ExpiresIn}, true
}

// RegisterOAuthTokensAPI sets up endpoints for managing stored OAuth tokens.
func RegisterOAuthTokensAPI(mux appRouteRegistrar, app *App) {
	EnsureOAuthTokensTable(app.DB)
	EnsureAuditLogTable(app.DB) // a disconnect is refused without its audit row
	registerOAuthTokensAPI(mux, app)
}

func registerOAuthTokensAPI(mux appRouteRegistrar, app *App) {
	// GET /api/_auth/oauth-tokens - list connected providers for current user
	mux.HandleFunc("GET /api/_auth/oauth-tokens", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !requireAccountManagement(w, session) {
			return
		}

		rows, err := queryMetadataRows(app.DB,
			"SELECT provider, token_type, scopes, expires_at, updated_at FROM _benmore_oauth_tokens WHERE user_id = ?",
			session.UserID)
		if err != nil {
			serverErrorJSON(w, r, app, "oauth tokens", err, "query failed")
			return
		}
		httpJSON(w, http.StatusOK, rows)
	})

	// DELETE /api/_auth/oauth-tokens/{provider} - disconnect a provider
	mux.HandleFunc("DELETE /api/_auth/oauth-tokens/{provider}", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !requireOwnAccountManagement(w, app, session) {
			return
		}
		if !requireCSRF(w, r) {
			return
		}
		provider := r.PathValue("provider")
		// The audit row is written with the delete: it names the provider
		// and the scopes the stored tokens carried, never a token.
		tx, err := app.DB.Begin()
		if err != nil {
			serverErrorJSON(w, r, app, "oauth tokens", err, "disconnect failed")
			return
		}
		defer tx.Rollback()
		var tokenID int64
		var scopes string
		err = tx.QueryRow(
			"DELETE FROM _benmore_oauth_tokens WHERE user_id = ? AND provider = ? RETURNING id, COALESCE(scopes, '')",
			session.UserID, provider).Scan(&tokenID, &scopes)
		if errors.Is(err, sql.ErrNoRows) {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "provider not connected"})
			return
		}
		if err == nil {
			err = auditAccountEvent(tx, app, accountAuditOAuthDisconnected, strconv.FormatInt(tokenID, 10), session,
				map[string]any{"provider": provider, "scopes": scopes}, nil)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			serverErrorJSON(w, r, app, "oauth tokens", err, "disconnect failed")
			return
		}
		httpJSON(w, http.StatusOK, map[string]any{"status": "disconnected"})
	})
}
