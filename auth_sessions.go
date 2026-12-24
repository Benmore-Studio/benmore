//go:build !cli

package main

// Session persistence, request identity resolution, and tenant role scopes.
// Auth routes and process-wide secret initialization remain in auth.go.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// Session cookie names. Over HTTPS the cookie carries the __Host- prefix, so
// a browser keeps it only host-only, Secure and on Path=/: no other app on a
// sibling subdomain can set or shadow it with a Domain-scoped
// cookie (the cookie-tossing path to session fixation). Plain-HTTP
// development keeps the unprefixed name, which HTTPS requests ignore.
const (
	sessionCookieName    = "__Host-benmore_session"
	devSessionCookieName = "_benmore_session"
)

// sessionCookieNameFor is the session cookie name for a Secure flag.
func sessionCookieNameFor(secure bool) string {
	if secure {
		return sessionCookieName
	}
	return devSessionCookieName
}

// Only an explicit development handler accepts a plain cookie. The absence
// of a proxy scheme header says nothing about the public origin.
type devSessionContextKey struct{}

func allowDevSessionCookies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), devSessionContextKey{}, true)))
	})
}

func requestSessionCookie(r *http.Request) (*http.Cookie, error) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c, nil
	}
	if r.Context().Value(devSessionContextKey{}) == true && protoOf(r) != "https" {
		return r.Cookie(devSessionCookieName)
	}
	return nil, http.ErrNoCookie
}

// clearSessionCookies expires the session cookie under both names.
func clearSessionCookies(w http.ResponseWriter, devMode bool) {
	expireSessionCookie(w, sessionCookieName, devMode)
	expireSessionCookie(w, devSessionCookieName, devMode)
}

// expireSessionCookie expires the session cookie stored under name.
func expireSessionCookie(w http.ResponseWriter, name string, devMode bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: name == sessionCookieName || !devMode, SameSite: http.SameSiteLaxMode})
}

// replaceSessionCookie swaps the browser's session for another one (a support
// session, and the admin's own session when it ends). The cookie is the one
// sign-in sets (sessionCookie: named by the app's mode, never by the
// request's scheme), and the other name is expired. requestSessionCookie
// reads the prefixed name first, so a new session set under the other name
// next to a live prefixed cookie is never read: the answer says the session
// changed and the browser keeps acting as the old one.
func replaceSessionCookie(w http.ResponseWriter, app *App, token string, duration time.Duration) {
	expireSessionCookie(w, sessionCookieNameFor(app.DevMode), app.DevMode) // sessionCookie names by !DevMode
	http.SetCookie(w, sessionCookie(token, app.DevMode, duration))
}

// EnsureSessionsTable creates the sessions table.
func EnsureSessionsTable(db *sql.DB) {
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_sessions (
		id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		email TEXT NOT NULL,
		expires_at DATETIME NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	// Add org_id column if missing (for org-scoped apps)
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN group_id INTEGER DEFAULT 0")
	// Add scopes column if missing (for scoped tokens)
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN scopes TEXT DEFAULT ''")
	// Add is_impersonation column if missing (marks admin-impersonated sessions)
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN is_impersonation INTEGER DEFAULT 0")
	// Bind each impersonation session to the EXACT admin session that
	// started it. end-impersonation requires the supplied admin_token to
	// resolve to this originating session id - so a leaked impersonation
	// response (which echoes admin_token) plus any other valid admin token
	// cannot pivot into the original admin's session.
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN impersonator_session_id TEXT DEFAULT ''")
	// The admin behind an impersonation session, recorded at start so the
	// audit trail keeps naming them after the originating session ends.
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN impersonator_user_id INTEGER DEFAULT 0")
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN impersonator_email TEXT DEFAULT ''")
	// started_by_session_id: the stored key of the admin's own session a
	// support session was started from, whether its token came as the cookie
	// or as a Bearer header. The support session lives only as long as that
	// session (supportSessionStarterLive). impersonator_session_id stays the
	// cookie session end-impersonation hands back, and is empty for a Bearer
	// start: that support token goes to an API caller and must not be
	// tradeable for the admin's session.
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN started_by_session_id TEXT DEFAULT ''")
	// Add ip + user_agent columns so the Sessions tab on /profile can
	// show a real device label instead of "unknown ip". Captured by
	// AttachSessionContext right after CreateSession.
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN ip TEXT DEFAULT ''")
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN user_agent TEXT DEFAULT ''")
	// acting_as_group: admin step-in target. While non-empty, the
	// session's effective tenant is this value (see Session.EffectiveGroupID
	// and IsAdminBypass). Cleared on POST /api/_auth/act_as with no body.
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN acting_as_group TEXT DEFAULT ''")
	// login_at: unix time of the person's own interactive sign-in that
	// created this session (createSignInSession). 0 - every row from before
	// the column, and every session minted any other way - never counts as a
	// recent sign-in (recentDirectSignIn).
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN login_at INTEGER NOT NULL DEFAULT 0")
	// last_seen_at: unix time of the session's last counted request, for
	// auth.idle_timeout (auth_idle.go). 0 reads as created_at.
	db.Exec("ALTER TABLE _benmore_sessions ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0")
	// Every credential revocation (password change/reset, claim, purge,
	// email change, session list) filters by user_id; without an index each
	// would be a full scan of every session in the app.
	db.Exec("CREATE INDEX IF NOT EXISTS idx_benmore_sessions_user ON _benmore_sessions(user_id)")
	// A credential revocation also ends the support sessions the account
	// started (endSupportSessionsStartedBy). Those rows sit under the
	// customers' user ids, so the index above does not find them.
	db.Exec("CREATE INDEX IF NOT EXISTS idx_benmore_sessions_impersonator ON _benmore_sessions(impersonator_user_id) WHERE is_impersonation = 1")
	// Expiry is compared as datetime(expires_at) on purpose (rows hold both
	// RFC3339 and SQLite text forms, which don't compare as plain text), so
	// the cleanup sweeps index that expression. datetime() of a column is
	// deterministic, which SQLite requires of an index expression.
	db.Exec("CREATE INDEX IF NOT EXISTS idx_benmore_sessions_expiry ON _benmore_sessions(datetime(expires_at))")
	// Cleanup expired on startup
	if _, err := endSessionsNow(db, sessionEndedExpired, "datetime(expires_at) < datetime('now')"); err != nil {
		logSessionSweep(err)
	}
	// A row whose id is not in hashed form holds the credential itself.
	// Rekey those now so the table never keeps a usable session id at rest.
	if err := migrateLegacySessionIDs(db); err != nil {
		log.Printf("sessions: rekeying unhashed session ids failed (they are rekeyed on next use): %v", err)
	}
}

// AttachSessionContext records the originating IP + user-agent on a
// session row. Called right after CreateSession, with the token it
// returned, from any handler that has the *http.Request available.
// Best-effort - failures are logged and ignored (the session is already
// valid).
func AttachSessionContext(db *sql.DB, sessionToken string, r *http.Request) {
	if sessionToken == "" || r == nil {
		return
	}
	ua := r.UserAgent()
	if len(ua) > 240 {
		ua = ua[:240]
	}
	if _, err := db.Exec(
		"UPDATE _benmore_sessions SET ip = ?, user_agent = ? WHERE id = ?",
		clientIP(r), ua, sessionStorageKey(sessionToken),
	); err != nil {
		log.Printf("session context update failed: %v", err)
	}
}

// ResolveMembershipRole reads the member's in-tenant role from the
// groups membership table (groups.role_field) for the given
// effective group. Empty string when unset, unconfigured, or the user
// has no membership row in that group.
func ResolveMembershipRole(db *sql.DB, group *GroupConfig, email, effectiveGroupID string) string {
	role, _ := resolveMembershipRoleWith(db, group, email, effectiveGroupID, "")
	return role
}

// resolveMembershipRoleWith looks the member up by email, so it matches only a
// membership column that holds addresses. A table keyed by user id is matched
// through resolveMembershipRoleForSessionWith first (applySessionRoleScopesWith).
func resolveMembershipRoleWith(db rowQuerier, group *GroupConfig, email, effectiveGroupID, schema string) (string, error) {
	return resolveMembershipRoleForValueWith(db, group, email, email, effectiveGroupID, schema)
}

func resolveMembershipRoleForSessionWith(db rowQuerier, group *GroupConfig, session *Session, effectiveGroupID, schema string) (string, error) {
	if session == nil {
		return "", nil
	}
	member, ok := groupMemberValue(group, session)
	if !ok {
		return "", nil
	}
	return resolveMembershipRoleForValueWith(db, group, member, sessionGrantEmail(session), effectiveGroupID, schema)
}

func resolveMembershipRoleForValueWith(db rowQuerier, group *GroupConfig, member any, email, effectiveGroupID, schema string) (string, error) {
	if group == nil || group.Table == "" || group.Key == "" || group.UserField == "" || group.RoleField == "" || effectiveGroupID == "" {
		return "", nil
	}
	if schema == "main" && (!membershipIdentRe.MatchString(group.Key) || !membershipIdentRe.MatchString(group.UserField) || !membershipIdentRe.MatchString(group.RoleField)) {
		return "", fmt.Errorf("invalid main membership columns")
	}
	hasCol, metadataErr := dbColumnCheckerWith(db, group.Table, schema)
	conds := membershipLiveConds(group, group.Table, "", hasCol)
	// Explicit-schema connector authority is strict; the ordinary wrapper
	// retains its established optional-metadata fallback.
	if err := metadataErr(); err != nil && schema != "" {
		return "", err
	}
	// from is the membership table as written after FROM; name is what its
	// columns are qualified with (the bare table name in both cases).
	from, name := quoteIdent(group.Table), group.Table
	if schema == "main" {
		var ok bool
		from, name, ok = mainAuthorityTable(group.Table)
		if !ok {
			return "", fmt.Errorf("invalid main membership table")
		}
	} else if schema != "" {
		return "", fmt.Errorf("unsupported membership authority schema")
	}
	var role sql.NullString
	query := fmt.Sprintf("SELECT %s FROM %s WHERE %s = ? AND %s = ?%s",
		quoteColumn(name, group.RoleField), from, quoteColumn(name, group.UserField), quoteColumn(name, group.Key),
		conds)
	args := []any{member, effectiveGroupID}
	if _, byAddress := member.(string); byAddress || emailKeyedColumn(group.UserField) {
		// A membership matched by address belongs to whoever proved the
		// address, whatever the column holding it is called.
		query += " AND " + verifiedAccountEmailSQLForSchema(schema)
		args = append(args, email)
	}
	err := oldestMembershipRow(func(order string) error {
		return db.QueryRow(query+order, args...).Scan(&role)
	}, quoteColumn(name, group.RoleField))
	if err != nil {
		if err == sql.ErrNoRows {
			return "", nil
		}
		return "", err
	}
	if !role.Valid {
		return "", nil
	}
	return strings.TrimSpace(role.String), nil
}

// oldestMembershipRow runs a membership lookup (scan appends the ORDER BY and
// LIMIT it is given) so that a user with several live rows in one tenant
// gets the role of the oldest. Without an order SQLite returns whichever row
// the plan meets first, so a later duplicate - a POST to the membership table
// whose user_id the framework replaces with the caller's own, carrying the
// column's default role - could change a member's role, and an index added
// later could change it again. The oldest row is the one the tenant itself
// resolves to (resolveGroupIDFor) and the one the member was invited or
// founded with; a duplicate added later can neither raise nor lower it.
// fallback orders a view or WITHOUT ROWID table, which has no rowid.
func oldestMembershipRow(scan func(order string) error, fallback string) error {
	err := scan(" ORDER BY rowid LIMIT 1")
	if err == nil || errors.Is(err, sql.ErrNoRows) || fallback == "" {
		return err
	}
	if retry := scan(" ORDER BY " + fallback + " LIMIT 1"); retry == nil || errors.Is(retry, sql.ErrNoRows) {
		return retry
	}
	return err
}

// mainAuthorityTable returns the membership table pinned to the main schema,
// as written after FROM, and its bare name (what its columns are qualified
// with). ok=false for anything but a plain name, optionally written `main.x`.
func mainAuthorityTable(table string) (from, name string, ok bool) {
	prefix, name, qualified := strings.Cut(table, ".")
	if qualified {
		if !strings.EqualFold(prefix, "main") {
			return "", "", false
		}
	} else {
		name = prefix
	}
	if !membershipIdentRe.MatchString(name) {
		return "", "", false
	}
	return "main." + quoteIdent(name), name, true
}

// ResolveGroupID looks up the user's organization from the configured
// membership table. It returns a string so UUID/slug/opaque-ID tenant
// keys work natively. Empty string means "no group".
//
// A failed read answers "" too, which is right only where "" means "not
// resolved yet": a sign-in stores it on the new session row and the
// account's next request resolves the tenant (resolveRequestSession). A
// caller that would act on "no group" as a decision uses
// resolveGroupIDByEmail and its error.
//
// A sign-in opens where the person last chose to be: the tenant their last
// POST /api/_switch_group named, while their membership in it is live, else
// the oldest live membership. Only a sign-in asks here. A credential that
// resolves its tenant on every request (an API token, a scheduled run, a
// session whose membership ended) keeps taking the oldest: it must not move
// because its owner switched in a browser.
func ResolveGroupID(db *sql.DB, group *GroupConfig, email string) string {
	var last sql.NullString
	if group != nil && email != "" {
		_ = db.QueryRow("SELECT "+lastSwitchedGroupColumn+" FROM _benmore_users WHERE email = ?", email).Scan(&last)
	}
	if last.String != "" {
		if gid, err := resolveTenantByEmail(db, group, email, last.String); err == nil && gid != "" {
			return gid
		}
	}
	gid, _ := resolveGroupIDByEmail(db, group, email)
	return gid
}

// lastSwitchedGroupColumn holds the tenant an account last switched into, NULL
// until it first switches. It is a preference only: it admits nobody to a
// tenant (ResolveGroupID checks the membership again).
const lastSwitchedGroupColumn = "last_switched_group"

// resolveGroupIDByEmail is ResolveGroupID with the reads' outcome: the error
// is a read that could not decide (see groupMembershipLive).
func resolveGroupIDByEmail(db rowQuerier, group *GroupConfig, email string) (string, error) {
	return resolveTenantByEmail(db, group, email, "")
}

// resolveTenantByEmail is resolveGroupIDByEmail limited to the tenant only, when
// one is named.
func resolveTenantByEmail(db rowQuerier, group *GroupConfig, email, only string) (string, error) {
	if group == nil || group.Table == "" || group.Key == "" || group.UserField == "" {
		return "", nil
	}
	// A membership table keyed by user id (a user_field that isn't an email
	// column: groupMemberValue, groups_bootstrap) names its members by
	// _benmore_users.id. Comparing that column with the email would match
	// nothing, so it is looked up by id first. The id is the account whose
	// email is exactly this one; a case variant is another account.
	if !emailKeyedColumn(group.UserField) && email != "" {
		var id int64
		switch err := db.QueryRow("SELECT id FROM _benmore_users WHERE email = ?", email).Scan(&id); {
		case err == nil:
			gid, err := resolveTenantOf(db, group, id, email, only)
			if err != nil {
				return "", err
			}
			if gid != "" {
				return gid, nil
			}
		case !errors.Is(err, sql.ErrNoRows):
			return "", err
		}
	}
	// By address: an email-keyed table, and a column that holds addresses
	// under another name.
	if !membershipAddressMatch(group, email) {
		return "", nil
	}
	return resolveTenantOf(db, group, email, email, only)
}

// membershipAddressMatch reports whether the membership column may be
// compared with email: always for an email column, and for any other column
// only when the value is an address. An id column must never be compared
// with a stray non-address value ("7" equals user id 7 under SQLite's
// column affinity).
func membershipAddressMatch(group *GroupConfig, email string) bool {
	return group != nil && (emailKeyedColumn(group.UserField) || strings.Contains(email, "@"))
}

// resolveGroupIDFor is ResolveGroupID for a known member value: the verified
// email for an email-keyed membership table, the user id for an id-keyed one
// (groupMemberValue). email is the account's address, used only for the
// verified-address check of an email-keyed row. Like ResolveGroupID it
// answers "" for a failed read; resolveGroupIDChecked reports it.
func resolveGroupIDFor(db *sql.DB, group *GroupConfig, member any, email string) string {
	gid, _ := resolveGroupIDChecked(db, group, member, email)
	return gid
}

// resolveGroupIDChecked resolves the tenant of a known member value. ("",
// nil) means the reads completed and no live row places the member in a
// tenant; an error means they could not decide.
func resolveGroupIDChecked(db rowQuerier, group *GroupConfig, member any, email string) (string, error) {
	return resolveTenantOf(db, group, member, email, "")
}

// resolveTenantOf is resolveGroupIDChecked limited to the tenant only, when one
// is named.
func resolveTenantOf(db rowQuerier, group *GroupConfig, member any, email, only string) (string, error) {
	if group == nil || group.Table == "" || group.Key == "" || group.UserField == "" {
		return "", nil
	}
	var groupID sql.NullString
	// Only a live row (not soft-deleted, active per groups.active_field)
	// places the user in a tenant. A column check that failed is not "no
	// such column" (groupMembershipLive).
	hasCol, metadataErr := dbColumnCheckerWith(db, group.Table, "")
	conds := membershipLiveConds(group, group.Table, "", hasCol)
	if err := metadataErr(); err != nil {
		return "", err
	}
	key := quoteColumn(group.Table, group.Key)
	query := fmt.Sprintf("SELECT %s FROM %s WHERE %s = ? AND %s IS NOT NULL%s",
		key, quoteIdent(group.Table), quoteColumn(group.Table, group.UserField), key, conds)
	args := []any{member}
	if _, byAddress := member.(string); byAddress || emailKeyedColumn(group.UserField) {
		// A membership row addressed to an email is an invitation to that
		// address: it resolves only for an account that has verified it,
		// whatever the column holding the address is called.
		query += " AND " + verifiedAccountEmailSQL
		args = append(args, email)
	}
	if only != "" {
		query += " AND " + key + " = ?"
		args = append(args, only)
	}
	// ORDER BY rowid: a user with several live memberships always lands
	// in the same (oldest) tenant, not whichever row the planner meets first.
	err := db.QueryRow(query+" ORDER BY rowid LIMIT 1", args...).Scan(&groupID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !tableHasRowID(db, group.Table) {
		// A view or WITHOUT ROWID membership table has no rowid: order by
		// the tenant key (still deterministic) instead of resolving every
		// member to no tenant.
		err = db.QueryRow(query+" ORDER BY "+key+" LIMIT 1", args...).Scan(&groupID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !groupID.Valid {
		return "", nil
	}
	return groupID.String, nil
}

// tableHasRowID reports false only for a table SQLite positively lists as a
// view or a WITHOUT ROWID table; any lookup failure counts as having a rowid.
func tableHasRowID(db rowQuerier, table string) bool {
	var kind string
	var withoutRowID int
	if err := db.QueryRow("SELECT type, wr FROM pragma_table_list WHERE name = ? COLLATE NOCASE LIMIT 1", table).Scan(&kind, &withoutRowID); err != nil {
		return true
	}
	return kind != "view" && withoutRowID == 0
}

const defaultSessionDuration = 30 * 24 * time.Hour // 30 days

// ParseSessionDuration parses duration strings like "30d", "7d", "24h", "1h".
// It answers the default for anything it cannot read and takes some loose
// spellings; sessionDurationSetting (auth_session_duration.go) is what decides
// whether a configured value is an accepted form and warns or refuses.
func ParseSessionDuration(s string) time.Duration {
	if s == "" {
		return defaultSessionDuration
	}
	// Try standard Go duration first (e.g., "24h", "1h30m")
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	// Handle "Nd" (days) format
	var n int
	if _, err := fmt.Sscanf(s, "%dd", &n); err == nil && n > 0 {
		return time.Duration(n) * 24 * time.Hour
	}
	return defaultSessionDuration
}

// CreateSession creates a persistent session in SQLite and returns its
// token: the credential for the cookie or Bearer header. The row stores
// only sessionStorageKey(token). groupID is a string: SQLite's group_id
// column has INTEGER affinity but dynamic typing accepts the string, so
// UUID/slug tenant keys round-trip correctly.
func CreateSession(db *sql.DB, userID int64, email string, groupID string, duration time.Duration, scopes ...string) string {
	token, err := createSessionWith(db, userID, email, groupID, duration, scopes...)
	if err != nil {
		log.Printf("ERROR creating session: %s", err)
		return ""
	}
	return token
}

func createSessionWith(db interface {
	Exec(string, ...any) (sql.Result, error)
}, userID int64, email string, groupID string, duration time.Duration, scopes ...string) (string, error) {
	scopeStr := ""
	if len(scopes) > 0 {
		scopeStr = scopes[0]
	}
	return insertSessionRow(db, userID, email, groupID, duration, scopeStr, 0)
}

// insertSessionRow writes a new session row and returns the session token.
// login_at is named only when it is not the column default, so a session
// table without that column (one no EnsureSessionsTable has migrated) still
// takes ordinary sessions.
func insertSessionRow(db interface {
	Exec(string, ...any) (sql.Result, error)
}, userID int64, email, groupID string, duration time.Duration, scopes string, loginAt int64) (string, error) {
	token := generateToken(32)
	if duration <= 0 {
		duration = defaultSessionDuration
	}
	expires := time.Now().Add(duration).UTC().Format(time.RFC3339)
	var err error
	if loginAt == 0 {
		_, err = db.Exec("INSERT INTO _benmore_sessions (id, user_id, email, group_id, scopes, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
			sessionStorageKey(token), userID, email, groupID, scopes, expires)
	} else {
		_, err = db.Exec("INSERT INTO _benmore_sessions (id, user_id, email, group_id, scopes, expires_at, login_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			sessionStorageKey(token), userID, email, groupID, scopes, expires, loginAt)
	}
	if err != nil {
		return "", err
	}
	return token, nil
}

// createTokenExchangeSession is CreateSession for the password-for-Bearer
// exchange (POST /api/_auth/token): the row carries loginAtTokenExchange from
// the INSERT on, so `auth.api_tokens: false` turns it off.
func createTokenExchangeSession(db *sql.DB, userID int64, email, groupID string, duration time.Duration, scopes string) string {
	token, err := insertSessionRow(db, userID, email, groupID, duration, scopes, loginAtTokenExchange)
	if err != nil {
		log.Printf("ERROR creating session: %s", err)
		return ""
	}
	return token
}

// recentSignInWindow is how long a direct sign-in stands in for re-entering
// the password (recentDirectSignIn).
const recentSignInWindow = 10 * time.Minute

// createSignInSession is CreateSession for the person's own interactive
// sign-in: a password, OAuth or passkey sign-in, or the code or second-factor
// step that completes one. The row records when it happened (login_at), so a
// sensitive change made right afterwards can take the sign-in as proof of the
// account. Sessions minted any other way (impersonation, delegated tooling,
// embeds, the Bearer token exchange) keep login_at 0 and never count. If the
// time cannot be recorded the session still works; it just isn't recent.
func createSignInSession(db *sql.DB, userID int64, email string, groupID string, duration time.Duration) string {
	token := CreateSession(db, userID, email, groupID, duration)
	if token != "" {
		if _, err := db.Exec("UPDATE _benmore_sessions SET login_at = ? WHERE id = ?", time.Now().Unix(), sessionStorageKey(token)); err != nil {
			log.Printf("session sign-in time not recorded: %v", err)
		}
	}
	return token
}

// createSignInSessionTx lets enrollment activate its factor and issue the
// resulting credential atomically. Failure leaves neither change committed.
func createSignInSessionTx(tx *sql.Tx, userID int64, email, groupID string, duration time.Duration) (string, error) {
	token, err := createSessionWith(tx, userID, email, groupID, duration)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec("UPDATE _benmore_sessions SET login_at = ? WHERE id = ?", time.Now().Unix(), sessionStorageKey(token)); err != nil {
		return "", err
	}
	return token, nil
}

// recentDirectSignIn reports whether the request's own browser session comes
// from a direct sign-in (createSignInSession) made within recentSignInWindow:
// the session cookie, not a Bearer header, and a row that is not
// impersonation, act-as or scoped. Older sign-ins, Bearer-presented tokens,
// API tokens and sessions minted outside a sign-in are false.
func recentDirectSignIn(app *App, r *http.Request, sess *Session) bool {
	return directSignInWithin(app, r, sess, recentSignInWindow)
}

// directSignInWithin is recentDirectSignIn for another window; a negative one
// takes a direct sign-in of any age.
func directSignInWithin(app *App, r *http.Request, sess *Session, window time.Duration) bool {
	if app == nil || app.DB == nil || r == nil || sess == nil || sess.UserID <= 0 || !directLoginSession(app, sess) {
		return false
	}
	c, err := requestSessionCookie(r)
	if err != nil || c.Value == "" {
		return false
	}
	if key, ok := presentedSessionKey(c.Value); !ok || key != sess.ID {
		return false
	}
	var loginAt int64
	if err := app.DB.QueryRow(`SELECT COALESCE(login_at, 0) FROM _benmore_sessions
		WHERE id = ? AND user_id = ? AND COALESCE(is_impersonation, 0) = 0
		AND COALESCE(acting_as_group, '') = '' AND COALESCE(scopes, '') IN ('', '*')`,
		sess.ID, sess.UserID).Scan(&loginAt); err != nil || loginAt <= 0 {
		return false
	}
	now := time.Now().Unix()
	return loginAt <= now+60 && (window < 0 || now-loginAt <= int64(window/time.Second))
}

// createDelegatedSession mints a session for developer tooling acting as an
// app user (a route probe or browser check run `as` a user). Pages and APIs
// resolve it like a login, but the row is stored as impersonation with no
// impersonator, so every direct-login gate refuses it: connector consent and
// approval, API token minting, scheduled flows, data export and
// password/account changes. The user never signed in; tooling must not mint
// credentials as them.
func createDelegatedSession(db *sql.DB, userID int64, email string, groupID string, duration time.Duration) string {
	token := generateToken(32)
	if _, err := db.Exec("INSERT INTO _benmore_sessions (id, user_id, email, group_id, scopes, expires_at, is_impersonation) VALUES (?, ?, ?, ?, '', ?, 1)",
		sessionStorageKey(token), userID, email, groupID, time.Now().Add(duration).UTC().Format(time.RFC3339)); err != nil {
		log.Printf("ERROR creating delegated session: %s", err)
		return ""
	}
	return token
}

// GetSessionFromDB resolves a session token a client presented (cookie or
// Bearer). The returned Session's ID is the stored key. A row still stored
// under its raw id is found too, and rekeyed to the hashed form.
func GetSessionFromDB(db *sql.DB, token string) *Session {
	return GetSessionFromDBContext(context.Background(), db, token)
}

// GetSessionFromDBContext is GetSessionFromDB under ctx: a request's lookup
// stops when the request does, and answers no session (auth_session_ctx.go).
func GetSessionFromDBContext(ctx context.Context, db *sql.DB, token string) *Session {
	key, ok := presentedSessionKey(token)
	if !ok {
		return nil
	}
	s := loadStoredSessionWith(newCtxQuerier(ctx, db), false, key, token)
	if ctx.Err() != nil {
		return nil
	}
	if s != nil && s.ID != key {
		s.ID = rekeyLegacySession(db, s.ID, key)
	}
	return s
}

// getSessionByStoredID resolves a session by the id recorded in the database
// (an impersonation row's impersonator_session_id). Never pass it a value a
// client supplied: a stored id is not a credential.
func getSessionByStoredID(db *sql.DB, storedID string) *Session {
	if storedID == "" {
		return nil
	}
	return loadStoredSession(db, storedID)
}

// loadStoredSession loads the live session whose row id is one of ids.
// Joins _benmore_users in a single query to get role, deactivated_at, and verified
// without extra round-trips.
func loadStoredSession(db *sql.DB, ids ...string) *Session {
	return loadStoredSessionWith(db, false, ids...)
}

func loadStoredSessionWith(db mutationQuerier, strict bool, ids ...string) *Session {
	s, _ := loadStoredSessionChecked(db, strict, ids...)
	return s
}

// loadStoredSessionChecked is loadStoredSessionWith that tells "no such live
// session" (nil, nil: absent, expired, deactivated, password change pending)
// from a failed read (nil, err: SQLITE_BUSY, I/O, cancellation). A caller that
// grants or denies authority must not read the second as the first.
func loadStoredSessionChecked(db mutationQuerier, strict bool, ids ...string) (*Session, error) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	var storedID string
	var userID int64
	var email string
	// group_id may be either an INTEGER (numeric tenant keys) or TEXT
	// (UUID tenants). sql.NullString accepts both - SQLite's text
	// affinity coerces INT values to their decimal string form on read.
	var groupID sql.NullString
	var scopes string
	var role string
	var deactivatedAt sql.NullString
	var verified, grandfathered int
	var actingAs sql.NullString
	var impersonatorID int64
	var impersonatorEmail string
	prefix := ""
	if strict {
		prefix = "main."
	}
	// The email is the account's CURRENT one (u.email), never the copy the
	// session row took at sign-in: tenant membership, member-of rules, shares
	// and invites resolve by it, so after an operator changes an account's
	// address its open sessions must stop answering for the old one.
	err := db.QueryRow(`
  SELECT s.id, s.user_id, COALESCE(u.email, ''), COALESCE(s.group_id, ''), COALESCE(s.scopes, ''),
		       COALESCE(u.role, 'user'), u.deactivated_at, COALESCE(u.verified, 0), COALESCE(u.email_grandfathered, 0),
		       COALESCE(s.acting_as_group, ''),
		       CASE WHEN COALESCE(s.is_impersonation, 0) = 1 THEN COALESCE(s.impersonator_user_id, 0) ELSE 0 END,
		       CASE WHEN COALESCE(s.is_impersonation, 0) = 1 THEN COALESCE(s.impersonator_email, '') ELSE '' END
		FROM `+prefix+`_benmore_sessions s
  JOIN `+prefix+`_benmore_users u ON u.id = s.user_id
		WHERE s.id IN (?`+strings.Repeat(", ?", len(ids)-1)+`) AND datetime(s.expires_at) > datetime('now')
		  AND COALESCE(u.password_change_required, 0) = 0`,
		args...,
	).Scan(&storedID, &userID, &email, &groupID, &scopes, &role, &deactivatedAt, &verified, &grandfathered, &actingAs, &impersonatorID, &impersonatorEmail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read session: %w", err)
	}
	// Block deactivated users at session resolution - no further processing
	if accountDeactivated(deactivatedAt) {
		return nil, nil
	}
	// A support impersonation session acts on the authority of the admin who
	// started it. It is a row under the TARGET's user id, so the checks above
	// say nothing about that admin, who may be demoted, deactivated or
	// deleted mid-session. The session resolves only while its admin is
	// still one.
	if impersonatorID != 0 {
		live, err := impersonatorStillAdmin(db, impersonatorID, strict)
		if err != nil && strict {
			return nil, fmt.Errorf("read session impersonator: %w", err)
		}
		if !live {
			return nil, nil
		}
		live, err = supportSessionStarterLive(db, storedID, strict)
		if err != nil && strict {
			return nil, fmt.Errorf("read session starter: %w", err)
		}
		if !live {
			return nil, nil
		}
	}
	gid := ""
	if groupID.Valid && groupID.String != "0" {
		gid = groupID.String
	}
	s := &Session{ID: storedID, UserID: userID, Email: email, GroupID: gid, Role: role, Scopes: scopes, CredentialScopes: scopes}
	s.Verified = verified == 1
	s.EmailGrandfathered = grandfathered == 1
	s.ImpersonatorUserID, s.ImpersonatorEmail = impersonatorID, impersonatorEmail
	if actingAs.Valid && actingAs.String != "" && actingAs.String != "0" {
		s.ActingAsGroup = actingAs.String
	}
	// Multi-role: load assignments from _benmore_user_roles and dedupe
	// against the primary role. The join table is created lazily on
	// first auth boot - querying it before it exists silently returns
	// just the primary role (LoadSessionRoles swallows the error).
	//
	// The effective group ID is passed so tenant-scoped role
	// grants only apply when the session is actually in that group's
	// context (native group OR act-as target). EffectiveGroupID
	// returns the act-as target when set, otherwise the native GroupID,
	// otherwise empty (apps without `groups:` config, or users with
	// no group membership yet - both cases mean "globals only").
	var roleErr error
	schema := ""
	if strict {
		schema = "main"
	}
	// GlobalAdmin (cross-tenant bypass eligibility) comes ONLY from the
	// primary role column or a NULL-group admin grant - never from a
	// group-scoped grant or a (client-writable) membership role. Resolved
	// before the roles: the effective group they load for depends on it.
	s.GlobalAdmin = role == "admin"
	if !s.GlobalAdmin && userID != 0 {
		var grantErr error
		s.GlobalAdmin, grantErr = userHasGlobalAdminGrantWithSchema(db, userID, schema)
		if strict && grantErr != nil {
			return nil, fmt.Errorf("read session admin grants: %w", grantErr)
		}
	}
	// EffectiveGroupID honors a step-in only for an admin (types.go), which is
	// why the admin standing is resolved above: the roles load for the
	// effective group.
	s.Roles, roleErr = loadSessionRolesWithSchema(db, userID, role, s.EffectiveGroupID(), schema)
	if strict && roleErr != nil {
		return nil, fmt.Errorf("read session roles: %w", roleErr)
	}
	return s, nil
}

// impersonatorStillAdmin reports whether the admin behind a support session
// is still an active admin: present, not deactivated, not held at a temporary
// password, and admin by the role column or a global grant (IsAdmin's rule).
func impersonatorStillAdmin(db mutationQuerier, adminID int64, strict bool) (bool, error) {
	prefix, schema := "", ""
	if strict {
		prefix, schema = "main.", "main"
	}
	var role string
	err := db.QueryRow(`SELECT COALESCE(role, 'user') FROM `+prefix+`_benmore_users
		WHERE id = ? AND `+accountActiveSQL("")+` AND COALESCE(password_change_required, 0) = 0`, adminID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if role == "admin" {
		return true, nil
	}
	return userHasGlobalAdminGrantWithSchema(db, adminID, schema)
}

// supportSessionStarterLive reports whether the admin session a support
// session was started from is still live: its row exists, belongs to the
// admin and has not expired. The support session acts on that sign-in, so it
// ends with it however that happens - revoked from the session list, logged
// out, ended by an operator, deleted by the idle timeout or a credential
// revocation, expired - without each of those paths having to know about
// support rows. A support row that names no starter (started with an API
// token, or written before the column) is judged by its admin's standing
// alone; revokeUserAccessExcept ends those by the admin's id.
func supportSessionStarterLive(db mutationQuerier, supportID string, strict bool) (bool, error) {
	table := "_benmore_sessions"
	if strict {
		table = "main." + table
	}
	var live int
	err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` s
		WHERE s.id = ? AND (COALESCE(s.started_by_session_id, '') = '' OR EXISTS (
			SELECT 1 FROM `+table+` o WHERE o.id = s.started_by_session_id
			AND o.user_id = s.impersonator_user_id AND datetime(o.expires_at) > datetime('now')))`, supportID).Scan(&live)
	if err != nil {
		return false, err
	}
	return live == 1, nil
}

// DeleteSessionFromDB removes the session a token authenticates (logout,
// cleanup of a minted session), whether its row is hashed or legacy.
func DeleteSessionFromDB(db *sql.DB, token string) {
	_ = deleteSessionFromDB(db, token)
}

// deleteSessionFromDB is DeleteSessionFromDB for a caller that must not
// report a session ended while its row is still there (sign-out).
func deleteSessionFromDB(db *sql.DB, token string) error {
	key, ok := presentedSessionKey(token)
	if !ok {
		return nil
	}
	_, err := endSessionsNow(db, sessionEndedSignOut, "id IN (?, ?)", key, token)
	if err != nil {
		log.Printf("ERROR deleting session: %s", err)
	}
	return err
}

// CleanExpiredSessions removes expired sessions periodically.
func CleanExpiredSessions(app *App) {
	if app == nil || app.DB == nil {
		return
	}
	stop := app.workerStopGeneration()
	safeLoop("auth.cleanExpiredSessions", stop, func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				logSessionSweep(sweepSessions(app.DB))
				app.DB.Exec("DELETE FROM _benmore_api_tokens WHERE expires_at IS NOT NULL AND datetime(expires_at) < datetime('now')")
				deleteExpiredOTPCodes(app.DB)
			}
		}
	})
}

// deleteExpiredOTPCodes removes sign-in codes past their expiry; a code that
// was never used would otherwise stay in _benmore_otp forever. An app without
// the table (no auth) is not an error worth logging.
func deleteExpiredOTPCodes(db *sql.DB) {
	if _, err := db.Exec("DELETE FROM _benmore_otp WHERE datetime(expires_at) < datetime('now')"); err != nil && !strings.Contains(err.Error(), "no such table") {
		log.Printf("expired sign-in codes not removed: %v", err)
	}
}

// sessionCookie builds a session cookie with proper security flags.
func sessionCookie(sessionID string, devMode bool, duration time.Duration) *http.Cookie {
	if duration <= 0 {
		duration = defaultSessionDuration
	}
	cookie := &http.Cookie{
		Name:     sessionCookieNameFor(!devMode),
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(duration.Seconds()),
	}
	// Set Secure flag in production (HTTPS only)
	if !devMode {
		cookie.Secure = true
	}
	return cookie
}

// ===== Session Helpers =====

// isPersistentAPIToken reports whether a bearer value is a hash-stored
// _benmore_api_tokens credential rather than a raw session id. Two mints
// exist: user-created tokens ("bmr_", /api/_auth/api-tokens) and per-app
// OAuth access tokens ("bma_", app_oauth.go token endpoint).
func isPersistentAPIToken(tok string) bool {
	return strings.HasPrefix(tok, "bmr_") || strings.HasPrefix(tok, "bma_")
}

// userAPITokenSwitchedOff reports whether tok is a user-created API token
// ("bmr_") while app.yaml has `auth.api_tokens: false`. The switch turns the
// credentials it stops minting off as well: an existing token stops
// authenticating while it is off and works again if it is switched back on
// (rows are kept, so users can still list and revoke them). OAuth access
// tokens ("bma_") belong to the app's OAuth provider and are not affected.
func userAPITokenSwitchedOff(app *App, tok string) bool {
	return strings.HasPrefix(tok, "bmr_") && authFeatureDisabled(app, "api_tokens")
}

// loginAtTokenExchange is the _benmore_sessions.login_at value of a session
// minted by the password-for-Bearer exchange (POST /api/_auth/token). Like 0
// it is never a recent sign-in (recentDirectSignIn wants > 0); unlike 0 it
// names where the session came from, so `auth.api_tokens: false` can turn
// these sessions off (tokenExchangeSessionSwitchedOff). The switch reads
// this value only: a row whose login_at is 0 is not an exchange session
// to it.
const loginAtTokenExchange = -1

// tokenExchangeSessionSwitchedOff reports whether session came from the
// token exchange while app.yaml has `auth.api_tokens: false`, whatever header
// or cookie presents it. The extra read happens only on apps with the switch
// off, and a failed read refuses the session (an auth gate fails closed).
func tokenExchangeSessionSwitchedOff(app *App, session *Session) bool {
	if session == nil || strings.HasPrefix(session.ID, "apitoken:") || !authFeatureDisabled(app, "api_tokens") {
		return false
	}
	var loginAt int64
	if err := app.DB.QueryRow("SELECT COALESCE(login_at, 0) FROM _benmore_sessions WHERE id = ?", session.ID).Scan(&loginAt); err != nil {
		return true
	}
	return loginAt == loginAtTokenExchange
}

func getSession(app *App, r *http.Request) *Session {
	if actor, private := appMCPPrivateSession(app, r); private {
		return actor
	}
	// A credential held for MFA enrollment authenticates nothing here; the
	// enrollment endpoints reach it through mfaEnrollmentSession.
	// A session in another tenant than the request names acts for nobody
	// (tenant_expectation.go).
	if s := requestCredentialSession(app, r); s != nil && !s.mfaEnrollmentPending && !s.tenantMoved {
		return s
	}
	return nil
}

// requestCredentialSession is the session the request's credential resolves
// to, including one held for MFA enrollment (Session.mfaEnrollmentPending) and
// one in another tenant than the request names (Session.tenantMoved).
func requestCredentialSession(app *App, r *http.Request) *Session {
	// Answer repeat lookups within one request from its cache
	// (auth_session_cache.go); never shared across requests.
	if holder := requestSessionHolderFor(r); holder != nil {
		cred := requestSessionCredential(r)
		now := time.Now()
		if s, hit := holder.get(app, cred, now); hit {
			return s
		}
		s := resolveRequestSession(app, r)
		holder.put(app, cred, s, now)
		return s
	}
	return resolveRequestSession(app, r)
}

// presentedRequestSession resolves the credential the request presents: the
// session cookie (web clients), else a Bearer session id or API token. It
// applies the checks every credential carries (expiry, revocation,
// deactivation) but none of the app's request-time gates.
func presentedRequestSession(app *App, r *http.Request) *Session {
	// 1. Cookie (web clients) - always a session ID, never scoped
	if cookie, err := requestSessionCookie(r); err == nil && cookie.Value != "" {
		if session := getAppSession(app, r, cookie.Value); session != nil {
			return session
		}
	}
	// 2. Bearer token (API/native clients) - either session ID or API token
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token := strings.TrimPrefix(auth, "Bearer ")
		if isPersistentAPIToken(token) {
			// Prefixed token → persistent API token (hash-based lookup)
			if userAPITokenSwitchedOff(app, token) {
				return nil
			}
			return GetSessionFromAPITokenContext(r.Context(), app.DB, token)
		}
		// Unprefixed → session ID (direct lookup)
		return getAppSession(app, r, token)
	}
	return nil
}

// resolveRequestSession resolves the request's identity from the database:
// cookie, then Bearer session or API token.
func resolveRequestSession(app *App, r *http.Request) *Session {
	// An app whose sign-in a hosting router owns takes every identity from
	// the router and none from its own tables.
	if s, decided := dashboardIdentityFromRouter(app, r); decided {
		return s
	}
	session := presentedRequestSession(app, r)
	if r.Context().Err() != nil {
		return sessionLookupEnded(r)
	}
	if session == nil {
		return nil
	}
	// The reads below run under the request's context too, and a read cut
	// short by it must not leave a session with less (or a stale) tenant or
	// role: one whose request ended answers nobody (auth_session_ctx.go).
	db := newCtxQuerier(r.Context(), app.DB)
	switch sessionAppGate(app, session) {
	case sessionGateRefused:
		return nil
	case sessionGateMFAEnrollment:
		session.mfaEnrollmentPending = true
		return session
	}

	// The tenant cached on a session row holds only while the membership
	// behind it is live: removed, soft-deleted or deactivated members (and
	// unverified holders of an email-keyed membership) lose it on their
	// next request instead of keeping it for the session's lifetime. The
	// lazy resolution below then picks another live membership, if any.
	// Admins keep the tenant they switched into.
	//
	// "Not a member" is only ever a read that completed and found no row.
	// A read that failed (the request ended, the database was busy or
	// closing, any error) decides nothing: the request gets no session and
	// the row is left alone (sessionTenantUndecided). Taking a failed read
	// for a removal would clear the tenant of a member of several tenants
	// and let the resolution below move the session to their oldest one.
	stored := session.GroupID
	if session.HasGroup() && app.Group != nil && app.Group.Table != "" && app.Group.UserField != "" && !session.IsAdmin() {
		live, err := groupMembershipLive(db, app.Group, session, session.GroupID)
		if err != nil {
			return sessionTenantUndecided(r, err)
		}
		if !live {
			session.GroupID = ""
		}
	}

	// Lazy-resolve org_id: if session has no org but app has org config,
	// re-check (handles signup → onboarding where user_roles is created after session).
	// An email-keyed membership counts only once this session's own account
	// has proven the address (groupMemberValue), the rule the revalidation
	// above applies. resolveSessionTenant asks about this account, where
	// ResolveGroupID asks about the address.
	if !session.HasGroup() && app.Group != nil && sessionMayHoldGroupMembership(app.Group, session) {
		resolved, err := resolveSessionTenant(db, app.Group, session)
		if err != nil {
			return sessionTenantUndecided(r, err)
		}
		if resolved != "" {
			session.GroupID = resolved
		}
	}
	// Before the row is written: a request refused for its tenant leaves the
	// session where it was.
	if requestTenantMoved(app, r, session) {
		session.tenantMoved = true
		return session
	}
	if session.GroupID != stored {
		// The row is written once, with the outcome of reads that all
		// succeeded, under the request's context (database/sql starts
		// nothing for a context that is done) and only over the value this
		// request read: a tenant switch or bootstrap committed in the
		// meantime is not overwritten by a resolution that predates it.
		// Only real sessions persist it, not API tokens.
		if r.Context().Err() != nil {
			return sessionLookupEnded(r)
		}
		if !strings.HasPrefix(session.ID, "apitoken:") {
			// group_id has INTEGER affinity (legacy numeric tenants): compared
			// against the column itself, the value read back converts the
			// way the stored one did.
			db.Exec("UPDATE _benmore_sessions SET group_id = ? WHERE id = ? AND (group_id = ? OR (group_id IS NULL AND ? = ''))",
				session.GroupID, session.ID, stored, stored)
		}
		// Re-load session.Roles now that the
		// effective group changed. The first load (in GetSessionFromDB)
		// ran with the stored group and picked up only that group's
		// grants (or, with none, only globally-scoped ones) - grants for
		// the newly-resolved group would be missed for the rest of the
		// request, breaking the tenant-aware RBAC semantic.
		session.Roles, _ = loadSessionRolesWith(db, session.UserID, session.Role, session.EffectiveGroupID())
	}
	if r.Context().Err() != nil {
		return sessionLookupEnded(r)
	}

	return applySessionRoleScopes(app, session)
}

// sessionGate is what the app's own configuration says about a session the
// store accepted.
type sessionGate int

const (
	sessionGateOpen          sessionGate = iota
	sessionGateRefused                   // the credential authenticates nothing
	sessionGateMFAEnrollment             // held until the account enrolls a factor; getSession refuses it
)

// sessionAppGate applies the gates that depend on app.yaml to a session the
// store already accepted (unexpired, account active, no password change
// pending: loadStoredSessionChecked). EVERY such reason to refuse a
// credential belongs here and nowhere else: resolveRequestSession asks it for
// each request, and storedSessionStateOf asks it for a stored session
// without a request (push delivery), so the two cannot come to differ.
func sessionAppGate(app *App, session *Session) sessionGate {
	// A token-exchange session while auth.api_tokens is off.
	if tokenExchangeSessionSwitchedOff(app, session) {
		return sessionGateRefused
	}
	// Deactivation is already checked in GetSessionFromDB (returns nil if deactivated).
	// Check verified enforcement here since it depends on app config. The
	// sign-in paths issue no session to such an account, and a 401 for a
	// credential refused here names the reason
	// (presentedCredentialAwaitsVerification, email_verify_gate.go).
	if requireVerifiedEmail(app) && !session.Verified {
		return sessionGateRefused // unverified users blocked when require_verified is set
	}
	// auth.require_mfa_for_roles binds every credential the account holds,
	// not only the sign-in that issues one (mfa_enrollment_gate.go).
	if mfaEnrollmentWithheld(app, session) {
		return sessionGateMFAEnrollment
	}
	return sessionGateOpen
}

// storedSessionState is what getSession would make of a stored session if
// its credential were presented right now.
type storedSessionState int

const (
	// storedSessionRefused: the credential authenticates nothing (the zero
	// value, so anything undecided is refused).
	storedSessionRefused storedSessionState = iota
	// storedSessionIdle: refused for one reason only, auth.idle_timeout.
	// Every other check passes: the row is unexpired, the account is active
	// and not held for a password change, and the app's gates (verified
	// address, MFA enrolment, token exchange) are open.
	storedSessionIdle
	// storedSessionLive: accepted.
	storedSessionLive
)

// storedSessionStateOf reports what getSession would answer for the
// credential behind the stored session row storedID. It is for code that
// acts for a session with no request of its holder at hand (push delivery
// sends an account's notifications to the device a session bound). Never
// pass a value a client supplied: a stored id is not a credential.
//
// It runs the checks a request runs, through the same functions, and none of
// their side effects: the stored-session load (expiry, deactivation, a
// pending password change, a support session's admin), the app's gates
// (sessionAppGate) and the idle timeout (sessionIdleVerdict: read only, so
// asking is not activity and an idle row is left for its holder's next
// request to end). A read that fails counts as refused. An app whose
// sign-in a hosting router owns takes no identity from its own session rows
// at all.
//
// A session whose only fault is the idle timeout is told apart
// (storedSessionIdle) for as long as it has been idle no longer than
// idleGrace; past that, and with idleGrace 0, it is refused like any other.
func storedSessionStateOf(app *App, storedID string, idleGrace time.Duration) storedSessionState {
	if app == nil || app.DB == nil || storedID == "" || dashboardUsesRouterIdentity(app) {
		return storedSessionRefused
	}
	session := getSessionByStoredID(app.DB, storedID)
	if session == nil || sessionAppGate(app, session) != sessionGateOpen {
		return storedSessionRefused
	}
	now := time.Now().Unix()
	switch verdict, last := sessionIdleVerdict(app, app.DB, session, now); verdict {
	case idleNotSubject, idleActive:
		return storedSessionLive
	case idleEnded:
		if idleGrace > 0 && now-last <= int64(idleGrace/time.Second) {
			return storedSessionIdle
		}
	}
	return storedSessionRefused
}

// resolveSessionTenant is the lazy resolution of a session that holds no
// tenant: the oldest live membership of the session's own account. ("", nil)
// means the account is in no tenant. The error is a read that could not
// decide; the caller answers no session and writes nothing.
//
// A membership table or column the schema does not have is an answer, not a
// failed read (membershipSchemaAbsent): nothing is written for it either,
// and the app keeps serving without tenants.
func resolveSessionTenant(db rowQuerier, group *GroupConfig, session *Session) (string, error) {
	// An id-keyed membership table matches this session's own user id;
	// otherwise (and for a column that holds addresses under another
	// name) the account's email.
	if !emailKeyedColumn(group.UserField) {
		resolved, err := resolveGroupIDChecked(db, group, session.UserID, session.Email)
		if err != nil {
			if membershipSchemaAbsent(err) {
				return "", nil
			}
			return "", err
		}
		if resolved != "" {
			return resolved, nil
		}
	}
	// The address comparison needs this session's own account to have
	// proven the address (sessionGrantEmail), as for an email column.
	if membershipAddressMatch(group, session.Email) && sessionGrantEmail(session) != "" {
		resolved, err := resolveGroupIDChecked(db, group, session.Email, session.Email)
		if err != nil && !membershipSchemaAbsent(err) {
			return "", err
		}
		return resolved, nil
	}
	return "", nil
}

// sessionMayHoldGroupMembership reports whether session can hold a groups:
// membership at all: always for an id-keyed table, and for an email-keyed
// one only once the account verified (or was grandfathered on) the address.
func sessionMayHoldGroupMembership(group *GroupConfig, session *Session) bool {
	_, ok := groupMemberValue(group, session)
	return ok
}

// Shared by interactive sessions and durable scheduled-task identities.
func applySessionRoleScopes(app *App, session *Session) *Session {
	session, _ = applySessionRoleScopesWith(app, app.DB, session, "")
	return session
}

func applySessionRoleScopesWith(app *App, db rowQuerier, session *Session, schema string) (*Session, error) {
	var roleErr error
	// One published configuration for the whole resolution (a reload may
	// publish while this runs in a request or a background worker).
	group, roles := app.groupConfig(), app.rolesConfig()
	// Tenant role from the membership table: when the
	// developer declares `groups.role_field`, the member's in-tenant
	// role (e.g. member_role on company_members) joins session.Roles
	// for the EFFECTIVE group, so `role:company_admin` access modes
	// enforce against the membership table directly. Runs BEFORE the
	// scope union below so a `roles:` mapping for the tenant role also
	// contributes its scopes.
	if group != nil && group.RoleField != "" && session.EffectiveHasGroup() {
		var mr string
		var err error
		if schema == "main" {
			mr, err = resolveMembershipRoleForSessionWith(db, group, session, session.EffectiveGroupID(), schema)
		} else {
			// An id-keyed membership row names the user id, not the email,
			// so it is looked up by the session's user id first. A column
			// that holds addresses under another name matches by email.
			if !emailKeyedColumn(group.UserField) {
				mr, err = resolveMembershipRoleForSessionWith(db, group, session, session.EffectiveGroupID(), schema)
			}
			if mr == "" && err == nil && membershipAddressMatch(group, session.Email) &&
				(emailKeyedColumn(group.UserField) || sessionGrantEmail(session) != "") {
				mr, err = resolveMembershipRoleWith(db, group, session.Email, session.EffectiveGroupID(), schema)
			}
		}
		roleErr = err
		if mr != "" {
			held := false
			for _, r := range session.Roles {
				if r == mr {
					held = true
					break
				}
			}
			if !held {
				session.Roles = append(session.Roles, mr)
			}
		}
	}

	// Intersect explicit credential scopes with the UNION of current role
	// grants. A token may narrow a role, but must never bypass it.
	//
	// SECURITY: if roles are configured but NONE of the user's roles are
	// defined, deny access (empty scopes that will be checked = denied on
	// first API call). Undefined roles must NOT get full access. The one
	// exception is the built-in admin role of a global admin, which holds
	// every scope unless roles: declares it (sessionRoleScopes).
	if roles != nil {
		session.accessTables = roles.accessTables
		held := session.Roles
		if len(held) == 0 {
			held = []string{session.Role}
		}
		roleScopes := roles.sessionRoleScopes(session, held)
		if roleScopes != "" {
			session.Scopes = intersectScopes(session.Scopes, roleScopes)
		} else {
			// No role defined in config matched - deny everything.
			session.Scopes = "_none_:read"
			for _, name := range held {
				if _, declared := roles.Roles[name]; !declared {
					session.undeclaredRoles = append(session.undeclaredRoles, name)
				}
			}
		}
	}
	// Permissions is the flattened scope tokens - used by the
	// `perm:<resource>:<action>` access mode and exposed in the
	// /api/_auth/profile payload for client-side gating.
	if session.Scopes != "" && session.Scopes != "_none_:read" {
		session.Permissions = strings.Fields(session.Scopes)
	}

	return session, roleErr
}
