//go:build !cli

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Web push: the notification center's rows delivered to the user's devices
// through the browser push services, for an installed PWA or an open
// browser that granted the permission.
//
// Configured in app.yaml, at the top level:
//
//	push: true              # or `generic`: devices show no title or body
//	push_contact: "mailto:ops@example.com"   # optional contact for push services
//
// Nothing else is declared. Every row stored in _benmore_notifications (a
// hook's `notify:`, a flow's `run: notify`, the framework's own approval
// notices) is also sent to the recipient's subscribed devices once it is
// durable. The browser side is bm.push.subscribe() and the `push` handler of
// the generated service worker (pwa.go, pushWorkerJS).
//
// Tables: _benmore_push_keys (the app's VAPID key, one row),
// _benmore_push_subscriptions (one row per device) and _benmore_push_outbox
// (messages still to send, one row per device).
// API: GET /api/_push/config, POST and DELETE /api/_push/subscriptions.
//
// What a subscription is bound to: the account AND the session that made
// it. A notification goes only to a device whose session would be accepted
// if its credential were presented right now (pushSessionCheck), so signing
// out, an expired session, a password change that ends other sessions or is
// still required, deactivation, an unverified address or a missing second
// factor where the app requires them, and an admin's "sign out everywhere"
// all stop that device's notifications without a hook in each of those
// paths. A session that is only idle (auth.idle_timeout) gets a notice with
// no content instead. bm.push binds the device to the new session after the
// next sign-in.

const (
	webPushKeysTable          = "_benmore_push_keys"
	webPushSubscriptionsTable = "_benmore_push_subscriptions"

	// webPushMaxPerUser bounds the devices one account keeps; the oldest
	// goes when an eleventh subscribes.
	webPushMaxPerUser = 10
	// webPushMaxEndpoint bounds a stored endpoint URL.
	webPushMaxEndpoint = 2048
	// webPushMaxFailures is how many failures, counted at most once per
	// pushFailureWindow and with no delivery in between, remove a
	// subscription whose push service keeps failing for it: ten separate
	// days. An outage of a push service, however many messages and retries
	// fall into it, is one of them (countPushFailure).
	webPushMaxFailures = 10
	pushFailureWindow  = 24 * time.Hour
	// webPushMaxPayload bounds the JSON a device receives. Push services
	// must take 4096 bytes of encrypted body; this leaves room for the
	// header and for services that take less.
	webPushMaxPayload = 3000
	// webPushTTL is how long a push service keeps a message for a device
	// that is offline, in seconds.
	webPushTTL = 24 * 60 * 60
	// webPushSendTimeout bounds one request to a push service.
	webPushSendTimeout = 10 * time.Second
	// webPushSlots is how many requests to push services one app makes at
	// once; webPushMaxPending is how many messages may be queued before new
	// notifications are no longer queued (the inbox row is stored either way).
	webPushSlots      = 4
	webPushMaxPending = 5000
	// webPushBatch is how many queued messages one pass takes;
	// webPushClaim is how long a pass holds them (longer than the pass can
	// run, so another instance on the same database does not send them
	// too); webPushOutboxMaxAge is when a queued message is given up.
	webPushBatch        = 32
	webPushClaim        = 2 * time.Minute
	webPushOutboxMaxAge = time.Hour

	webPushGenericBody = "You have a new notification"

	// pushChannelWeb marks an outbox row for a browser subscription
	// (_benmore_push_subscriptions).
	pushChannelWeb = "web"
)

// webPushServiceHosts are the push services of the browsers that implement
// the Push API. A subscription's endpoint is chosen by whoever calls the
// subscribe route, and the app then POSTs to it on every notification, so an
// endpoint must name one of these hosts (exact, or a suffix when it starts
// with a dot): Chrome and the browsers built on it (FCM), Firefox, Safari
// and Edge (WNS). An app adds others with the PUSH_ENDPOINT_HOSTS env var.
// Every endpoint also passes the private-address guard at registration and
// at delivery, like every other outbound URL.
var webPushServiceHosts = []string{
	"fcm.googleapis.com",
	"jmt17.google.com",
	".push.services.mozilla.com",
	".push.apple.com",
	".notify.windows.com",
}

// webPushMode reads the app.yaml switch `push`: "full" (true/yes/on/1),
// "generic", or "" when push is off.
func webPushMode(app *App) string {
	if app == nil || app.Design == nil {
		return ""
	}
	raw := strings.TrimSpace(app.Design.Push)
	generic := strings.EqualFold(raw, "generic")
	if v, ok := canonicalAuthFlag(raw); !generic && !(ok && v == "true") {
		return ""
	}
	// A compliance: hipaa app never puts a title or body on a lock screen,
	// whatever the switch says.
	if generic || app.Design.Compliance == complianceHIPAA {
		return "generic"
	}
	return "full"
}

// webPushAppYAMLWarning is the write check's and `benmore check`'s warning
// about a `push` value that is neither a switch nor `generic`: such a value
// leaves push off, and nothing else would say so.
func webPushAppYAMLWarning(doc map[string]any) string {
	v, set := doc["push"]
	if !set || v == nil {
		return ""
	}
	raw := strings.TrimSpace(anyToString(v))
	if _, ok := canonicalAuthFlag(raw); ok || strings.EqualFold(raw, "generic") || raw == "" {
		return ""
	}
	return fmt.Sprintf("app.yaml: `push` takes true, false or generic, and %s is none of them, so push stays off. Read api(at:\"push.enable\").", writtenValue(v))
}

// webPushContact is the VAPID `sub` claim: push_contact when it is a
// mailto: or https: URL, else the origin the device subscribed from.
func webPushContact(app *App, origin string) string {
	if app != nil && app.Design != nil {
		c := strings.TrimSpace(app.Design.PushContact)
		if webPushContactValid(c) {
			return c
		}
	}
	return origin
}

func webPushContactValid(c string) bool {
	if strings.ContainsAny(c, " \t\r\n") {
		return false
	}
	if addr, ok := strings.CutPrefix(c, "mailto:"); ok {
		return strings.Count(addr, "@") == 1 && !strings.HasPrefix(addr, "@") && !strings.HasSuffix(addr, "@")
	}
	u, err := url.Parse(c)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// EnsureWebPushTables creates the tables. The key columns are named so
// that read-only SQL (query_db, the console) shows them masked
// (readOnlyMaskedColumnRe): the private key signs for the app, and a
// device's keys are what a message to it is sealed with.
func EnsureWebPushTables(db sqlExecutor) error {
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS _benmore_push_keys (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			private_key TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS _benmore_push_subscriptions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			session_key TEXT NOT NULL,
			endpoint TEXT NOT NULL UNIQUE,
			p256dh_key TEXT NOT NULL,
			auth_secret TEXT NOT NULL,
			origin TEXT NOT NULL DEFAULT '',
			failures INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_delivered_at DATETIME,
			failure_counted_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON _benmore_push_subscriptions(user_id)`,
		// One row per device a notification still has to reach. channel
		// says which table device_id is a row of (pushChannelWeb: a browser
		// subscription). Times are unix milliseconds.
		`CREATE TABLE IF NOT EXISTS _benmore_push_outbox (
			notification_id INTEGER NOT NULL,
			channel TEXT NOT NULL,
			device_id INTEGER NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			not_before INTEGER NOT NULL DEFAULT 0,
			claimed_until INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (notification_id, channel, device_id)
		) WITHOUT ROWID`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			return fmt.Errorf("web push tables: %w", err)
		}
	}
	// failure_counted_at (unix seconds) is when a failure was last counted
	// for the subscription. A table made before the column existed counted
	// every attempt; those counts mean something else and start again.
	if _, err := db.Exec("ALTER TABLE _benmore_push_subscriptions ADD COLUMN failure_counted_at INTEGER NOT NULL DEFAULT 0"); err == nil {
		db.Exec("UPDATE _benmore_push_subscriptions SET failures = 0")
	}
	return nil
}

// webPushState is one app's web push sender, found by its database: the
// notification paths (CreateNotification, a flow's commit hook) hold the
// database and no *App.
type webPushState struct {
	app   atomic.Pointer[App]
	keyMu sync.Mutex
	key   *webPushKeyPair
	slots chan struct{}

	// One drain of the outbox runs at a time; again records a request that
	// arrived meanwhile. timer wakes the sender for the next retry.
	draining atomic.Bool
	again    atomic.Bool
	closed   atomic.Bool
	timerMu  sync.Mutex
	timer    *time.Timer
	// running counts the drains in flight, for waitWebPushDeliveries. Not a
	// WaitGroup: a retry timer starts a drain at any time, and a WaitGroup
	// may not be added to while someone waits on its zero counter.
	running atomic.Int64
}

var webPushApps sync.Map // *sql.DB -> *webPushState

// registerWebPushApp records app as the sender for its database. A reload
// registers again and replaces the configuration the sender reads.
func registerWebPushApp(app *App) *webPushState {
	fresh := &webPushState{slots: make(chan struct{}, webPushSlots)}
	got, _ := webPushApps.LoadOrStore(app.DB, fresh)
	state := got.(*webPushState)
	state.app.Store(app)
	return state
}

// unregisterWebPushApp forgets an app's sender (web push switched off by a
// reload, or the app shut down). Messages still in the outbox stay there
// and are sent, if still due, when a sender for the database starts again.
func unregisterWebPushApp(db *sql.DB) {
	if db == nil {
		return
	}
	if got, ok := webPushApps.LoadAndDelete(db); ok {
		state := got.(*webPushState)
		state.closed.Store(true)
		state.timerMu.Lock()
		if state.timer != nil {
			state.timer.Stop()
		}
		state.timerMu.Unlock()
	}
}

// webPushStateFor returns the sender for db when its app has web push on.
func webPushStateFor(db *sql.DB) *webPushState {
	got, ok := webPushApps.Load(db)
	if !ok {
		return nil
	}
	state := got.(*webPushState)
	if webPushMode(state.app.Load()) == "" {
		return nil
	}
	return state
}

// The stored VAPID key is sealed like a TOTP secret (mfa_secret_store.go):
// under the database's encryption key when that key is durable, and left as
// it is when the app has none, because a key that exists only in this
// process would lose the push key at the next restart. Sealed, a copy of the
// database (a backup, an export) cannot sign messages as the app.
const (
	webPushKeyTable  = "_benmore_push_keys"
	webPushKeyColumn = "private_key"
)

func sealWebPushKey(db mutationQuerier, scalar string) string {
	key := totpSealKey(db)
	if key == nil {
		return scalar
	}
	sealed, err := fieldEncryptCtx(key, webPushKeyTable, webPushKeyColumn, scalar)
	if err != nil {
		return scalar
	}
	return sealed
}

// openWebPushKey returns the private scalar a stored value holds.
func openWebPushKey(db mutationQuerier, stored string) (string, error) {
	if !cryptoIsEncrypted(stored) {
		return stored, nil
	}
	return fieldDecryptCtx(cryptoKeyForQuerier(db), webPushKeyColumn, stored)
}

// rotateWebPushKeyTx re-seals the stored VAPID key when the app's
// encryption key is rotated (rotateEncryptionKey), in the rotation's
// transaction. A database without the table, without a key or with an
// unsealed key has nothing to move.
func rotateWebPushKeyTx(ctx context.Context, tx *sql.Tx, oldKey, newKey []byte) error {
	var present int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM main.sqlite_master WHERE type = 'table' AND name = ?", webPushKeyTable).Scan(&present); err != nil || present == 0 {
		return err
	}
	var stored string
	err := tx.QueryRowContext(ctx, "SELECT private_key FROM main._benmore_push_keys WHERE id = 1").Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !cryptoIsEncrypted(stored)) {
		return nil
	}
	if err != nil {
		return err
	}
	scalar, err := fieldDecryptCtx(oldKey, webPushKeyColumn, stored)
	if err != nil {
		return fmt.Errorf("open the web push key under the current key: %w", err)
	}
	sealed, err := fieldEncryptCtx(newKey, webPushKeyTable, webPushKeyColumn, scalar)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE main._benmore_push_keys SET private_key = ? WHERE id = 1 AND private_key = ?", sealed, stored)
	return err
}

// keyPair returns the app's VAPID key, creating it on first use. Two
// instances on one database race on the INSERT; both then read the one row
// that won. A stored key this database's encryption key cannot open (the
// database was restored beside another key) is replaced: nothing can sign
// with it any more, and each device subscribes to the new key by itself on
// its next visit.
func (s *webPushState) keyPair(db *sql.DB) (*webPushKeyPair, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	_, fresh, err := newWebPushKeyPair()
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec("INSERT OR IGNORE INTO _benmore_push_keys (id, private_key) VALUES (1, ?)", sealWebPushKey(db, fresh)); err != nil {
		return nil, fmt.Errorf("store push key: %w", err)
	}
	for range 2 {
		var stored string
		if err := db.QueryRow("SELECT private_key FROM _benmore_push_keys WHERE id = 1").Scan(&stored); err != nil {
			return nil, fmt.Errorf("read push key: %w", err)
		}
		scalar, err := openWebPushKey(db, stored)
		if err == nil {
			pair, err := parseWebPushKeyPair(scalar)
			if err != nil {
				return nil, err
			}
			// A key stored before the app had a durable encryption key is
			// sealed now that it has one.
			if sealed := sealWebPushKey(db, scalar); !cryptoIsEncrypted(stored) && sealed != scalar {
				db.Exec("UPDATE _benmore_push_keys SET private_key = ? WHERE id = 1 AND private_key = ?", sealed, stored)
			}
			s.key = pair
			return pair, nil
		}
		log.Printf("web push: the stored key cannot be opened with this database's encryption key; replacing it (devices subscribe again on their next visit)")
		if _, err := db.Exec("UPDATE _benmore_push_keys SET private_key = ?, created_at = CURRENT_TIMESTAMP WHERE id = 1 AND private_key = ?", sealWebPushKey(db, fresh), stored); err != nil {
			return nil, fmt.Errorf("replace push key: %w", err)
		}
	}
	return nil, errors.New("push key is unavailable")
}

// webPushEndpointCheck is the registration and delivery check of an
// endpoint URL; tests replace it to reach a local push service.
var webPushEndpointCheck = func(ctx context.Context, app *App, endpoint string) error {
	if err := webPushEndpointHostAllowed(app, endpoint); err != nil {
		return err
	}
	if isPrivateURLContext(ctx, endpoint) {
		return errors.New("endpoint does not resolve to a public address")
	}
	return nil
}

// webPushEndpointHostAllowed checks the URL shape and the push service
// allowlist, without resolving the host.
func webPushEndpointHostAllowed(app *App, endpoint string) error {
	if len(endpoint) > webPushMaxEndpoint {
		return fmt.Errorf("endpoint is longer than %d characters", webPushMaxEndpoint)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("endpoint must be an https URL without credentials or a fragment")
	}
	if port := u.Port(); port != "" && port != "443" {
		return errors.New("endpoint must use the default https port")
	}
	host := strings.ToLower(u.Hostname())
	allowed := webPushServiceHosts
	if app != nil && app.Dir != "" {
		for _, extra := range strings.Split(GetAppEnv(app.Dir, "PUSH_ENDPOINT_HOSTS"), ",") {
			if extra = strings.ToLower(strings.TrimSpace(extra)); extra != "" && extra != "." {
				allowed = append(allowed[:len(allowed):len(allowed)], extra)
			}
		}
	}
	for _, name := range allowed {
		if host == name || (strings.HasPrefix(name, ".") && strings.HasSuffix(host, name)) {
			return nil
		}
	}
	return errors.New("endpoint is not a known browser push service (an app adds hosts with the PUSH_ENDPOINT_HOSTS env var)")
}

// webPushHTTPClient makes the requests to push services; tests replace it.
// The strict client refuses a private address at dial time and follows no
// redirect to another origin with the request's headers.
var webPushHTTPClient = func() *http.Client { return safeHTTPClientStrict(webPushSendTimeout) }

// RegisterWebPushRoutes creates the tables and registers the routes of an
// app with web push on; an app without it gets neither.
func RegisterWebPushRoutes(mux appRouteRegistrar, app *App) {
	if webPushMode(app) == "" {
		unregisterWebPushApp(app.DB)
		return
	}
	if err := EnsureWebPushTables(app.DB); err != nil {
		log.Printf("web push: %v", err)
		return
	}
	// Messages a previous process queued and did not send are sent now.
	registerWebPushApp(app).kick(app.DB)
	registerWebPushRoutes(mux, app)
}

// registerWebPushRoutes registers the routes without touching the database
// (the route check of a reload).
func registerWebPushRoutes(mux appRouteRegistrar, app *App) {
	if webPushMode(app) == "" {
		return
	}
	stop := app.Stop
	limiter := sync.OnceValue(func() *RateLimiter { return NewRateLimiterStoppable(30, time.Minute, stop) })

	// GET /api/_push/config - the key a browser subscribes with.
	mux.HandleFunc("GET /api/_push/config", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		state := webPushStateFor(app.DB)
		if state == nil {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "web push is not enabled for this app"})
			return
		}
		pair, err := state.keyPair(app.DB)
		if err != nil {
			log.Printf("web push: key: %v", err)
			httpJSON(w, http.StatusInternalServerError, map[string]any{"error": "web push key is unavailable"})
			return
		}
		// bound: this session already has a device, so bm.push need not
		// bind the browser's subscription again on this page load.
		var bound int
		app.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM _benmore_push_subscriptions WHERE user_id = ? AND session_key = ?", session.UserID, session.ID).Scan(&bound)
		w.Header().Set("Cache-Control", "no-store")
		httpJSON(w, http.StatusOK, map[string]any{"enabled": true, "public_key": pair.publicB64, "mode": webPushMode(app), "bound": bound > 0})
	})

	// subscriber is the caller of a subscription write: a person signed in
	// directly, in their own session. An API token, a scoped or support
	// session and an admin acting as someone else must not point that
	// account's notifications at a device of their own.
	subscriber := func(w http.ResponseWriter, r *http.Request) *Session {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return nil
		}
		if !isBearerAuth(r) && !validateCSRF(r) {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "invalid csrf token"})
			return nil
		}
		if !directLoginSession(app, session) {
			httpJSON(w, http.StatusForbidden, map[string]any{"error": "push subscriptions are managed from the account's own sign-in session, not an API token, a scoped session or a support session"})
			return nil
		}
		if !limiter().Allow(fmt.Sprintf("push:%d", session.UserID)) {
			w.Header().Set("Retry-After", "60")
			httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
			return nil
		}
		return session
	}
	type subscriptionBody struct {
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256dh string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
	}
	readBody := func(w http.ResponseWriter, r *http.Request) (subscriptionBody, bool) {
		var body subscriptionBody
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
			httpJSON(w, http.StatusBadRequest, map[string]any{"error": "body must be the JSON of a PushSubscription: {endpoint, keys: {p256dh, auth}}"})
			return body, false
		}
		body.Endpoint = strings.TrimSpace(body.Endpoint)
		return body, true
	}

	// POST /api/_push/subscriptions - bind this device to the caller.
	mux.HandleFunc("POST /api/_push/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		session := subscriber(w, r)
		if session == nil {
			return
		}
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		if err := webPushEndpointCheck(r.Context(), app, body.Endpoint); err != nil {
			httpJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
		if _, _, err := webPushSubscriptionKeys(body.Keys.P256dh, body.Keys.Auth); err != nil {
			httpJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
		if err := storeWebPushSubscription(r.Context(), app.DB, session, body.Endpoint, body.Keys.P256dh, body.Keys.Auth, requestOrigin(r)); err != nil {
			log.Printf("web push: subscribe user=%d: %v", session.UserID, err)
			httpJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not store the subscription"})
			return
		}
		httpJSON(w, http.StatusOK, map[string]any{"status": "subscribed"})
	})

	// DELETE /api/_push/subscriptions - unbind this device (own only).
	mux.HandleFunc("DELETE /api/_push/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		session := subscriber(w, r)
		if session == nil {
			return
		}
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		res, err := app.DB.ExecContext(r.Context(),
			"DELETE FROM _benmore_push_subscriptions WHERE endpoint = ? AND user_id = ?", body.Endpoint, session.UserID)
		if err != nil {
			httpJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not remove the subscription"})
			return
		}
		n, _ := res.RowsAffected()
		httpJSON(w, http.StatusOK, map[string]any{"status": "unsubscribed", "removed": n})
	})
}

// requestOrigin is the https origin a request came to, for the VAPID
// contact of an app that sets none.
func requestOrigin(r *http.Request) string {
	host := r.Host
	if host == "" || strings.ContainsAny(host, " /\\@") {
		return ""
	}
	return "https://" + host
}

// storeWebPushSubscription binds an endpoint to the caller's account and
// session. An endpoint is one browser profile: when another account signs
// in on it and subscribes, the row moves to that account, so a device only
// ever receives the notifications of whoever subscribed on it last.
func storeWebPushSubscription(ctx context.Context, db *sql.DB, session *Session, endpoint, p256dh, auth, origin string) error {
	if _, err := db.ExecContext(ctx,
		`INSERT INTO _benmore_push_subscriptions (user_id, session_key, endpoint, p256dh_key, auth_secret, origin)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, session_key = excluded.session_key,
		   p256dh_key = excluded.p256dh_key, auth_secret = excluded.auth_secret, origin = excluded.origin, failures = 0, failure_counted_at = 0`,
		session.UserID, session.ID, endpoint, p256dh, auth, origin); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx,
		`DELETE FROM _benmore_push_subscriptions WHERE user_id = ? AND id NOT IN (
			SELECT id FROM _benmore_push_subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT ?)`,
		session.UserID, session.UserID, webPushMaxPerUser)
	return err
}

// webPushDevice is one subscription a message goes to.
type webPushDevice struct {
	id                       int64
	endpoint, p256dh, secret string
	origin                   string
}

// webPushLiveDeviceSQL is true for a subscription row aliased p whose
// session row is the person's own and still stands for the same account:
// unexpired, not narrowed to scopes, not someone acting as the account, the
// account active and not held for a password change. Every statement that
// picks devices to send to carries it. It is the part of the rule a
// statement can check; the rest depends on app.yaml and is asked of the
// session check itself, per device (pushSessionCheck), before a message is
// queued and again before it is sent.
const webPushLiveDeviceSQL = `EXISTS (
	SELECT 1 FROM _benmore_sessions s JOIN _benmore_users u ON u.id = p.user_id
	 WHERE s.id = p.session_key AND s.user_id = p.user_id
	   AND datetime(s.expires_at) > datetime('now')
	   AND COALESCE(s.is_impersonation, 0) = 0
	   AND COALESCE(s.scopes, '') IN ('', '*')
	   AND u.deactivated_at IS NULL
	   AND COALESCE(u.password_change_required, 0) = 0)`

// pushSessionCheck answers, for the devices of one pass, what getSession
// would make of the session a device is bound to right now. The answer is
// storedSessionStateOf's: the same functions a request's session lookup runs
// (expiry, deactivation, a pending password change, the idle timeout,
// auth.require_verified, MFA enrolment, a switched-off token exchange), so a
// reason to refuse a credential that is added there reaches its device too.
// Asking is not activity: nothing is written, and a session idle past
// auth.idle_timeout stays idle. Each session is asked once per pass.
//
// What a device gets for each answer:
//
//	storedSessionLive     the message the app's mode says (full or generic)
//	storedSessionIdle     the idle notice (pushIdleNoticePayload): the app's
//	                      name and a fixed sentence, nothing of the
//	                      notification, no link. The idle timeout protects
//	                      content on an unattended device; that a message
//	                      exists is not content, and telling someone who is
//	                      away is what push is for.
//	storedSessionRefused  nothing
type pushSessionCheck struct {
	app  *App
	seen map[string]storedSessionState
}

// pushIdleNoticeMaxIdle is how long after its last activity a session that
// went idle still gets the idle notice. Past it the device gets nothing, so
// a forgotten device is not pinged until the session row expires under a
// long auth.session_duration. (An expired row is refused in any case.)
const pushIdleNoticeMaxIdle = 30 * 24 * time.Hour

// pushIdleNoticeTag is the one system-notification slot every idle notice
// of an app uses on a device: a later one replaces the earlier one, so an
// unattended device shows that there is something new and not how much.
const pushIdleNoticeTag = "new-notification"

func newPushSessionCheck(app *App) *pushSessionCheck {
	return &pushSessionCheck{app: app, seen: map[string]storedSessionState{}}
}

func (c *pushSessionCheck) state(sessionKey string) storedSessionState {
	state, asked := c.seen[sessionKey]
	if !asked {
		state = storedSessionStateOf(c.app, sessionKey, pushIdleNoticeMaxIdle)
		c.seen[sessionKey] = state
	}
	return state
}

// pushIdleNoticePayload is what the service worker receives for a device
// whose session went idle: the app's name and the fixed sentence of generic
// mode, whatever the app's mode is. It carries nothing of the notification:
// no title, body, type, id or link, so the worker opens the app's start
// page, which asks for the sign-in.
func pushIdleNoticePayload(app *App) []byte {
	data, _ := json.Marshal(map[string]string{"title": webPushAppName(app), "body": webPushGenericBody, "tag": pushIdleNoticeTag})
	return data
}

// webPushPayload is the JSON a device's service worker receives. In generic
// mode the title is the app's name and the body a fixed sentence, so what a
// lock screen shows says nothing about the notification; the link stays
// (it is not displayed, and the page it opens asks for the session).
func webPushPayload(app *App, id int64, title, body, kind, link string) []byte {
	if webPushMode(app) == "generic" {
		title, body = webPushAppName(app), webPushGenericBody
	}
	title, body = pushTextLimit(title, 120), pushTextLimit(body, 500)
	for {
		data, _ := json.Marshal(map[string]any{"id": id, "title": title, "body": body, "type": kind, "url": link})
		if len(data) <= webPushMaxPayload || (body == "" && link == "") {
			return data
		}
		// Multi-byte text can pass the rune limits and still be too large.
		if body != "" {
			body = pushTextLimit(body, utf8.RuneCountInString(body)/2)
		} else {
			link = ""
		}
	}
}

// pushTextLimit keeps the first n characters of s.
func pushTextLimit(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// webPushAppName is the name the manifest gives the app.
func webPushAppName(app *App) string {
	if app != nil && app.Design != nil {
		for _, n := range []string{app.Design.PWA["name"], app.Design.SEO["site_name"]} {
			if strings.TrimSpace(n) != "" {
				return strings.TrimSpace(n)
			}
		}
	}
	return "App"
}

// webPushRetryDelays are the waits before a message a push service did not
// take is tried again; after the last one it is dropped. Tests replace them.
var webPushRetryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}

// deliverNotificationPush queues a stored notification for its recipient's
// devices and wakes the sender. Callers invoke it once the row is durable
// (announceNotification). It never fails the caller: the inbox row is the
// record, a push is a hint that it exists.
//
// The queue is the outbox table, one row per device, so a message survives
// a restart and each device is retried on its own. It is not the app's job
// queue: that has one serial worker, and a slow push service would hold up
// the app's hooks and flows behind it.
func deliverNotificationPush(db *sql.DB, notificationID int64) {
	state := webPushStateFor(db)
	if state == nil || notificationID <= 0 {
		return
	}
	// The recipient's devices whose session row stands (webPushLiveDeviceSQL),
	// then each one's session asked whether it would be accepted now.
	rows, err := db.Query(`SELECT p.id, p.session_key FROM _benmore_notifications n
		  JOIN _benmore_push_subscriptions p ON p.user_id = n.user_id
		 WHERE n.id = ? AND `+webPushLiveDeviceSQL, notificationID)
	if err != nil {
		log.Printf("web push: queue notification=%d: %v", notificationID, err)
		return
	}
	type candidate struct {
		id         int64
		sessionKey string
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if rows.Scan(&c.id, &c.sessionKey) == nil {
			candidates = append(candidates, c)
		}
	}
	rows.Close()
	check, now, queued := newPushSessionCheck(state.app.Load()), time.Now().UnixMilli(), int64(0)
	for _, c := range candidates {
		if check.state(c.sessionKey) == storedSessionRefused {
			continue
		}
		res, err := db.Exec(`INSERT OR IGNORE INTO _benmore_push_outbox (notification_id, channel, device_id, created_at)
			SELECT ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM _benmore_push_outbox) < ?`,
			notificationID, pushChannelWeb, c.id, now, webPushMaxPending)
		if err != nil {
			log.Printf("web push: queue notification=%d: %v", notificationID, err)
			return
		}
		n, _ := res.RowsAffected()
		queued += n
	}
	if queued > 0 {
		state.kick(db)
	}
}

// kick starts a drain of the outbox unless one is running; a kick during a
// drain makes it look once more before it ends.
func (s *webPushState) kick(db *sql.DB) {
	if s.closed.Load() {
		return
	}
	// A paused hosted app sends no push (app_pause.go). What is queued
	// waits and is looked at again while anything is; a message older than
	// webPushOutboxMaxAge at resume is given up as always.
	if backgroundWorkPaused(s.app.Load()) {
		s.wakeAfterPause(db)
		return
	}
	if !s.draining.CompareAndSwap(false, true) {
		s.again.Store(true)
		return
	}
	s.running.Add(1)
	go func() {
		defer s.running.Add(-1)
		defer func() {
			if r := recover(); r != nil {
				log.Printf("web push: delivery panic: %v", r)
			}
			s.draining.Store(false)
			if s.again.Swap(false) {
				s.kick(db)
				return
			}
			s.wakeForNextRetry(db)
		}()
		for {
			s.again.Store(false)
			s.drain(db)
			if !s.again.Load() {
				return
			}
		}
	}()
}

// webPushPausedRecheck is how often a paused app's sender looks whether the
// app was resumed, while its outbox holds a message.
var webPushPausedRecheck = 30 * time.Second

// wakeAfterPause sets the timer to try again later when a message is queued.
func (s *webPushState) wakeAfterPause(db *sql.DB) {
	var queued int
	if err := db.QueryRow("SELECT 1 FROM _benmore_push_outbox LIMIT 1").Scan(&queued); err != nil {
		return
	}
	s.timerMu.Lock()
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(webPushPausedRecheck, func() { s.kick(db) })
	s.timerMu.Unlock()
}

// wakeForNextRetry sets the timer for the earliest message still queued.
func (s *webPushState) wakeForNextRetry(db *sql.DB) {
	if s.closed.Load() {
		return
	}
	var next sql.NullInt64
	if err := db.QueryRow("SELECT MIN(MAX(not_before, claimed_until)) FROM _benmore_push_outbox").Scan(&next); err != nil || !next.Valid {
		return
	}
	wait := time.Until(time.UnixMilli(next.Int64)) + 20*time.Millisecond
	if wait < 20*time.Millisecond {
		wait = 20 * time.Millisecond
	}
	s.timerMu.Lock()
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(wait, func() { s.kick(db) })
	s.timerMu.Unlock()
}

// webPushQueued is one outbox row with what it takes to send it.
type webPushQueued struct {
	notificationID, userID  int64
	attempts                int
	device                  webPushDevice
	sessionKey              string // the session the device is bound to
	idleNotice              bool   // that session is idle: send the idle notice, not the notification
	title, body, kind, link sql.NullString
}

// drain sends every message that is due, in batches, until none is left.
func (s *webPushState) drain(db *sql.DB) {
	app := s.app.Load()
	var counts pushCounts
	defer counts.log("web push")
	for !s.closed.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*webPushSendTimeout)
		batch := s.claim(ctx, db)
		if len(batch) == 0 {
			cancel()
			return
		}
		pair, err := s.keyPair(db)
		if err != nil {
			cancel()
			log.Printf("web push: key: %v", err)
			return // the claims lapse and the rows are tried again
		}
		var wg sync.WaitGroup
		for _, m := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Not sent because this pass ran out of time: tried again, and
				// no sign that the device is gone.
				out := pushOutcome{result: webPushFailed, notTheDevice: true}
				select {
				case s.slots <- struct{}{}:
					payload := pushIdleNoticePayload(app)
					if !m.idleNotice {
						payload = webPushPayload(app, m.notificationID, m.title.String, m.body.String, m.kind.String, m.link.String)
					}
					out = sendWebPush(ctx, app, pair, m.device, payload)
					<-s.slots
				case <-ctx.Done():
				}
				// The outcome is recorded whether or not the batch's time is up.
				recordWebPush(db, m, out, &counts)
			}()
		}
		wg.Wait()
		cancel()
	}
}

// pushCounts is what one pass did, for its one log line.
type pushCounts struct{ sent, removed, retried, dropped atomic.Int64 }

func (c *pushCounts) log(name string) {
	if total := c.sent.Load() + c.removed.Load() + c.retried.Load() + c.dropped.Load(); total > 0 {
		log.Printf("%s: sent=%d removed=%d retry=%d dropped=%d", name, c.sent.Load(), c.removed.Load(), c.retried.Load(), c.dropped.Load())
	}
}

// pushOutcome is what one attempt to send one message came to.
type pushOutcome struct {
	result webPushResult
	// retryAfter is the least wait the service asked for before the next
	// attempt (result webPushFailed).
	retryAfter time.Duration
	// notTheDevice marks a failure that is about the app's key, the sending
	// rate or this process: it says nothing about the device and is never
	// counted towards removing it.
	notTheDevice bool
}

// pushNow is the clock failures are counted by; tests move it.
var pushNow = time.Now

// countPushFailure counts one failure of the service for the device row id
// of table, and reports whether the row has reached max.
//
// A failure is counted at most once per pushFailureWindow, however many
// messages and retries fail inside it, and a delivery starts the count
// again (the callers reset failures and failure_counted_at). So max is
// reached only when the service failed for this device on max separate
// days with nothing delivered in between. A push service that is down for
// an hour, or a day, fails every attempt for every device it serves: that
// must never unsubscribe an app's users, and here it counts once.
func countPushFailure(db *sql.DB, table string, id int64, max int) bool {
	now := pushNow().Unix()
	db.Exec("UPDATE "+table+" SET failures = failures + 1, failure_counted_at = ? WHERE id = ? AND failure_counted_at <= ?",
		now, id, now-int64(pushFailureWindow/time.Second))
	var failures int
	if err := db.QueryRow("SELECT failures FROM "+table+" WHERE id = ?", id).Scan(&failures); err != nil {
		return false
	}
	return failures >= max
}

// recordWebPush settles a browser subscription's message. A subscription is
// removed when its push service says it is gone, or when the service kept
// failing for it (countPushFailure). An answer that is about the app's key,
// the message or the sending rate (notTheDevice) says nothing about the
// device and never counts towards removing it.
func recordWebPush(db *sql.DB, m webPushQueued, out pushOutcome, counts *pushCounts) {
	switch out.result {
	case webPushSent:
		counts.sent.Add(1)
		db.Exec("DELETE FROM _benmore_push_outbox WHERE notification_id = ? AND channel = ? AND device_id = ?", m.notificationID, pushChannelWeb, m.device.id)
		db.Exec("UPDATE _benmore_push_subscriptions SET failures = 0, failure_counted_at = 0, last_delivered_at = CURRENT_TIMESTAMP WHERE id = ?", m.device.id)
	case webPushGone:
		counts.removed.Add(1)
		db.Exec("DELETE FROM _benmore_push_subscriptions WHERE id = ?", m.device.id)
		db.Exec("DELETE FROM _benmore_push_outbox WHERE channel = ? AND device_id = ?", pushChannelWeb, m.device.id)
	case pushRejected:
		counts.dropped.Add(1)
		db.Exec("DELETE FROM _benmore_push_outbox WHERE notification_id = ? AND channel = ? AND device_id = ?", m.notificationID, pushChannelWeb, m.device.id)
	default:
		if !out.notTheDevice && countPushFailure(db, webPushSubscriptionsTable, m.device.id, webPushMaxFailures) {
			counts.removed.Add(1)
			db.Exec("DELETE FROM _benmore_push_subscriptions WHERE id = ?", m.device.id)
			db.Exec("DELETE FROM _benmore_push_outbox WHERE channel = ? AND device_id = ?", pushChannelWeb, m.device.id)
			return
		}
		if m.attempts >= len(webPushRetryDelays) {
			counts.dropped.Add(1)
			db.Exec("DELETE FROM _benmore_push_outbox WHERE notification_id = ? AND channel = ? AND device_id = ?", m.notificationID, pushChannelWeb, m.device.id)
			return
		}
		counts.retried.Add(1)
		db.Exec("UPDATE _benmore_push_outbox SET attempts = attempts + 1, not_before = ?, claimed_until = 0 WHERE notification_id = ? AND channel = ? AND device_id = ?",
			time.Now().Add(max(webPushRetryDelays[m.attempts], out.retryAfter)).UnixMilli(), m.notificationID, pushChannelWeb, m.device.id)
	}
}

// pushRetryAfter reads a Retry-After header given in seconds, bounded by
// the time a queued message lives; fallback when there is none.
func pushRetryAfter(resp *http.Response, fallback time.Duration) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && seconds > 0 {
		if seconds > int(webPushOutboxMaxAge/time.Second) {
			return webPushOutboxMaxAge
		}
		return time.Duration(seconds) * time.Second
	}
	return fallback
}

// claim takes up to one batch of due messages for this process. A row whose
// device or notification is gone, or whose session would no longer be
// accepted, is deleted here, as is one
// queued longer than webPushOutboxMaxAge; a row another instance holds
// (cluster mode) is left to it until its claim lapses.
func (s *webPushState) claim(ctx context.Context, db *sql.DB) []webPushQueued {
	now := time.Now().UnixMilli()
	db.ExecContext(ctx, "DELETE FROM _benmore_push_outbox WHERE created_at < ?", now-webPushOutboxMaxAge.Milliseconds())
	db.ExecContext(ctx, `DELETE FROM _benmore_push_outbox WHERE channel = ? AND not_before <= ? AND claimed_until <= ? AND NOT EXISTS (
		SELECT 1 FROM _benmore_push_subscriptions p
		  JOIN _benmore_notifications n ON n.id = _benmore_push_outbox.notification_id AND n.user_id = p.user_id
		 WHERE p.id = _benmore_push_outbox.device_id AND `+webPushLiveDeviceSQL+`)`, pushChannelWeb, now, now)
	rows, err := db.QueryContext(ctx, `SELECT o.notification_id, o.attempts, p.id, p.endpoint, p.p256dh_key, p.auth_secret, p.origin, p.session_key,
			n.user_id, n.title, n.body, n.type, n.link
		  FROM _benmore_push_outbox o
		  JOIN _benmore_push_subscriptions p ON p.id = o.device_id
		  JOIN _benmore_notifications n ON n.id = o.notification_id AND n.user_id = p.user_id
		 WHERE o.channel = ? AND o.not_before <= ? AND o.claimed_until <= ? AND `+webPushLiveDeviceSQL+`
		 ORDER BY o.created_at, o.notification_id LIMIT ?`, pushChannelWeb, now, now, webPushBatch)
	if err != nil {
		return nil
	}
	var due []webPushQueued
	for rows.Next() {
		var m webPushQueued
		if err := rows.Scan(&m.notificationID, &m.attempts, &m.device.id, &m.device.endpoint, &m.device.p256dh, &m.device.secret, &m.device.origin, &m.sessionKey,
			&m.userID, &m.title, &m.body, &m.kind, &m.link); err != nil {
			break
		}
		due = append(due, m)
	}
	rows.Close()
	claimed := due[:0]
	until := now + webPushClaim.Milliseconds()
	check := newPushSessionCheck(s.app.Load())
	for _, m := range due {
		// Asked again now: the session may have been refused or gone idle
		// since the message was queued. A refused one's message is not sent,
		// and not kept for later; an idle one's goes out as the idle notice.
		state := check.state(m.sessionKey)
		if state == storedSessionRefused {
			db.ExecContext(ctx, "DELETE FROM _benmore_push_outbox WHERE notification_id = ? AND channel = ? AND device_id = ?", m.notificationID, pushChannelWeb, m.device.id)
			continue
		}
		m.idleNotice = state == storedSessionIdle
		res, err := db.ExecContext(ctx, "UPDATE _benmore_push_outbox SET claimed_until = ? WHERE notification_id = ? AND channel = ? AND device_id = ? AND claimed_until <= ?",
			until, m.notificationID, pushChannelWeb, m.device.id, now)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 1 {
			claimed = append(claimed, m)
		}
	}
	return claimed
}

type webPushResult int

const (
	webPushSent   webPushResult = iota
	webPushGone                 // the subscription no longer exists at the push service
	webPushFailed               // the push service may take the next one
	// pushRejected: the service will never take this message as it is. The
	// message is given up and the device stays.
	pushRejected
)

// sendWebPush seals payload for one device and POSTs it to its push
// service. Neither the endpoint nor a key is logged: the endpoint URL is
// the address of one browser, and logs are read by more people than rows.
//
// What an answer means (RFC 8030, RFC 8292):
//
//	2xx        taken
//	404, 410   the subscription is gone: the device is removed at once
//	401, 403   the service refuses the app's signature for this subscription
//	           (RFC 8292: the token or its claims are invalid, or the
//	           subscription was made with another key). The device is kept
//	           and the message tried again; it is not a sign the device is
//	           gone. A browser whose subscription was made with an older key
//	           replaces it on its next visit (bm.push), after which the old
//	           endpoint answers 404 or 410.
//	400, 413   the service refuses this message (a header, the encoding, the
//	           size). Sending it again changes nothing: it is given up and
//	           the device kept.
//	429        the app sends too fast: tried again after Retry-After
//	other      the service failed, is unknown or did not answer: tried again
//	           and counted, at most once a day (countPushFailure)
func sendWebPush(ctx context.Context, app *App, pair *webPushKeyPair, device webPushDevice, payload []byte) pushOutcome {
	host := "push service"
	if u, err := url.Parse(device.endpoint); err == nil {
		host = u.Hostname()
	}
	// Checked again here: the allowlist may have changed since the device
	// subscribed, and a host can come to resolve somewhere else.
	if err := webPushEndpointCheck(ctx, app, device.endpoint); err != nil {
		log.Printf("web push: subscription=%d dropped: %v", device.id, err)
		return pushOutcome{result: webPushGone}
	}
	public, secret, err := webPushSubscriptionKeys(device.p256dh, device.secret)
	if err != nil {
		return pushOutcome{result: webPushGone}
	}
	body, err := webPushEncrypt(payload, public, secret)
	if err != nil {
		log.Printf("web push: seal for subscription=%d: %v", device.id, err)
		return pushOutcome{result: webPushFailed, notTheDevice: true}
	}
	authorization, err := pair.vapidAuthorization(device.endpoint, webPushContact(app, device.origin), time.Now())
	if err != nil {
		return pushOutcome{result: webPushGone}
	}
	ctx, cancel := context.WithTimeout(ctx, webPushSendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, device.endpoint, bytes.NewReader(body))
	if err != nil {
		return pushOutcome{result: webPushGone}
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", fmt.Sprint(webPushTTL))
	req.Header.Set("Urgency", "normal")
	resp, err := webPushHTTPClient().Do(req)
	if err != nil {
		log.Printf("web push: %s did not answer for subscription=%d", host, device.id)
		return pushOutcome{result: webPushFailed}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch status := resp.StatusCode; {
	case status >= 200 && status < 300:
		return pushOutcome{result: webPushSent}
	case status == http.StatusNotFound, status == http.StatusGone:
		return pushOutcome{result: webPushGone}
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		log.Printf("web push: %s refused the app's signature (%d) for subscription=%d: the subscription was made with another key, or this server's clock is off; the device is kept", host, status, device.id)
		return pushOutcome{result: webPushFailed, notTheDevice: true}
	case status == http.StatusBadRequest, status == http.StatusRequestEntityTooLarge:
		log.Printf("web push: %s refused a message (%d) for subscription=%d; the device is kept", host, status, device.id)
		return pushOutcome{result: pushRejected}
	case status == http.StatusTooManyRequests:
		log.Printf("web push: %s limits this app's sending rate (429)", host)
		return pushOutcome{result: webPushFailed, notTheDevice: true, retryAfter: pushRetryAfter(resp, 0)}
	default:
		log.Printf("web push: %s answered %d for subscription=%d", host, status, device.id)
		return pushOutcome{result: webPushFailed}
	}
}

// pushWorkerPath serves the service worker's push handlers on their own, for
// an app that ships its own worker (pwa.service_worker) to importScripts.
const pushWorkerPath = "/_internal/push-sw.js"

// pushWorkerJS shows a received message and opens its link when clicked.
// The link is opened only inside the app's own origin, whatever the message
// says.
const pushWorkerJS = `
// Web push (push: in app.yaml)
self.addEventListener('push', function(e) {
  var d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) {}
  var options = { body: d.body || '', icon: __ICON__, data: { url: d.url || '/' } };
  if (d.id) options.tag = 'notification-' + d.id;
  else if (d.tag) options.tag = String(d.tag);
  e.waitUntil(self.registration.showNotification(d.title || __NAME__, options));
});

self.addEventListener('notificationclick', function(e) {
  e.notification.close();
  var target = self.location.origin + '/';
  try {
    var u = new URL((e.notification.data && e.notification.data.url) || '/', self.location.origin);
    if (u.origin === self.location.origin) target = u.href;
  } catch (err) {}
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function(list) {
    for (var i = 0; i < list.length; i++) {
      var c = list[i];
      if (!('focus' in c)) continue;
      if (c.url === target || !('navigate' in c)) return c.focus();
      return c.navigate(target).then(function(w) { return (w || c).focus(); }, function() { return self.clients.openWindow(target); });
    }
    return self.clients.openWindow(target);
  }));
});
`

// pushWorkerSource is pushWorkerJS for app: its manifest icon and name.
func pushWorkerSource(app *App) string {
	icon, _ := json.Marshal(versionedStaticURL(app, manifestIconFor(app)))
	name, _ := json.Marshal(webPushAppName(app))
	return strings.NewReplacer("__ICON__", string(icon), "__NAME__", string(name)).Replace(pushWorkerJS)
}

// waitWebPushDeliveries blocks until the deliveries started for db have
// finished (tests).
func waitWebPushDeliveries(db *sql.DB) {
	if got, ok := webPushApps.Load(db); ok {
		for state := got.(*webPushState); state.running.Load() > 0; {
			time.Sleep(time.Millisecond)
		}
	}
}
