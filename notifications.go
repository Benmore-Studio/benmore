//go:build !cli

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Notification center for the Benmore framework.
// Table: _benmore_notifications
// API: GET /api/_notifications, PATCH /api/_notifications/{id}/read,
//      DELETE /api/_notifications/{id}, POST /api/_notifications/read-all
// Hook integration: notify: field in hooks.yaml
// SSE: broadcasts to target user on new notification
// Template: {{notification_count}} available in all pages

const notificationsTable = "_benmore_notifications"
const maxNotificationsPerUser = 1000

// EnsureNotificationsTable creates the notifications table if it doesn't exist.
func EnsureNotificationsTable(db *sql.DB) {
	if err := EnsureNotificationsTableChecked(db); err != nil {
		log.Printf("notifications: initialize table: %v", err)
	}
}

// EnsureNotificationsTableChecked creates the notifications table and index,
// returning DDL errors to startup and reload callers that must fail closed.
func EnsureNotificationsTableChecked(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("notifications database unavailable")
	}
	return ensureNotificationsTableWith(db)
}

// ensureNotificationsTableWith is EnsureNotificationsTableChecked on db or in
// a transaction (the dry run of a start).
func ensureNotificationsTableWith(db sqlExecutor) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		title TEXT NOT NULL,
		body TEXT DEFAULT '',
		type TEXT DEFAULT 'info',
		read INTEGER DEFAULT 0,
		link TEXT DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		sender_id INTEGER
	)`); err != nil {
		return fmt.Errorf("create notifications table: %w", err)
	}
	// A table made before sender_id existed gets the column here.
	if _, err := db.Exec("ALTER TABLE _benmore_notifications ADD COLUMN sender_id INTEGER"); err != nil && !isBenignMigrationError(err) {
		return fmt.Errorf("add the notifications sender column: %w", err)
	}
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_notifications_user ON _benmore_notifications(user_id, read, created_at DESC)"); err != nil {
		return fmt.Errorf("create notifications index: %w", err)
	}
	return nil
}

// errNotificationRecipientMissing is CreateNotification's answer when no
// account has the target user id: nothing is stored.
var errNotificationRecipientMissing = errors.New("no account has this user id")

// CreateNotification inserts a notification for a user and broadcasts via SSE.
// notifType: "info", "success", "warning", "error"
func CreateNotification(db *sql.DB, userID int64, title, body, notifType, link string) (int64, error) {
	return createNotification(db, userID, 0, title, body, notifType, link)
}

// createNotification is CreateNotification with the account the notification
// is from (0 = none).
func createNotification(db *sql.DB, userID, senderID int64, title, body, notifType, link string) (int64, error) {
	id, notifType, err := insertNotification(context.Background(), db, userID, senderID, title, body, notifType, link)
	if err != nil {
		return 0, err
	}
	announceNotification(db, id, userID, notifType, title)
	return id, nil
}

// validNotificationType reports one of the four stored notification types.
func validNotificationType(notifType string) bool {
	switch notifType {
	case "info", "success", "warning", "error":
		return true
	}
	return false
}

// notificationExec is the app pool or a flow's transaction.
type notificationExec interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// insertNotification stores one notification through exec and applies the
// per-user retention. It returns the stored type (anything but the four
// types is stored as info). A hook `notify:` (CreateNotification) and a flow
// `run: notify` (execStepNotify) both store through it; the caller announces
// the row with announceNotification once it is durable. senderID is stored
// only when an account has it: 0 and an id with no account store NULL.
func insertNotification(ctx context.Context, exec notificationExec, userID, senderID int64, title, body, notifType, link string) (int64, string, error) {
	if !validNotificationType(notifType) {
		notifType = "info"
	}

	// The link is a URL slot clients put in an href. A hook fills it from
	// row values, so a script-capable scheme (javascript:, data:text/html)
	// is never stored: the notification is kept, without its link.
	if dangerousURL(link) {
		log.Printf("notification link dropped: script-capable scheme (user=%d)", userID)
		link = ""
	}

	// Only for an account that exists. A hook's notify: takes its user id
	// from row data, and a row can name no account (assignee_id 999): an
	// orphan stored under that id would be read by whichever account is
	// given the id later. One statement, so a concurrent account delete
	// cannot slip between the check and the insert.
	result, err := exec.ExecContext(ctx,
		`INSERT INTO _benmore_notifications (user_id, title, body, type, link, sender_id)
		 SELECT ?, ?, ?, ?, ?, (SELECT id FROM _benmore_users WHERE id = ?) WHERE EXISTS (SELECT 1 FROM _benmore_users WHERE id = ?)`,
		userID, title, body, notifType, link, senderID, userID,
	)
	if err != nil {
		return 0, notifType, fmt.Errorf("create notification: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return 0, notifType, fmt.Errorf("create notification: %w", err)
	} else if n == 0 {
		return 0, notifType, errNotificationRecipientMissing
	}

	id, _ := result.LastInsertId()

	// Auto-cleanup: keep only the most recent maxNotificationsPerUser per user
	exec.ExecContext(ctx,
		`DELETE FROM _benmore_notifications WHERE user_id = ? AND id NOT IN (
			SELECT id FROM _benmore_notifications WHERE user_id = ?
			ORDER BY created_at DESC, id DESC LIMIT ?
		)`,
		userID, userID, maxNotificationsPerUser,
	)
	return id, notifType, nil
}

// announceNotification sends the recipient's live streams the insert event
// for _benmore_notifications. Only the recipient hears it
// (realtimePrincipal.canRead), whoever caused it. It takes the path table
// events take (BroadcastScopedDirect): in cluster mode the event is published
// for every instance's poller, since the recipient's stream may be connected
// to another instance than the one that stored the row. With web push on
// (push: in app.yaml) the row is also sent to the recipient's subscribed devices
// (deliverNotificationPush, webpush.go).
func announceNotification(db *sql.DB, id, userID int64, notifType, title string) {
	BroadcastScopedDirect(&App{DB: db}, notificationsTable, "insert", "", userID)
	deliverNotificationPush(db, id)

	log.Printf("NOTIFICATION [%s] user=%d title=%q", notifType, userID, truncateNotif(title, 60))
}

// GetUnreadNotificationCount returns the number of unread notifications for a user.
func GetUnreadNotificationCount(db *sql.DB, userID int64) (int64, error) {
	var count int64
	err := db.QueryRow("SELECT COUNT(*) FROM _benmore_notifications WHERE user_id = ? AND read = 0", userID).Scan(&count)
	return count, err
}

// RegisterNotificationRoutes sets up notification API endpoints.
// All endpoints require authentication. Mutations require CSRF (Bearer bypass).
func RegisterNotificationRoutes(mux appRouteRegistrar, app *App) {
	EnsureNotificationsTable(app.DB)

	registerNotificationRoutes(mux, app)
}

func registerNotificationRoutes(mux appRouteRegistrar, app *App) {
	// Rate limiter for read-all (prevent abuse)
	stop := app.Stop
	readAllLimiter := sync.OnceValue(func() *RateLimiter { return NewRateLimiterStoppable(10, time.Minute, stop) })

	// GET /api/_notifications - list own notifications, paginated, unread first
	mux.HandleFunc("GET /api/_notifications", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !requireNotificationScope(w, session, "read") {
			return
		}

		// page/per_page, or limit/offset as bm.notifications.list sends;
		// unread=1 lists unread notifications only.
		q := r.URL.Query()
		page := 1
		perPage := 20
		if p := q.Get("page"); p != "" {
			if n, err := strconv.Atoi(p); err == nil && n > 0 {
				page = n
			}
		}
		for _, key := range []string{"per_page", "limit"} {
			if n, err := strconv.Atoi(q.Get(key)); err == nil && n > 0 {
				perPage = min(n, 100)
			}
		}
		var offset int
		if page-1 > math.MaxInt/perPage {
			offset = math.MaxInt
		} else {
			offset = (page - 1) * perPage
		}
		if n, err := strconv.Atoi(q.Get("offset")); err == nil && n >= 0 {
			offset = n
		}
		filter := ""
		args := []any{session.UserID}
		order := "read ASC, created_at DESC, id DESC"
		if v := q.Get("unread"); v == "1" || v == "true" {
			filter = " AND read = 0"
		}
		// A stable ID cursor lets a live inbox drain a burst without offset
		// skips when another tab marks rows read or new notifications arrive.
		if q.Has("after_id") {
			afterID, err := strconv.ParseInt(q.Get("after_id"), 10, 64)
			if err != nil || afterID < 0 {
				httpJSON(w, http.StatusBadRequest, map[string]any{"error": "after_id must be a non-negative integer"})
				return
			}
			filter += " AND id > ?"
			args = append(args, afterID)
			order = "id ASC"
		}

		rows, err := queryMetadataRows(app.DB,
			`SELECT id, user_id, title, body, type, read, link, sender_id, created_at
			 FROM _benmore_notifications
			 WHERE user_id = ?`+filter+`
			 ORDER BY `+order+`
			 LIMIT ? OFFSET ?`,
			append(append([]any{}, args...), perPage, offset)...,
		)
		if err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "query failed")
			return
		}
		if rows == nil {
			rows = []map[string]any{}
		}

		var total int64
		if err := app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_notifications WHERE user_id = ?"+filter, args...).Scan(&total); err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "query failed")
			return
		}
		var latestID int64
		if err := app.DB.QueryRow("SELECT COALESCE(MAX(id), 0) FROM _benmore_notifications WHERE user_id = ?", session.UserID).Scan(&latestID); err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "query failed")
			return
		}

		unread, err := GetUnreadNotificationCount(app.DB, session.UserID)
		if err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "query failed")
			return
		}

		httpJSON(w, http.StatusOK, map[string]any{
			"notifications": rows,
			"total":         total,
			"unread":        unread,
			"page":          page,
			"per_page":      perPage,
			"latest_id":     latestID,
		})
	})

	// GET /api/_notifications/count - quick unread count (for polling/badges)
	mux.HandleFunc("GET /api/_notifications/count", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !requireNotificationScope(w, session, "read") {
			return
		}
		unread, err := GetUnreadNotificationCount(app.DB, session.UserID)
		if err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "query failed")
			return
		}
		httpJSON(w, http.StatusOK, map[string]any{"unread": unread})
	})

	// PATCH /api/_notifications/{id}/read - mark as read (own only)
	mux.HandleFunc("PATCH /api/_notifications/{id}/read", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}

		// CSRF check (skip for Bearer)
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}
		if !requireNotificationScope(w, session, "write") {
			return
		}

		id := r.PathValue("id")
		result, err := app.DB.Exec(
			"UPDATE _benmore_notifications SET read = 1 WHERE id = ? AND user_id = ?",
			id, session.UserID,
		)
		if err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "update failed")
			return
		}
		affected, _ := result.RowsAffected()
		if affected == 0 {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "notification not found"})
			return
		}

		httpJSON(w, http.StatusOK, map[string]any{"status": "read"})
	})

	// DELETE /api/_notifications/{id} - dismiss (own only, admin can delete any)
	mux.HandleFunc("DELETE /api/_notifications/{id}", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}

		// CSRF check (skip for Bearer)
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}
		if !requireNotificationScope(w, session, "write") {
			return
		}

		id := r.PathValue("id")
		var query string
		var args []any
		if session.IsAdminConsole() {
			// Admin can delete any notification - an admin-management
			// action, so it needs the admin console, not a scoped token
			// an admin minted for an integration.
			query = "DELETE FROM _benmore_notifications WHERE id = ?"
			args = []any{id}
		} else {
			// Regular users can only delete own
			query = "DELETE FROM _benmore_notifications WHERE id = ? AND user_id = ?"
			args = []any{id, session.UserID}
		}

		result, err := app.DB.Exec(query, args...)
		if err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "delete failed")
			return
		}
		affected, _ := result.RowsAffected()
		if affected == 0 {
			httpJSON(w, http.StatusNotFound, map[string]any{"error": "notification not found"})
			return
		}

		httpJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})

	// POST /api/_notifications/read-all - mark all as read
	mux.HandleFunc("POST /api/_notifications/read-all", func(w http.ResponseWriter, r *http.Request) {
		session := getSession(app, r)
		if session == nil {
			httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}

		// CSRF check (skip for Bearer)
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "invalid CSRF token")
			return
		}
		if !requireNotificationScope(w, session, "write") {
			return
		}

		// Rate limit read-all to prevent abuse
		key := fmt.Sprintf("user:%d", session.UserID)
		if !readAllLimiter().Allow(key) {
			httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
			return
		}

		result, err := app.DB.Exec(
			"UPDATE _benmore_notifications SET read = 1 WHERE user_id = ? AND read = 0",
			session.UserID,
		)
		if err != nil {
			serverErrorJSON(w, r, app, "_notifications", err, "update failed")
			return
		}
		affected, _ := result.RowsAffected()

		httpJSON(w, http.StatusOK, map[string]any{"status": "done", "updated": affected})
	})

	routeInfof(mux, "  notifications: /api/_notifications (auth required)")
}

// notificationScopeResource is the scope resource a delegated credential
// must carry to reach /api/_notifications (e.g. `_notifications:read`).
const notificationScopeResource = "_notifications"

// notificationScopeError applies checkScope's narrowing to every personal
// inbox surface, including badges and live hints. It checks the CREDENTIAL's
// own scopes, not the
// role-derived Scopes: a role's scope list names app tables and never
// listed notifications, so gating on it would cut every member of a
// roles: app off their own inbox. A scoped API token or Bearer session
// (say notes:read) is delegated access and must not read or dismiss the
// owner's notifications unless it was minted for them.
func notificationScopeError(session *Session, action string) error {
	if session == nil {
		return errors.New("authentication required")
	}
	cred := session.CredentialScopes
	return checkScope(&Session{Scopes: cred, CredentialScopes: cred}, notificationScopeResource, action)
}

func requireNotificationScope(w http.ResponseWriter, session *Session, action string) bool {
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return false
	}
	if err := notificationScopeError(session, action); err != nil {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return false
	}
	return true
}

// InjectNotificationCount adds notification_count to the render context.
// Called from servePage for authenticated users.
func InjectNotificationCount(ctx *RenderContext) {
	if ctx.App == nil || ctx.App.DB == nil || notificationScopeError(ctx.User, "read") != nil {
		return
	}
	count, err := GetUnreadNotificationCount(ctx.App.DB, ctx.User.UserID)
	if err != nil {
		log.Printf("notifications: count the unread ones of an account: %v", err) // the page still renders
	}
	ctx.Data["notification_count"] = count
}

// NotifyHook holds configuration for a notification hook action.
type NotifyHook struct {
	UserID string // template: "{{user_id}}" or "{{assigned_to}}"
	Title  string // template: "New deal: {{name}}"
	Body   string // template: "Deal {{name}} was created"
	Type   string // info, success, warning, error
	Link   string // template: "/deals/{{id}}"
	Sender string // template: "{{created_by}}"; the account it is from, optional
}

// executeNotifyHook creates a notification from a hook definition + row data.
func executeNotifyHook(db *sql.DB, notify *NotifyHook, row map[string]any, appDir string) error {
	if notify == nil {
		return nil
	}

	// Resolve target user ID from row data
	userIDStr := interpolateRow(notify.UserID, row, appDir)
	userID, err := strconv.ParseInt(userIDStr, 10, 64)
	if err != nil || userID <= 0 {
		log.Printf("HOOK ERROR [notify] invalid user_id: %q (resolved from %q)", userIDStr, notify.UserID)
		return errors.New("hook notify has an invalid user_id")
	}

	title := interpolateRow(notify.Title, row, appDir)
	body := interpolateRow(notify.Body, row, appDir)
	notifType := notify.Type
	if notifType == "" {
		notifType = "info"
	}
	link := interpolateRow(notify.Link, row, appDir)

	// An empty or unusable sender leaves the notification without one: who it
	// is from is a detail, and its recipient still has to hear it.
	senderID, _ := strconv.ParseInt(strings.TrimSpace(interpolateRow(notify.Sender, row, appDir)), 10, 64)

	if _, err := createNotification(db, userID, senderID, title, body, notifType, link); err != nil {
		if errors.Is(err, errNotificationRecipientMissing) {
			// Skipped like an sms hook with no recipient: logged once, and
			// the hook job keeps the reason (executeHookJob).
			log.Printf("HOOK [notify] skipped: no account has user_id %d (resolved from %q)", userID, notify.UserID)
			return fmt.Errorf("hook notify skipped: no account has user_id %d", userID)
		}
		log.Printf("HOOK ERROR [notify] user=%d title=%q: %s", userID, title, err)
		return errors.New("hook notification was not created")
	}
	return nil
}

// marshalNotifyHook serializes a NotifyHook for job payload.
func marshalNotifyHook(notify *NotifyHook) map[string]any {
	if notify == nil {
		return nil
	}
	return map[string]any{
		"user_id": notify.UserID,
		"title":   notify.Title,
		"body":    notify.Body,
		"type":    notify.Type,
		"link":    notify.Link,
		"sender":  notify.Sender,
	}
}

// unmarshalNotifyHook deserializes a NotifyHook from job payload.
func unmarshalNotifyHook(data map[string]any) *NotifyHook {
	if data == nil {
		return nil
	}
	return &NotifyHook{
		UserID: valueText(data["user_id"]),
		Title:  valueText(data["title"]),
		Body:   valueText(data["body"]),
		Type:   valueText(data["type"]),
		Link:   valueText(data["link"]),
		Sender: valueText(data["sender"]),
	}
}

func truncateNotif(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
