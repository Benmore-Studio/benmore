//go:build !cli

package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// formatColName converts a column name to a human-readable label.
func formatColName(name string) string {
	name = strings.ReplaceAll(name, "_", " ")
	if len(name) > 0 {
		return strings.ToUpper(name[:1]) + name[1:]
	}
	return name
}

// RegisterAdminRoutes sets up the auto-generated admin panel at /_admin/*.
func RegisterAdminRoutes(mux appRouteRegistrar, app *App) {
	// Admin requires auth + admin role
	adminAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			session := getSession(app, r)
			if session == nil {
				http.Redirect(w, r, app.Paths.Login+"?redirect="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
				return
			}
			// The canonical gate for admin-only management surfaces: an admin
			// by the primary role column OR a global grant in
			// _benmore_user_roles, on a credential that is not delegated -
			// a scoped token never opens the panel, whoever minted it.
			if !session.IsAdminConsole() {
				http.Error(w, "Forbidden - admin access required", http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}

	// Admin dashboard
	mux.HandleFunc("GET /_admin", adminAuth(func(w http.ResponseWriter, r *http.Request) {
		serveAdminDashboard(w, r, app)
	}))

	// Feedback admin page
	if app.FeatureEnabled("testing") {
		mux.HandleFunc("GET /_admin/feedback", adminAuth(func(w http.ResponseWriter, r *http.Request) {
			// The page lists _benmore_feedback: hidden in admin.yaml, it
			// answers like the table's own pages.
			if app.adminConfig().IsTableHidden(adminFeedbackTable) {
				notFoundHandler(app, app.DevMode)(w, r)
				return
			}
			ServeFeedbackAdmin(w, r, app)
		}))
	}

	// Admin tools page (flow triggers)
	mux.HandleFunc("GET /_admin/tools", adminAuth(func(w http.ResponseWriter, r *http.Request) {
		serveAdminTools(w, r, app)
	}))

	// Admin tools flow proxy - executes flow and redirects back to tools with result
	mux.HandleFunc("POST /_admin/tools/run", adminAuth(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !validateCSRF(r) {
			http.Redirect(w, r, "/_admin/tools?error=Invalid+CSRF+token", http.StatusSeeOther)
			return
		}
		flowPath := r.FormValue("_flow_path")
		if flowPath == "" {
			http.Redirect(w, r, "/_admin/tools?error=No+flow+specified", http.StatusSeeOther)
			return
		}
		// Validate the flow path exists, is one the Tools page lists for
		// this caller (adminToolsFlow), and has no path params
		session := getSession(app, r)
		var targetFlow *Flow
		for i := range app.Flows {
			f := &app.Flows[i]
			if f.Trigger.Path == flowPath && adminToolsFlow(f, session) && !strings.Contains(f.Trigger.Path, ":") {
				targetFlow = f
				break
			}
		}
		if targetFlow == nil {
			http.Redirect(w, r, "/_admin/tools?error=Flow+not+found+or+not+admin", http.StatusSeeOther)
			return
		}
		// Execute the flow by forwarding the request internally
		ctx := &FlowContext{
			App:     app,
			Writer:  nil, // suppress redirects/responses
			Request: r,
			Data:    make(map[string]any),
			Params:  make(map[string]string),
			// The form is request input, as on the flow's HTTP route:
			// sql_dynamic refuses it and identity/reserved keys are dropped.
			RequestKeys: make(map[string]bool),
			Writes:      newFlowWriteLog(),
			runLog:      &flowRunLog{flow: targetFlow.Name},
		}
		// Populate context with form values
		for k, v := range r.Form {
			if k != "_csrf" && k != "_flow_path" && len(v) > 0 {
				ctx.Data[k] = v[0]
				ctx.Params[k] = v[0]
				ctx.RequestKeys[k] = true
			}
		}
		stripRequestIdentityKeys(ctx)
		inputValues := make(map[string]any, len(targetFlow.Trigger.Inputs))
		for name := range targetFlow.Trigger.Inputs {
			if value, present := ctx.Data[name]; present {
				inputValues[name] = value
			}
		}
		bindFlowInputDefaults(ctx, targetFlow.Trigger.Inputs, inputValues)
		shadowStepNamedRequestKeys(ctx, targetFlow.Steps)
		// Inject full session context matching flows.go so admin tools using
		// :user_id, ${{ user.email }}, ctx.Session (read audit, broadcast,
		// session revocation, CRUD steps), or inputs: work identically to
		// direct HTTP calls.
		if session != nil {
			for key := range ctx.Data {
				if strings.HasPrefix(key, "user.") {
					delete(ctx.Data, key)
					delete(ctx.Params, key)
					delete(ctx.RequestKeys, key)
					delete(ctx.NullParams, key)
				}
			}
			ctx.Session = session
			ctx.Data["user_id"] = session.UserID
			ctx.Data["user_email"] = session.Email
			ctx.Data["user_role"] = session.Role
			if userRow := LoadUserFields(app.DB, session.UserID); userRow != nil {
				ctx.Data["user"] = userRow
			} else {
				ctx.Data["user"] = map[string]any{
					"id":    session.UserID,
					"email": session.Email,
					"role":  session.Role,
				}
			}
			for _, key := range flowIdentityKeys {
				delete(ctx.Params, key)
				delete(ctx.NullParams, key)
				delete(ctx.RequestKeys, key)
			}
			delete(ctx.Data, "user_group_id")
			if gid := session.EffectiveGroupID(); gid != "" {
				ctx.Data["user_group_id"] = gid
				ctx.Params["user_group_id"] = gid
			}
			ctx.Params["user_id"] = fmt.Sprint(session.UserID)
			ctx.Params["user_email"] = session.Email
			ctx.Params["user_role"] = session.Role
			ctx.Data["_group_id"] = ""
			ctx.Data["_group_key"] = ""
			ctx.Params["_group_id"] = ""
			ctx.Params["_group_key"] = ""
			if group := app.groupConfig(); group != nil && group.Key != "" && session.EffectiveHasGroup() && !session.IsAdminBypass() {
				gid := session.EffectiveGroupID()
				ctx.Params["_group_id"] = gid
				ctx.Data["_group_id"] = gid
				ctx.Data["_group_key"] = group.Key
				ctx.Params["_group_key"] = group.Key
			}
		}
		markFlowUserProfileInput(ctx)
		if err := validateFlowInputValues(targetFlow.Trigger.Inputs, inputValues); err != nil {
			http.Redirect(w, r, "/_admin/tools?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
		// The form arrived after adminAuth's check.
		if refuseLapsedAdmin(w, r, app, app.DB, session) {
			return
		}
		// Execute steps
		if targetFlow.Transaction {
			tx, err := app.DB.Begin()
			if err != nil {
				ctx.Error = err
			} else {
				ctx.Tx = tx
				// See flows.go: a panic in executeSteps would otherwise leak this
				// write-tx (recoverMiddleware swallows it), holding the WAL write
				// lock until restart. txCommitGuard finalizes it exactly once.
				guard := &txCommitGuard{tx: tx}
				defer guard.rollbackUnlessHandled()
				executeSteps(ctx, targetFlow.Steps)
				sealFlowTxReadAudit(ctx)
				committed := false
				if ctx.Error != nil {
					tx.Rollback()
				} else if err := tx.Commit(); err != nil {
					ctx.Error = err
				} else {
					committed = true
				}
				guard.MarkHandled()
				announceFlowWrites(ctx, committed)
			}
		} else {
			executeSteps(ctx, targetFlow.Steps)
			announceFlowWrites(ctx, false)
		}
		if ctx.Error != nil {
			// Redacted like the flow's own failure text: the redirect URL is
			// kept in browser history and access logs.
			http.Redirect(w, r, "/_admin/tools?error="+url.QueryEscape(serverErrorText(flowFailureText(ctx, ctx.Error))), http.StatusSeeOther)
		} else {
			http.Redirect(w, r, "/_admin/tools?msg="+url.QueryEscape(targetFlow.Name+" executed successfully"), http.StatusSeeOther)
		}
	}))

	// Admin table list
	mux.HandleFunc("GET /_admin/", adminAuth(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/_admin/")
		parts := strings.SplitN(path, "/", 2)
		table := parts[0]

		if table == "" {
			serveAdminDashboard(w, r, app)
			return
		}

		// Check if it's a specific record: /_admin/contacts/5
		if len(parts) == 2 && parts[1] != "" {
			serveAdminDetail(w, r, app, table, parts[1])
			return
		}

		serveAdminTable(w, r, app, table)
	}))

	// Admin API for inline editing
	mux.HandleFunc("POST /_admin/api/", adminAuth(func(w http.ResponseWriter, r *http.Request) {
		if !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "Invalid CSRF token")
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/_admin/api/")
		parts := strings.SplitN(path, "/", 2)
		if len(parts) < 2 {
			httpError(w, "Bad request", http.StatusBadRequest)
			return
		}
		table := parts[0]
		action := parts[1]
		// The table comes from the URL and goes to the CRUD handlers, which
		// are otherwise reached only through routes registered per table:
		// same name check as the admin pages (serveAdminTable).
		if !isValidColumnName(table) {
			notFoundHandler(app, app.DevMode)(w, r)
			return
		}
		// A table admin.yaml hides is not written, and framework tables other
		// than _benmore_users and version history are shown, never written
		// (admin_read_only.go).
		if adminRefuseTableWrite(w, r, app, table) {
			return
		}

		// The handlers apply admin.yaml's read-only columns to a panel write
		// (adminRefusedReadOnlyColumn).
		r = adminPanelWrite(r)
		switch {
		case action == "create":
			handleCreate(w, r, app, table)
		case strings.HasPrefix(action, "delete/"):
			id := strings.TrimPrefix(action, "delete/")
			r.URL.Path = fmt.Sprintf("/api/%s/%s", table, id)
			handleDelete(w, r, app, table)
		case strings.HasPrefix(action, "update/"):
			id := strings.TrimPrefix(action, "update/")
			r.URL.Path = fmt.Sprintf("/api/%s/%s", table, id)
			handleUpdate(w, r, app, table)
		default:
			httpError(w, "Unknown action", http.StatusNotFound)
		}
	}))

	// Set user role
	mux.HandleFunc("POST /_admin/set-role", adminAuth(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !validateCSRF(r) {
			writeCSRFRefused(w, "Invalid CSRF token")
			return
		}
		// The role is a column of the users table: hidden or read-only in
		// admin.yaml, the table has no panel write, this one included.
		if adminRefuseTableWrite(w, r, app, adminUsersTable) {
			return
		}
		userID := strings.TrimSpace(r.FormValue("user_id"))
		role := r.FormValue("role")
		uid, err := strconv.ParseInt(userID, 10, 64)
		if err != nil || uid <= 0 {
			httpError(w, "Invalid user_id", http.StatusBadRequest)
			return
		}
		session := getSession(app, r)
		newRole := strings.TrimSpace(strings.ToLower(role))
		if newRole == "" {
			httpError(w, "role cannot be empty", http.StatusBadRequest)
			return
		}
		// The primary role is GLOBAL, so it follows the grant API's rule:
		// user, admin, or a role app.yaml roles: declares - never a typo or a
		// tenant role name that would pass role: gates in every tenant.
		if err := undeclaredRoleError(app, newRole); err != nil {
			httpError(w, err.Error(), http.StatusBadRequest)
			return
		}
		// The last-admin guard (last_admin_guard.go), in the transaction that
		// writes the role: demoting the app's last usable durable admin -
		// the caller or anyone else - is refused. A time-bounded admin grant
		// elsewhere does not count, nor does a deactivated admin.
		tx, err := app.DB.BeginTx(r.Context(), nil)
		if err != nil {
			serverError(w, r, app, "set role", err, "Role change failed")
			return
		}
		defer tx.Rollback()
		if refuseLapsedAdmin(w, r, app, tx, session) {
			return
		}
		var stored sql.NullString
		if err := tx.QueryRow("SELECT role FROM _benmore_users WHERE id = ?", uid).Scan(&stored); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				httpError(w, "User not found", http.StatusNotFound)
				return
			}
			serverError(w, r, app, "set role", err, "Role change failed")
			return
		}
		oldRole := stored.String
		if oldRole == "" {
			oldRole = "user"
		}
		if oldRole == "admin" && newRole != "admin" {
			if err := refuseLastDurableAdmin(app, tx, uid, dropsPrimaryAdmin); err != nil {
				if errors.Is(err, errLastDurableAdmin) {
					httpError(w, lastAdminRefusal, http.StatusBadRequest)
				} else {
					serverError(w, r, app, "set role", err, "Role change failed")
				}
				return
			}
			if refused, err := refuseDemotingAnotherAdmin(tx, session, uid, dropsPrimaryAdmin); err != nil {
				serverError(w, r, app, "set role", err, "Role change failed")
				return
			} else if refused {
				httpJSON(w, http.StatusForbidden, withRefusalDocs(map[string]any{
					"error": adminDemotionProtectedCode, "message": adminDemotionRefusal,
				}, adminDemotionProtectedCode))
				return
			}
		}
		if err := SetUserRole(tx, uid, newRole); err != nil {
			serverError(w, r, app, "set role", err, "Role change failed")
			return
		}
		// A primary-role change is a grant like any other: its audit row is
		// written with it, and a row that cannot be written refuses it.
		err = auditAccountEvent(tx, app, accountAuditRoleChanged, strconv.FormatInt(uid, 10), session,
			map[string]any{"role": oldRole}, map[string]any{"role": newRole})
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			serverError(w, r, app, "set role", err, "Role change failed")
			return
		}
		announceSessionState(app, uid)
		if isHTMX(r) {
			w.Header().Set("HX-Refresh", "true")
			return
		}
		http.Redirect(w, r, "/_admin/_benmore_users", http.StatusSeeOther)
	}))

	routeInfof(mux, "  admin: /_admin (requires admin role; legacy /admin redirects unless user page exists)")
}

// adminShell wraps admin content in a self-contained admin layout with sidebar.
func adminShell(r *http.Request, content, title, activeTable string, app *App, session *Session) string {
	tables, _ := GetTableNames(app.DB)
	// A table admin.yaml hides is read by no part of the panel: every read
	// below asks this one predicate first (as do the dashboard, the record
	// page's related lists and the write routes).
	hidden := app.adminConfig()

	// Header stats, each from a framework table that may be hidden.
	var headerStats strings.Builder
	if !hidden.IsTableHidden(adminUsersTable) {
		var userCount int64
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_users").Scan(&userCount)
		fmt.Fprintf(&headerStats, `<span style="font-size:11px;color:hsl(var(--muted-foreground));">%d users</span>`, userCount)
	}
	if !hidden.IsTableHidden(adminSessionsTable) {
		var sessionCount int64
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_sessions WHERE datetime(expires_at) > datetime('now')").Scan(&sessionCount)
		fmt.Fprintf(&headerStats, `<span style="font-size:11px;color:hsl(var(--muted-foreground));">%d sessions</span>`, sessionCount)
	}

	var sb strings.Builder

	// --- Sidebar nav ---
	sb.WriteString(`<div style="display:flex;height:100vh;overflow:hidden;font-family:system-ui,-apple-system,sans-serif;">`)

	// Sidebar
	sb.WriteString(`<aside style="width:240px;flex-shrink:0;background:hsl(var(--card));border-right:1px solid hsl(var(--border));display:flex;flex-direction:column;overflow:hidden;">`)

	// Brand header: app name + Admin
	appName := "Admin"
	if app.Design != nil {
		if sn, ok := app.Design.SEO["site_name"]; ok && sn != "" {
			appName = sn
		}
	}
	sb.WriteString(fmt.Sprintf(`<div style="height:56px;display:flex;align-items:center;padding:0 20px;border-bottom:1px solid hsl(var(--border));">
		<a href="/_admin" style="text-decoration:none;">
			<div style="font-size:15px;font-weight:700;color:#111;">%s</div>
			<div style="font-size:11px;color:#888;margin-top:1px;">Admin</div>
		</a>
	</div>`, html.EscapeString(appName)))

	// Dashboard link
	dashActive := ""
	if activeTable == "" {
		dashActive = "background:hsl(var(--accent));color:hsl(var(--foreground));font-weight:600;"
	}
	sb.WriteString(fmt.Sprintf(`<div style="padding:8px 12px;">
		<a href="/_admin" style="display:flex;align-items:center;gap:8px;padding:8px 12px;font-size:13px;text-decoration:none;color:hsl(var(--foreground));border-radius:6px;transition:background 0.1s;%s">
			<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>
			Dashboard
		</a>
	</div>`, dashActive))

	// Tables list
	sb.WriteString(`<div style="padding:4px 12px 0;"><div style="font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.08em;color:hsl(var(--muted-foreground));padding:4px 12px 4px;">Tables</div></div>`)
	sb.WriteString(`<nav id="admin-table-list" style="flex:1;overflow-y:auto;padding:0 12px 12px;scrollbar-width:none;">`)

	for _, t := range tables {
		// admin.yaml: skip tables explicitly hidden by the developer.
		// This keeps internal/operational tables out of the admin UI
		// without pulling them out of the schema.
		if hidden.IsTableHidden(t) {
			continue
		}
		var count int64
		app.DB.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(t)).Scan(&count)
		active := ""
		if t == activeTable {
			active = "background:hsl(var(--accent));color:hsl(var(--foreground));font-weight:600;"
		}
		// Display name precedence: explicit admin.yaml label → strip
		// _benmore_ prefix → replace underscores. Lets devs rename
		// "contacts" to "Customers" without changing the schema.
		displayName := app.adminConfig().TableLabel(t)
		if displayName == "" {
			displayName = strings.ReplaceAll(t, "_", " ")
			if strings.HasPrefix(t, "_benmore_") {
				displayName = strings.TrimPrefix(t, "_benmore_")
				displayName = strings.ReplaceAll(displayName, "_", " ")
			}
		}
		sb.WriteString(fmt.Sprintf(`<a href="/_admin/%s" style="display:flex;align-items:center;justify-content:space-between;padding:6px 12px;font-size:12px;text-decoration:none;color:hsl(var(--muted-foreground));border-radius:6px;transition:background 0.1s;%s" onmouseover="this.style.background='hsl(var(--accent))'" onmouseout="this.style.background='%s'">
			<span style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">%s</span>
			<span style="font-size:10px;background:hsl(var(--muted));padding:1px 6px;border-radius:10px;flex-shrink:0;">%d</span>
		</a>`, t, active, func() string {
			if t == activeTable {
				return "hsl(var(--accent))"
			}
			return ""
		}(), html.EscapeString(displayName), count))
	}
	sb.WriteString(`</nav>`)

	// Tools link (if app has admin flows)
	hasAdminFlows := false
	for i := range app.Flows {
		if adminToolsFlow(&app.Flows[i], session) {
			hasAdminFlows = true
			break
		}
	}
	if hasAdminFlows {
		toolsActive := ""
		if activeTable == "_tools" {
			toolsActive = "background:hsl(var(--accent));color:hsl(var(--foreground));font-weight:600;"
		}
		sb.WriteString(fmt.Sprintf(`<div style="padding:4px 12px 0;"><div style="font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.08em;color:hsl(var(--muted-foreground));padding:4px 12px 4px;">Operations</div></div>
		<div style="padding:0 12px 8px;">
			<a href="/_admin/tools" style="display:flex;align-items:center;gap:8px;padding:6px 12px;font-size:12px;text-decoration:none;color:hsl(var(--muted-foreground));border-radius:6px;transition:background 0.1s;%s" onmouseover="this.style.background='hsl(var(--accent))'" onmouseout="if('%s'==='')this.style.background=''">
				<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>
				Tools
			</a>
		</div>`, toolsActive, toolsActive))
	}

	// Footer: back to app
	// Feedback link (if enabled, and its table is not hidden)
	if app.FeatureEnabled("testing") && !hidden.IsTableHidden(adminFeedbackTable) {
		fbActive := ""
		if activeTable == "_feedback" {
			fbActive = "background:hsl(var(--accent));color:hsl(var(--foreground));font-weight:600;"
		}
		var fbCount int64
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_feedback WHERE status = 'open'").Scan(&fbCount)
		countBadge := ""
		if fbCount > 0 {
			countBadge = fmt.Sprintf(`<span style="font-size:10px;background:#dc2626;color:#fff;padding:1px 6px;border-radius:10px;flex-shrink:0;">%d</span>`, fbCount)
		}
		sb.WriteString(fmt.Sprintf(`<div style="padding:4px 12px;">
			<a href="/_admin/feedback" style="display:flex;align-items:center;justify-content:space-between;padding:8px 12px;font-size:13px;text-decoration:none;color:hsl(var(--foreground));border-radius:6px;transition:background 0.1s;%s">
				<span style="display:flex;align-items:center;gap:8px;">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
					Feedback
				</span>
				%s
			</a>
		</div>`, fbActive, countBadge))
	}

	backLink := "/"
	if app.Design != nil && app.Design.Auth != nil {
		if r := app.Design.Auth["redirect"]; r != "" && !dangerousURL(r) {
			backLink = r
		}
	}
	sb.WriteString(fmt.Sprintf(`<div style="padding:12px;border-top:1px solid hsl(var(--border));">
		<a href="%s" style="display:flex;align-items:center;gap:8px;padding:8px 12px;font-size:12px;text-decoration:none;color:hsl(var(--muted-foreground));border-radius:6px;transition:background 0.1s;" onmouseover="this.style.background='hsl(var(--accent))'" onmouseout="this.style.background=''">
			<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 12H5"/><path d="M12 19l-7-7 7-7"/></svg>
			Back to App
		</a>
	</div>`, html.EscapeString(backLink)))

	sb.WriteString(`</aside>`)

	// --- Main content ---
	sb.WriteString(`<main style="flex:1;overflow-y:auto;background:hsl(var(--background));">`)

	// Top bar with search
	sb.WriteString(fmt.Sprintf(`<header style="height:48px;border-bottom:1px solid hsl(var(--border));display:flex;align-items:center;justify-content:space-between;padding:0 24px;background:hsl(var(--card));">
		<div style="font-size:14px;font-weight:600;color:hsl(var(--foreground));">%s</div>
		<div style="display:flex;align-items:center;gap:12px;">
			<button onclick="openAdminSearch()" style="display:flex;align-items:center;gap:8px;height:32px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--background));color:hsl(var(--muted-foreground));font-size:12px;cursor:pointer;">
				<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
				Search everything...
				<kbd style="font-size:10px;background:hsl(var(--muted));padding:2px 6px;border-radius:4px;">&#8984;K</kbd>
			</button>
			%s
		</div>
	</header>`, html.EscapeString(title), headerStats.String()))

	// Fuzzy search modal
	sb.WriteString(`<div id="admin-search-overlay" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,0.4);z-index:9998;backdrop-filter:blur(2px);" onclick="closeAdminSearch()"></div>
	<div id="admin-search-modal" style="display:none;position:fixed;top:15%%;left:50%%;transform:translateX(-50%%);width:560px;max-width:90vw;z-index:9999;background:hsl(var(--card));border:1px solid hsl(var(--border));box-shadow:0 20px 60px rgba(0,0,0,0.2);border-radius:12px;overflow:hidden;">
		<div style="display:flex;align-items:center;padding:0 16px;border-bottom:1px solid hsl(var(--border));">
			<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="hsl(var(--muted-foreground))" stroke-width="2" style="flex-shrink:0;"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
			<input id="admin-search-input" type="text" autocomplete="off" spellcheck="false" placeholder="Search tables, users, records..." style="flex:1;border:none;outline:none;background:transparent;padding:14px 12px;font-size:15px;color:hsl(var(--foreground));"/>
			<kbd style="font-size:11px;color:hsl(var(--muted-foreground));background:hsl(var(--muted));padding:3px 8px;border-radius:4px;">ESC</kbd>
		</div>
		<div id="admin-search-results" style="max-height:400px;overflow-y:auto;"></div>
	</div>`)

	// Build search index from tables
	sb.WriteString(`<script>
(function(){
	var searchItems=[];
	var tables=document.querySelectorAll('#admin-table-list a');
	tables.forEach(function(a){
		var name=a.querySelector('span').textContent;
		var count=a.querySelectorAll('span')[1]?a.querySelectorAll('span')[1].textContent:'';
		searchItems.push({title:name,sub:count+' records',url:a.href,cat:'Tables'});
	});`)
	// Add users to search index (none when the users table is hidden)
	var userRows []map[string]any
	if !hidden.IsTableHidden(adminUsersTable) {
		var err error
		userRows, err = queryMetadataRows(app.DB, "SELECT id, email, role FROM _benmore_users ORDER BY id LIMIT 100")
		if err != nil {
			// A failed read may carry the rows before it; search none rather
			// than a list that looks complete.
			log.Printf("admin search index: %v", err)
			userRows = nil
		}
	}
	// JSON is a valid script literal for any stored value: json.Marshal
	// escapes quotes, backslashes, line separators and <, > and &, so no
	// value can end the string or the script element.
	index := make([]map[string]any, 0, len(userRows))
	for _, u := range userRows {
		index = append(index, map[string]any{"id": u["id"], "email": fmt.Sprintf("%v", u["email"]), "role": fmt.Sprintf("%v", u["role"])})
	}
	indexJSON, err := json.Marshal(index)
	if err != nil {
		indexJSON = []byte("[]")
	}
	sb.WriteString(`var users=`)
	sb.Write(indexJSON)
	sb.WriteString(`;
	users.forEach(function(u){searchItems.push({title:u.email,sub:u.role,url:'/_admin/_benmore_users/'+u.id,cat:'Users'});});

	function esc(s){return String(s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
	function fuzzy(q,t){q=q.toLowerCase();t=t.toLowerCase();if(!q)return 1;if(t.indexOf(q)>=0)return 100+(q.length/t.length*50);var qi=0,s=0;for(var i=0;i<t.length&&qi<q.length;i++){if(t[i]===q[qi]){qi++;s+=10;}}return qi===q.length?s:0;}

	function render(q){
		var el=document.getElementById('admin-search-results');
		if(!q){el.innerHTML='<div style="padding:24px;text-align:center;color:hsl(var(--muted-foreground));font-size:13px;">Type to search tables, users, and records</div>';return;}
		var scored=[];
		searchItems.forEach(function(item){var s=Math.max(fuzzy(q,item.title),fuzzy(q,item.sub||'')*0.7);if(s>0)scored.push({item:item,score:s});});
		scored.sort(function(a,b){return b.score-a.score;});
		scored=scored.slice(0,12);
		if(!scored.length){el.innerHTML='<div style="padding:24px;text-align:center;color:hsl(var(--muted-foreground));font-size:13px;">No results for "'+q.replace(/</g,'&lt;')+'"</div>';return;}
		var groups={};var order=['Tables','Users'];
		scored.forEach(function(r){var c=r.item.cat;if(!groups[c])groups[c]=[];groups[c].push(r.item);});
		var html='';
		order.forEach(function(cat){if(!groups[cat])return;
			html+='<div style="padding:8px 16px 4px;font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:hsl(var(--muted-foreground));">'+cat+'</div>';
			groups[cat].forEach(function(item){
				html+='<a href="'+esc(item.url)+'" style="display:flex;align-items:center;gap:12px;padding:10px 16px;text-decoration:none;color:inherit;transition:background 0.1s;" onmouseover="this.style.background=\'hsl(var(--accent))\'" onmouseout="this.style.background=\'\'">'
					+'<span style="flex:1;"><span style="display:block;font-size:14px;font-weight:500;color:hsl(var(--foreground));">'+esc(item.title)+'</span>'
					+'<span style="display:block;font-size:12px;color:hsl(var(--muted-foreground));">'+esc(item.sub)+'</span></span></a>';
			});
		});
		el.innerHTML=html;
	}

	var input=document.getElementById('admin-search-input');
	var debounce;
	if(input){input.addEventListener('input',function(){clearTimeout(debounce);debounce=setTimeout(function(){render(input.value);},80);});}
	input&&input.addEventListener('keydown',function(e){if(e.key==='Escape')closeAdminSearch();if(e.key==='Enter'){var first=document.querySelector('#admin-search-results a');if(first)window.location.href=first.href;}});

	window.openAdminSearch=function(){document.getElementById('admin-search-modal').style.display='block';document.getElementById('admin-search-overlay').style.display='block';var inp=document.getElementById('admin-search-input');inp.value='';render('');setTimeout(function(){inp.focus();},50);};
	window.closeAdminSearch=function(){document.getElementById('admin-search-modal').style.display='none';document.getElementById('admin-search-overlay').style.display='none';};
	document.addEventListener('keydown',function(e){if((e.metaKey||e.ctrlKey)&&e.key==='k'){e.preventDefault();openAdminSearch();}if(e.key==='Escape'&&document.getElementById('admin-search-modal').style.display==='block')closeAdminSearch();});
})();
</script>`)

	// Page content
	sb.WriteString(`<div style="padding:24px;max-width:1200px;">`)
	sb.WriteString(content)
	sb.WriteString(`</div></main></div>`)

	return wrapHTMLShell(sb.String(), title+" - Admin", app, session, nil,
		func() string {
			if app.Design != nil {
				if t, ok := app.Design.Colors["_theme"]; ok {
					return t
				}
				if t := app.Design.Nav["theme"]; t != "" {
					return t
				}
			}
			return "zinc"
		}(),
		"light", // admin panel always light mode
		func() string {
			if app.Design != nil {
				return app.Design.Nav["brand"]
			}
			return ""
		}(),
		func() string {
			if app.Design != nil {
				return app.Design.Nav["font"]
			}
			return ""
		}(),
		loadThemeCSS(app), authMintCSRFToken(authRawSessionID(r)),
	)
}

// adminToolsFlow reports whether flow is one of the admin's tools: a POST
// flow whose role gate names the global admin (`role: admin`, also in a list
// and in any letter case: flowRoleNamesAdmin) and which the caller passes
// (flowRoleAllowed, the gate the flow's own route applies). The sidebar's
// Tools link, the Tools page and its runner all ask it; the page and the
// runner also leave out a flow with a path parameter.
func adminToolsFlow(f *Flow, session *Session) bool {
	return f.Trigger.Method == "POST" && flowRoleNamesAdmin(f.Role) && flowRoleAllowed(session, f.Role)
}

func serveAdminTools(w http.ResponseWriter, r *http.Request, app *App) {
	session := getSession(app, r)
	csrfToken := authMintCSRFToken(authRawSessionID(r))

	var sb strings.Builder
	sb.WriteString(`<div style="max-width:800px;">`)
	sb.WriteString(`<h1 style="font-size:24px;font-weight:700;margin-bottom:4px;">Tools</h1>`)
	sb.WriteString(`<p style="font-size:13px;color:hsl(var(--muted-foreground));margin-bottom:24px;">Run admin operations and trigger flows.</p>`)

	// Show result message if redirected back with one
	if msg := r.URL.Query().Get("msg"); msg != "" {
		sb.WriteString(fmt.Sprintf(`<div style="padding:12px 16px;background:hsl(var(--accent));border:1px solid hsl(var(--border));margin-bottom:16px;font-size:13px;color:hsl(var(--foreground));">%s</div>`, html.EscapeString(msg)))
	}
	if errMsg := r.URL.Query().Get("error"); errMsg != "" {
		sb.WriteString(fmt.Sprintf(`<div style="padding:12px 16px;background:hsl(0 80%% 95%%);border:1px solid hsl(0 60%% 85%%);margin-bottom:16px;font-size:13px;color:hsl(0 70%% 40%%);">%s</div>`, html.EscapeString(errMsg)))
	}

	// Render a card for each admin POST flow
	for _, f := range app.Flows {
		if !adminToolsFlow(&f, session) {
			continue
		}
		path := f.Trigger.Path

		// Skip flows that need path params (like :claim_id) - those are record-level actions
		if strings.Contains(path, ":") {
			continue
		}

		// Flow name
		displayName := strings.ReplaceAll(f.Name, "_", " ")
		displayName = strings.Title(displayName)

		sb.WriteString(fmt.Sprintf(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));padding:20px;margin-bottom:16px;border-radius:8px;">
			<div style="margin-bottom:14px;"><h3 style="font-size:14px;font-weight:600;margin-bottom:2px;">%s</h3>
			<code style="font-size:10px;padding:2px 6px;background:hsl(var(--muted));border-radius:4px;color:hsl(var(--muted-foreground));">%s</code></div>
			<form method="POST" action="/_admin/tools/run" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;align-items:end;">
				<input type="hidden" name="_csrf" value="%s">
				<input type="hidden" name="_flow_path" value="%s">`,
			html.EscapeString(displayName),
			html.EscapeString(f.Trigger.Method+" "+f.Trigger.Path),
			csrfToken,
			html.EscapeString(path)))

		// Detect form fields from flow steps - look for {{var}} references that aren't system vars
		seen := make(map[string]bool)
		systemVars := map[string]bool{"user_id": true, "user_email": true, "user_role": true, "user_name": true, "user_group_id": true, "csrf_token": true}
		for _, step := range f.Steps {
			sql := step.SQL
			// Extract {{var}} patterns from SQL
			for {
				idx := strings.Index(sql, "{{")
				if idx < 0 {
					break
				}
				end := strings.Index(sql[idx:], "}}")
				if end < 0 {
					break
				}
				varName := strings.TrimSpace(sql[idx+2 : idx+end])
				sql = sql[idx+end+2:]
				// Skip system vars, step references (contain .), and env vars
				if systemVars[varName] || strings.Contains(varName, ".") || strings.HasPrefix(varName, "env.") {
					continue
				}
				if !seen[varName] {
					seen[varName] = true
					label := strings.ReplaceAll(varName, "_", " ")
					label = strings.Title(label)
					sb.WriteString(fmt.Sprintf(`<div>
						<label style="display:block;font-size:11px;font-weight:600;color:hsl(var(--muted-foreground));margin-bottom:4px;text-transform:uppercase;letter-spacing:0.04em;">%s</label>
						<input type="text" name="%s" placeholder="%s" style="width:100%%;padding:8px 12px;border:2px solid hsl(var(--border));border-radius:6px;font-size:13px;background:hsl(var(--background));color:hsl(var(--foreground));outline:none;transition:border-color 0.15s;" onfocus="this.style.borderColor='hsl(var(--primary))'" onblur="this.style.borderColor='hsl(var(--border))'">
					</div>`, html.EscapeString(label), html.EscapeString(varName), html.EscapeString(varName)))
				}
			}
		}

		sb.WriteString(`<div><label style="display:block;font-size:11px;color:transparent;margin-bottom:4px;">&nbsp;</label><button type="submit" style="width:100%;padding:8px 20px;background:hsl(var(--primary));color:hsl(var(--primary-foreground));border:none;border-radius:6px;font-size:13px;font-weight:600;cursor:pointer;transition:opacity 0.15s;" onmouseover="this.style.opacity='0.9'" onmouseout="this.style.opacity='1'">Run</button></div>`)
		sb.WriteString(`</form></div>`)
	}

	sb.WriteString(`</div>`)

	html_out := adminShell(r, sb.String(), "Tools", "_tools", app, session)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html_out))
}

func serveAdminDashboard(w http.ResponseWriter, r *http.Request, app *App) {
	tables, _ := GetTableNames(app.DB)
	session := getSession(app, r)
	currentPeriod := time.Now().UTC().Format("2006-01")

	var sb strings.Builder

	// A table admin.yaml hides is left out of every tile and list below: the
	// panel does not read it (see adminShell).
	hidden := app.adminConfig()

	// --- Row 1: stat cards, each from a framework table ---
	type statCard struct {
		label string
		value int64
		icon  string
	}
	var statCards []statCard
	if !hidden.IsTableHidden(adminUsersTable) {
		var userCount int64
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_users").Scan(&userCount)
		statCards = append(statCards, statCard{"Users", userCount, `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`})
	}
	if !hidden.IsTableHidden(adminSessionsTable) {
		var sessionCount int64
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_sessions WHERE datetime(expires_at) > datetime('now')").Scan(&sessionCount)
		statCards = append(statCards, statCard{"Active Sessions", sessionCount, `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`})
	}
	if !hidden.IsTableHidden(adminUsageTable) {
		var pageViews, apiRequests int64
		app.DB.QueryRow("SELECT COALESCE(SUM(count), 0) FROM _benmore_usage WHERE metric = 'page_views' AND period = ?", currentPeriod).Scan(&pageViews)
		app.DB.QueryRow("SELECT COALESCE(SUM(count), 0) FROM _benmore_usage WHERE metric = 'api_requests' AND period = ?", currentPeriod).Scan(&apiRequests)
		statCards = append(statCards,
			statCard{"Page Views", pageViews, `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`},
			statCard{"API Requests", apiRequests, `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`})
	}
	if len(statCards) > 0 {
		sb.WriteString(`<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:20px;">`)
		for _, sc := range statCards {
			sb.WriteString(fmt.Sprintf(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;padding:20px;">
			<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">
				<div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:hsl(var(--muted-foreground));">%s</div>
				<div style="color:hsl(var(--muted-foreground));">%s</div>
			</div>
			<div style="font-size:2rem;font-weight:700;color:hsl(var(--foreground));">%d</div>
		</div>`, sc.label, sc.icon, sc.value))
		}
		sb.WriteString(`</div>`)
	}

	// --- Row 2: 3 cards (Storage, Total Records, Audit Trail) ---
	// Storage (DB file size)
	storageLabel := "0 KB"
	if fi, err := os.Stat(app.Dir + "/data.db"); err == nil {
		sizeBytes := fi.Size()
		switch {
		case sizeBytes >= 1024*1024*1024:
			storageLabel = fmt.Sprintf("%.1f GB", float64(sizeBytes)/float64(1024*1024*1024))
		case sizeBytes >= 1024*1024:
			storageLabel = fmt.Sprintf("%.1f MB", float64(sizeBytes)/float64(1024*1024))
		default:
			storageLabel = fmt.Sprintf("%.1f KB", float64(sizeBytes)/float64(1024))
		}
	}

	// Total records across non-internal tables
	var totalRecords int64
	for _, t := range tables {
		if strings.HasPrefix(t, "_benmore_") || hidden.IsTableHidden(t) {
			continue
		}
		var c int64
		app.DB.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(t)).Scan(&c)
		totalRecords += c
	}

	sb.WriteString(`<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:32px;">`)
	type infoCard struct {
		label string
		value string
		sub   string
	}
	row2Cards := []infoCard{
		{"Storage", storageLabel, "data.db file size"},
		{"Total Records", fmt.Sprintf("%d", totalRecords), "across all app tables"},
	}
	showAudit := !hidden.IsTableHidden(adminAuditTable)
	if showAudit {
		// Audit trail entries
		var auditCount int64
		app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_audit_log").Scan(&auditCount)
		row2Cards = append(row2Cards, infoCard{"Audit Trail", fmt.Sprintf("%d", auditCount), "total logged mutations"})
	}
	for _, c := range row2Cards {
		sb.WriteString(fmt.Sprintf(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;padding:20px;">
			<div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:hsl(var(--muted-foreground));">%s</div>
			<div style="font-size:2rem;font-weight:700;color:hsl(var(--foreground));margin-top:4px;">%s</div>
			<div style="font-size:11px;color:hsl(var(--muted-foreground));margin-top:2px;">%s</div>
		</div>`, c.label, c.value, c.sub))
	}
	sb.WriteString(`</div>`)

	// --- Test Reset (testing mode only) ---
	if app.FeatureEnabled("testing") {
		sb.WriteString(`<div style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:16px;margin-bottom:24px;display:flex;align-items:center;justify-content:space-between;">
			<div>
				<div style="font-size:13px;font-weight:600;color:#dc2626;">Reset Test Data</div>
				<div style="font-size:12px;color:#64748b;margin-top:2px;">Wipe all app tables and re-run seeds.sql</div>
			</div>
			<button onclick="if(confirm('This will DELETE all data and re-seed. Continue?')){fetch('/api/_testing/reset',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content}}).then(function(r){return r.json()}).then(function(d){if(d.error){alert('Reset failed, no data was changed: '+d.error);return}alert('Reset complete: '+d.tables_cleared+' tables cleared');location.reload();})}" style="padding:8px 20px;font-size:12px;font-weight:600;background:#dc2626;color:#fff;border:none;border-radius:6px;cursor:pointer;">Reset &amp; Reseed</button>
		</div>`)
	}

	if !hidden.IsTableHidden(adminUsersTable) {
		adminDashboardRecentUsers(&sb, app)
	}
	if showAudit {
		adminDashboardRecentActivity(&sb, app)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, adminShell(r, sb.String(), "Dashboard", "", app, session))
}

// adminDashboardRecentUsers writes the dashboard's list of the newest
// accounts.
func adminDashboardRecentUsers(sb *strings.Builder, app *App) {
	// --- Recent Users ---
	sb.WriteString(`<div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:hsl(var(--muted-foreground));margin-bottom:12px;">Recent Users</div>`)
	sb.WriteString(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;overflow:hidden;margin-bottom:32px;">`)
	sb.WriteString(`<table style="width:100%;border-collapse:collapse;font-size:13px;">
		<thead><tr style="border-bottom:1px solid hsl(var(--border));">
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Email</th>
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Role</th>
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Last Login</th>
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Joined</th>
			<th style="text-align:right;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;"></th>
		</tr></thead><tbody>`)

	userRows, usersErr := queryMetadataRows(app.DB, "SELECT id, COALESCE(email, phone, username, 'User #' || id) as email, role, last_login_at, created_at FROM _benmore_users ORDER BY created_at DESC LIMIT 10")
	if usersErr != nil {
		userRows = nil
		sb.WriteString(adminReadFailedRow(5, "recent users", usersErr))
	}
	for _, row := range userRows {
		uid := fmt.Sprintf("%v", row["id"])
		email := fmt.Sprintf("%v", row["email"])
		if email == "<nil>" || email == "" {
			email = fmt.Sprintf("User #%v", row["id"])
		}
		role := fmt.Sprintf("%v", row["role"])
		lastLogin := fmt.Sprintf("%v", row["last_login_at"])
		joined := fmt.Sprintf("%v", row["created_at"])
		if lastLogin == "<nil>" || lastLogin == "" {
			lastLogin = "Never"
		}

		roleBg := "hsl(var(--muted))"
		roleColor := "hsl(var(--muted-foreground))"
		if role == "admin" {
			roleBg = "hsl(var(--primary) / 0.15)"
			roleColor = "hsl(var(--primary))"
		}

		sb.WriteString(fmt.Sprintf(`<tr style="border-bottom:1px solid hsl(var(--border)/0.5);">
			<td style="padding:8px 16px;color:hsl(var(--foreground));font-weight:500;">%s</td>
			<td style="padding:8px 16px;"><span style="font-size:11px;font-weight:600;padding:2px 8px;border-radius:10px;background:%s;color:%s;">%s</span></td>
			<td style="padding:8px 16px;color:hsl(var(--muted-foreground));font-size:12px;">%s</td>
			<td style="padding:8px 16px;color:hsl(var(--muted-foreground));font-size:12px;">%s</td>
			<td style="padding:8px 16px;text-align:right;"><a href="/_admin/_benmore_users/%s" style="font-size:11px;color:hsl(var(--primary));text-decoration:none;font-weight:600;">Step In</a></td>
		</tr>`, html.EscapeString(email), roleBg, roleColor, html.EscapeString(role), html.EscapeString(lastLogin), html.EscapeString(joined), html.EscapeString(uid)))
	}
	if len(userRows) == 0 && usersErr == nil {
		sb.WriteString(`<tr><td colspan="5" style="padding:24px;text-align:center;color:hsl(var(--muted-foreground));">No users yet.</td></tr>`)
	}
	sb.WriteString(`</tbody></table></div>`)
}

// adminDashboardRecentActivity writes the dashboard's list of the latest
// audit rows. A row about a table admin.yaml hides is left out: the line
// names the table and its row and links to the row's page.
func adminDashboardRecentActivity(sb *strings.Builder, app *App) {
	// --- Recent Activity ---
	sb.WriteString(`<div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:hsl(var(--muted-foreground));margin-bottom:12px;">Recent Activity</div>`)
	sb.WriteString(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;overflow:hidden;">`)
	sb.WriteString(`<table style="width:100%;border-collapse:collapse;font-size:13px;">
		<thead><tr style="border-bottom:1px solid hsl(var(--border));">
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Action</th>
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Table</th>
			<th style="text-align:left;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">User</th>
			<th style="text-align:right;padding:10px 16px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">When</th>
		</tr></thead><tbody>`)

	query := "SELECT action, table_name, row_id, user_email, created_at FROM _benmore_audit_log"
	clause, args := adminHiddenRowsClause(app, adminAuditTable, []Column{{Name: "table_name"}})
	if clause != "" {
		query += " WHERE " + clause
	}
	auditRows, auditErr := queryMetadataRows(app.DB, query+" ORDER BY created_at DESC LIMIT 15", args...)
	if auditErr != nil {
		auditRows = nil
		sb.WriteString(adminReadFailedRow(4, "recent activity", auditErr))
	}
	for _, row := range auditRows {
		action := fmt.Sprintf("%v", row["action"])
		tableName := fmt.Sprintf("%v", row["table_name"])
		email := fmt.Sprintf("%v", row["user_email"])
		created := fmt.Sprintf("%v", row["created_at"])
		rowID := fmt.Sprintf("%v", row["row_id"])

		actionColor := "hsl(var(--muted-foreground))"
		switch action {
		case "insert":
			actionColor = "#059669"
		case "delete":
			actionColor = "#dc2626"
		case "update":
			actionColor = "#d97706"
		}

		sb.WriteString(fmt.Sprintf(`<tr style="border-bottom:1px solid hsl(var(--border)/0.5);">
			<td style="padding:8px 16px;"><span style="font-size:11px;font-weight:600;color:%s;text-transform:uppercase;">%s</span></td>
			<td style="padding:8px 16px;"><a href="/_admin/%s/%s" style="color:hsl(var(--foreground));text-decoration:none;">%s #%s</a></td>
			<td style="padding:8px 16px;color:hsl(var(--muted-foreground));">%s</td>
			<td style="padding:8px 16px;text-align:right;color:hsl(var(--muted-foreground));font-size:12px;">%s</td>
		</tr>`, actionColor, html.EscapeString(action), html.EscapeString(tableName), html.EscapeString(rowID), html.EscapeString(tableName), html.EscapeString(rowID), html.EscapeString(email), html.EscapeString(created)))
	}
	if len(auditRows) == 0 && auditErr == nil {
		sb.WriteString(`<tr><td colspan="4" style="padding:24px;text-align:center;color:hsl(var(--muted-foreground));">No activity recorded yet.</td></tr>`)
	}
	sb.WriteString(`</tbody></table></div>`)
}

func serveAdminTable(w http.ResponseWriter, r *http.Request, app *App, table string) {
	if !isValidColumnName(table) {
		notFoundHandler(app, app.DevMode)(w, r)
		return
	}
	// admin.yaml: hidden tables are not reachable by URL either, even
	// if an admin guesses the path. Keeps the hide directive honest.
	if adminTableHidden(app, table) {
		notFoundHandler(app, app.DevMode)(w, r)
		return
	}
	cols, err := GetTableColumns(app.DB, table)
	if err != nil {
		notFoundHandler(app, app.DevMode)(w, r)
		return
	}
	// admin.yaml `columns:` chooses the columns of the list and of the create
	// form. The create form still offers hidden columns (write-only); the
	// list and its search neither show nor match them.
	allCols := cols
	createCols := adminConfiguredColumns(app, table, cols)
	cols = adminVisibleColumns(app, table, createCols)

	page := queryParamInt(r, "page", 1)
	perPage := 50
	maxInt := int(^uint(0) >> 1)
	if maxOffsetPage := maxInt / perPage; page-1 > maxOffsetPage {
		page = maxOffsetPage + 1
	}
	offset := (page - 1) * perPage
	search := r.URL.Query().Get("q")

	// Build query. A framework table's rows about a table admin.yaml hides
	// are neither listed nor counted.
	query := "SELECT * FROM " + quoteIdent(table)
	hiddenRows, hiddenArgs := adminHiddenRowsClause(app, table, allCols)
	var where []string
	var args []any
	if hiddenRows != "" {
		where = append(where, hiddenRows)
		args = append(args, hiddenArgs...)
	}
	if search != "" {
		// No column to search (admin.yaml names none that exists) matches
		// no row.
		conditions := []string{"0"}
		for _, col := range adminSearchColumns(app, table, allCols, cols) {
			conditions = append(conditions, quoteColumn(table, col.Name)+" LIKE ?")
			args = append(args, "%"+search+"%")
		}
		where = append(where, "("+strings.Join(conditions, " OR ")+")")
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d OFFSET %d", perPage, offset)

	rows, rowsErr := queryNativeRowsWith(app.DB, app, table, query, args...)
	rows = adminShownRows(app, table, rows)
	if rowsErr != nil {
		rows = nil
	} else if IsReadAudited(app, table) {
		// An admin browsing a table reads its rows like a list read does.
		if err := LogReadAccess(app, r, table, "", "admin_list", getSession(app, r)); err != nil {
			serverError(w, r, app, "admin "+table, err, "Read audit unavailable")
			return
		}
	}
	var total int64
	if len(where) > 0 {
		app.DB.QueryRow("SELECT COUNT(*) FROM "+quoteIdent(table)+" WHERE "+strings.Join(where, " AND "), args...).Scan(&total)
	} else {
		app.DB.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(table)).Scan(&total)
	}

	csrf := authMintCSRFToken(authRawSessionID(r))
	// A read-only table gets no create, edit or delete control.
	readOnly := adminPanelReadOnlyKind(app, table)

	var sb strings.Builder

	// Header with create button
	createButton := `<button onclick="document.getElementById('admin-create').showModal()" style="padding:8px 16px;font-size:13px;font-weight:500;background:hsl(var(--primary));color:hsl(var(--primary-foreground));border:none;border-radius:6px;cursor:pointer;">+ Create</button>`
	if readOnly != "" {
		createButton = ""
	}
	sb.WriteString(fmt.Sprintf(`<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px;">
		<div>
			<div style="font-size:1.25rem;font-weight:700;color:hsl(var(--foreground));">%s</div>
			<div style="font-size:12px;color:hsl(var(--muted-foreground));margin-top:2px;">%d records &middot; %d columns</div>
		</div>
		%s
	</div>`, html.EscapeString(strings.Title(table)), total, len(cols), createButton))
	if readOnly != "" {
		sb.WriteString(adminReadOnlyNote(table, readOnly))
	}

	// Search
	sb.WriteString(fmt.Sprintf(`<form method="GET" action="/_admin/%s" style="margin-bottom:16px;">
		<input name="q" value="%s" placeholder="Search %s..." style="height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--card));color:hsl(var(--foreground));font-size:13px;width:280px;">
	</form>`, table, html.EscapeString(search), table))

	// Table
	sb.WriteString(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;overflow:hidden;overflow-x:auto;">`)
	sb.WriteString(`<table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="border-bottom:1px solid hsl(var(--border));">`)
	for _, col := range cols {
		sb.WriteString(fmt.Sprintf(`<th style="text-align:left;padding:10px 12px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;white-space:nowrap;">%s</th>`, formatColName(col.Name)))
	}
	sb.WriteString(`<th style="text-align:right;padding:10px 12px;font-weight:600;color:hsl(var(--muted-foreground));font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Actions</th></tr></thead><tbody>`)

	for _, row := range rows {
		id := fmt.Sprintf("%v", row["id"])
		sb.WriteString(`<tr style="border-bottom:1px solid hsl(var(--border)/0.5);">`)
		for _, col := range cols {
			val := fmt.Sprintf("%v", row[col.Name])
			if val == "<nil>" {
				val = ""
			}
			if len(val) > 60 {
				val = val[:60] + "..."
			}
			sb.WriteString(fmt.Sprintf(`<td style="padding:8px 12px;color:hsl(var(--foreground));white-space:nowrap;max-width:200px;overflow:hidden;text-overflow:ellipsis;">%s</td>`, html.EscapeString(val)))
		}
		urlID := html.EscapeString(url.PathEscape(id))
		if readOnly != "" {
			sb.WriteString(fmt.Sprintf(`<td style="padding:8px 12px;text-align:right;white-space:nowrap;">
			<a href="/_admin/%s/%s" style="font-size:12px;color:hsl(var(--primary));text-decoration:none;">View</a>
		</td></tr>`, table, urlID))
			continue
		}
		sb.WriteString(fmt.Sprintf(`<td style="padding:8px 12px;text-align:right;white-space:nowrap;">
			<a href="/_admin/%s/%s" style="font-size:12px;color:hsl(var(--primary));text-decoration:none;margin-right:12px;">Edit</a>
			<button style="font-size:12px;color:hsl(var(--destructive));background:none;border:none;cursor:pointer;" hx-post="/_admin/api/%s/delete/%s" hx-target="closest tr" hx-swap="outerHTML swap:0.2s" hx-confirm="Delete this record?" hx-vals='{"_csrf":"%s"}'>Delete</button>
		</td>`, table, urlID, table, urlID, csrf))
		sb.WriteString(`</tr>`)
	}

	if rowsErr != nil {
		sb.WriteString(adminReadFailedRow(len(cols)+1, table+" records", rowsErr))
	} else if len(rows) == 0 {
		sb.WriteString(fmt.Sprintf(`<tr><td colspan="%d" style="padding:32px;text-align:center;color:hsl(var(--muted-foreground));">No records found.</td></tr>`, len(cols)+1))
	}

	sb.WriteString(`</tbody></table></div>`)

	// Pagination
	totalPages := (int(total) + perPage - 1) / perPage
	if totalPages > 1 {
		// The search term is request input: query-escape it for the URL and
		// HTML-escape the result for the attribute (& between parameters).
		searchQ := html.EscapeString(url.QueryEscape(search))
		sb.WriteString(`<div style="display:flex;gap:8px;margin-top:16px;align-items:center;">`)
		if page > 1 {
			sb.WriteString(fmt.Sprintf(`<a href="/_admin/%s?page=%d&q=%s" style="padding:6px 12px;font-size:12px;border:1px solid hsl(var(--border));border-radius:6px;text-decoration:none;color:hsl(var(--foreground));background:hsl(var(--card));">Prev</a>`, table, page-1, searchQ))
		}
		sb.WriteString(fmt.Sprintf(`<span style="font-size:12px;color:hsl(var(--muted-foreground));">Page %d of %d (%d total)</span>`, page, totalPages, total))
		if page < totalPages {
			sb.WriteString(fmt.Sprintf(`<a href="/_admin/%s?page=%d&q=%s" style="padding:6px 12px;font-size:12px;border:1px solid hsl(var(--border));border-radius:6px;text-decoration:none;color:hsl(var(--foreground));background:hsl(var(--card));">Next</a>`, table, page+1, searchQ))
		}
		sb.WriteString(`</div>`)
	}

	if readOnly != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, adminShell(r, sb.String(), strings.Title(table), table, app, getSession(app, r)))
		return
	}

	// Create modal
	sb.WriteString(fmt.Sprintf(`<dialog id="admin-create" style="border:1px solid hsl(var(--border));border-radius:12px;background:hsl(var(--card));color:hsl(var(--foreground));box-shadow:0 20px 60px rgba(0,0,0,0.3);max-width:480px;width:100%%;padding:0;">
		<div style="padding:20px 24px;border-bottom:1px solid hsl(var(--border));display:flex;align-items:center;justify-content:space-between;">
			<span style="font-size:15px;font-weight:600;">Create %s</span>
			<button onclick="this.closest('dialog').close()" style="background:none;border:none;cursor:pointer;font-size:18px;color:hsl(var(--muted-foreground));">&times;</button>
		</div>
		<div style="padding:20px 24px;"><form method="POST" action="/_admin/api/%s/create">
		<input type="hidden" name="_csrf" value="%s">`, strings.Title(table), table, csrf))

	// The form offers an input for exactly the columns this caller's create
	// stores (requestWritable, built from the sets handleCreate itself
	// uses). A browser submits every input, blank ones included, so an input
	// for any other column is a value thrown away (a computed column, a
	// workflow's state column, deleted_at, the tenant key of an admin stepped
	// into a tenant, a _benmore_users sign-in column) or a refused request (a
	// command-owned column, crud_owned_fields.go).
	writable := requestWritableFor(app, table, getSession(app, r))
	for _, col := range createCols {
		if !writable.column(col, requestCreate) || app.adminConfig().IsReadonly(table, col.Name) {
			continue
		}
		if col.Name == "password" || col.Name == "password_hash" {
			continue
		}
		inputType := "text"
		if strings.Contains(strings.ToUpper(col.Type), "INT") || strings.Contains(strings.ToUpper(col.Type), "REAL") {
			inputType = "number"
		}
		if strings.Contains(col.Name, "date") {
			inputType = "date"
		}
		if strings.Contains(col.Name, "email") {
			inputType = "email"
		}
		sb.WriteString(fmt.Sprintf(`<div style="margin-bottom:12px;">
			<label style="display:block;font-size:12px;font-weight:500;color:hsl(var(--muted-foreground));margin-bottom:4px;">%s</label>
			<input type="%s" name="%s" placeholder="%s" style="width:100%%;height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--background));color:hsl(var(--foreground));font-size:13px;">
		</div>`, formatColName(col.Name), inputType, col.Name, col.Name))
	}

	sb.WriteString(`<button type="submit" style="width:100%;padding:10px;font-size:13px;font-weight:500;background:hsl(var(--primary));color:hsl(var(--primary-foreground));border:none;border-radius:6px;cursor:pointer;margin-top:8px;">Create</button></form></div></dialog>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	session := getSession(app, r)
	fmt.Fprint(w, adminShell(r, sb.String(), strings.Title(table), table, app, session))
}

func serveAdminDetail(w http.ResponseWriter, r *http.Request, app *App, table, id string) {
	if !isValidColumnName(table) {
		notFoundHandler(app, app.DevMode)(w, r)
		return
	}
	if adminTableHidden(app, table) {
		notFoundHandler(app, app.DevMode)(w, r)
		return
	}
	cols, _ := GetTableColumns(app.DB, table)
	// A framework table's row about a table admin.yaml hides has no page.
	query, args := "SELECT * FROM "+quoteIdent(table)+" WHERE id = ?", []any{id}
	if hiddenRows, hiddenArgs := adminHiddenRowsClause(app, table, cols); hiddenRows != "" {
		query += " AND " + hiddenRows
		args = append(args, hiddenArgs...)
	}
	rows, err := queryNativeRowsWith(app.DB, app, table, query, args...)
	if err != nil || len(rows) == 0 {
		notFoundHandler(app, app.DevMode)(w, r)
		return
	}
	row := adminShownRows(app, table, rows)[0]
	if IsReadAudited(app, table) {
		if err := LogReadAccess(app, r, table, id, "admin_read", getSession(app, r)); err != nil {
			serverError(w, r, app, "admin "+table, err, "Read audit unavailable")
			return
		}
	}
	// A hidden column is left out of the form, so saving it keeps its value;
	// so is one admin.yaml `columns:` does not name.
	cols = adminVisibleColumns(app, table, adminConfiguredColumns(app, table, cols))
	// A command-owned column is shown, not submitted: saving the form would
	// otherwise post its value back, and a blank input for a NULL column is a
	// change, which generic CRUD refuses (crud_owned_fields.go).
	owned := commandOwnedColumns(app, table)
	csrf := authMintCSRFToken(authRawSessionID(r))
	// The role form below shows the account's role, whichever columns the
	// page lists.
	userRole := ""
	if role, ok := row["role"]; ok && role != nil && identIs(table, adminUsersTable) {
		userRole = fmt.Sprintf("%v", role)
	}
	// admin.yaml `readonly: [column, ...]`: shown, never written here.
	configReadOnly := func(col Column) bool { return app.adminConfig().IsReadonly(table, col.Name) }

	var sb strings.Builder

	// Header
	escapedID := html.EscapeString(id)
	urlID := html.EscapeString(url.PathEscape(id))
	sb.WriteString(fmt.Sprintf(`<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px;">
		<div style="font-size:1.25rem;font-weight:700;color:hsl(var(--foreground));">%s #%s</div>
		<a href="/_admin/%s" style="padding:8px 16px;font-size:13px;border:1px solid hsl(var(--border));border-radius:6px;text-decoration:none;color:hsl(var(--foreground));background:hsl(var(--card));">Back to list</a>
	</div>`, strings.Title(table), escapedID, table))

	// Edit form (a read-only table shows the same fields with no form to post)
	readOnly := adminPanelReadOnlyKind(app, table)
	// The form offers an input for exactly the columns an update stores
	// (requestWritable, built from the sets the update path itself uses);
	// every other column is shown and not submitted. With none to edit the
	// page has no form.
	writable := requestWritableFor(app, table, getSession(app, r))
	editable := 0
	if readOnly == "" {
		for _, col := range cols {
			if col.Name != "password_hash" && writable.column(col, requestUpdate) && !configReadOnly(col) {
				editable++
			}
		}
	}
	if readOnly != "" {
		sb.WriteString(adminReadOnlyNote(table, readOnly))
	}
	if editable == 0 {
		if readOnly == "" {
			sb.WriteString(`<div style="margin-bottom:16px;padding:10px 14px;font-size:12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--muted));color:hsl(var(--muted-foreground));">No column of this record is edited here: each is filled in by the framework or changed through its own endpoint.</div>`)
		}
		sb.WriteString(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;padding:24px;">`)
	} else {
		sb.WriteString(fmt.Sprintf(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;padding:24px;">
		<form method="POST" action="/_admin/api/%s/update/%s">
		<input type="hidden" name="_csrf" value="%s">`, table, urlID, csrf))
	}

	for _, col := range cols {
		val := fmt.Sprintf("%v", row[col.Name])
		if val == "<nil>" {
			val = ""
		}

		if col.PK || readOnly != "" {
			sb.WriteString(fmt.Sprintf(`<div style="margin-bottom:16px;">
				<label style="display:block;font-size:12px;font-weight:500;color:hsl(var(--muted-foreground));margin-bottom:4px;">%s</label>
				<input value="%s" disabled style="width:100%%;height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--muted));color:hsl(var(--muted-foreground));font-size:13px;">
			</div>`, formatColName(col.Name), html.EscapeString(val)))
			continue
		}
		if col.Name == "password_hash" {
			continue
		}
		if command, isOwned := owned[sqliteIdentifierFold(col.Name)]; isOwned {
			sb.WriteString(fmt.Sprintf(`<div style="margin-bottom:16px;">
				<label style="display:block;font-size:12px;font-weight:500;color:hsl(var(--muted-foreground));margin-bottom:4px;">%s</label>
				<input value="%s" disabled style="width:100%%;height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--muted));color:hsl(var(--muted-foreground));font-size:13px;">
				<div style="font-size:11px;color:hsl(var(--muted-foreground));margin-top:4px;">Changed only by the %s command.</div>
			</div>`, formatColName(col.Name), html.EscapeString(val), html.EscapeString(command)))
			continue
		}

		inputType := "text"
		if strings.Contains(strings.ToUpper(col.Type), "INT") || strings.Contains(strings.ToUpper(col.Type), "REAL") {
			inputType = "number"
		}
		if strings.Contains(col.Name, "date") {
			inputType = "date"
		}
		if strings.Contains(col.Name, "email") {
			inputType = "email"
		}
		if !writable.column(col, requestUpdate) || configReadOnly(col) {
			// No update writes this column (a computed column, a workflow's
			// state, the tenant key, the owner, the timestamps, a user's
			// sign-in state, a column admin.yaml makes read-only), so this
			// form only shows it; the role form below changes a user's role
			// through /_admin/set-role.
			sb.WriteString(fmt.Sprintf(`<div style="margin-bottom:16px;">
				<label style="display:block;font-size:12px;font-weight:500;color:hsl(var(--muted-foreground));margin-bottom:4px;">%s</label>
				<input value="%s" disabled style="width:100%%;height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--muted));color:hsl(var(--muted-foreground));font-size:13px;">
			</div>`, formatColName(col.Name), html.EscapeString(val)))
			continue
		}

		sb.WriteString(fmt.Sprintf(`<div style="margin-bottom:16px;">
			<label style="display:block;font-size:12px;font-weight:500;color:hsl(var(--muted-foreground));margin-bottom:4px;">%s</label>
			<input type="%s" name="%s" value="%s" style="width:100%%;height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--background));color:hsl(var(--foreground));font-size:13px;">
		</div>`, formatColName(col.Name), inputType, col.Name, html.EscapeString(val)))
	}

	if editable == 0 {
		sb.WriteString(`</div>`)
	} else {
		sb.WriteString(`<button type="submit" style="padding:10px 24px;font-size:13px;font-weight:500;background:hsl(var(--primary));color:hsl(var(--primary-foreground));border:none;border-radius:6px;cursor:pointer;">Save Changes</button></form></div>`)
	}
	if identIs(table, adminUsersTable) && readOnly == "" {
		sb.WriteString(adminGlobalRoleForm(app, id, userRole, csrf))
	}

	// Related records
	allTables, _ := GetTableNames(app.DB)
	for _, otherTable := range allTables {
		// A table admin.yaml hides is not listed under another table's row.
		if otherTable == table || adminTableHidden(app, otherTable) {
			continue
		}
		fkCol := strings.TrimSuffix(table, "s") + "_id"
		if !hasColumn(app, otherTable, fkCol) {
			continue
		}
		related, err := queryNativeRowsWith(app.DB, app, otherTable, "SELECT * FROM "+quoteIdent(otherTable)+" WHERE "+quoteColumn(otherTable, fkCol)+" = ? LIMIT 20", id)
		related = adminShownRows(app, otherTable, related)
		if err != nil {
			sb.WriteString(`<div style="margin-top:24px;"><table style="width:100%;border-collapse:collapse;font-size:12px;">` + adminReadFailedRow(1, "related "+otherTable, err) + `</table></div>`)
			continue
		}
		if len(related) == 0 {
			continue
		}
		relCols, _ := GetTableColumns(app.DB, otherTable)
		relCols = adminVisibleColumns(app, otherTable, adminConfiguredColumns(app, otherTable, relCols))

		sb.WriteString(fmt.Sprintf(`<div style="margin-top:24px;">
			<div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:hsl(var(--muted-foreground));margin-bottom:8px;">Related %s (%d)</div>
			<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;overflow:hidden;">
			<table style="width:100%%;border-collapse:collapse;font-size:12px;"><thead><tr style="border-bottom:1px solid hsl(var(--border));">`, strings.Title(otherTable), len(related)))

		for _, rc := range relCols {
			if rc.Name == "password_hash" {
				continue
			}
			sb.WriteString(fmt.Sprintf(`<th style="text-align:left;padding:8px 12px;font-weight:600;color:hsl(var(--muted-foreground));font-size:10px;text-transform:uppercase;">%s</th>`, formatColName(rc.Name)))
		}
		sb.WriteString(`</tr></thead><tbody>`)
		for _, rr := range related {
			sb.WriteString(`<tr style="border-bottom:1px solid hsl(var(--border)/0.5);">`)
			for _, rc := range relCols {
				if rc.Name == "password_hash" {
					continue
				}
				v := fmt.Sprintf("%v", rr[rc.Name])
				if v == "<nil>" {
					v = ""
				}
				if len(v) > 50 {
					v = v[:50] + "..."
				}
				sb.WriteString(fmt.Sprintf(`<td style="padding:6px 12px;color:hsl(var(--foreground));">%s</td>`, html.EscapeString(v)))
			}
			sb.WriteString(`</tr>`)
		}
		sb.WriteString(`</tbody></table></div></div>`)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	session := getSession(app, r)
	fmt.Fprint(w, adminShell(r, sb.String(), fmt.Sprintf("%s #%s", strings.Title(table), id), table, app, session))
}

// adminReadOnlyNote is the line a read-only table's pages show in place of
// their write controls.
func adminReadOnlyNote(table, kind string) string {
	return `<div style="margin-bottom:16px;padding:10px 14px;font-size:12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--muted));color:hsl(var(--muted-foreground));">` +
		html.EscapeString(adminReadOnlyMessage(table, kind)) + `</div>`
}

// adminReadFailedRow logs a failed admin read and returns a table row that
// says so. QueryRows hands back the rows read before a failure (a timed-out
// statement) with the error; showing them would pass part of a list off as
// all of it.
func adminReadFailedRow(colspan int, what string, err error) string {
	log.Printf("admin: reading %s: %v", what, err)
	return fmt.Sprintf(`<tr><td colspan="%d" style="padding:24px;text-align:center;color:#dc2626;">Could not load %s: the read failed or timed out. Reload to retry.</td></tr>`, colspan, html.EscapeString(what))
}

// adminVisibleColumns drops the columns no response may carry
// (apiHiddenColumn: credential hashes, TOTP secrets and backup codes on
// _benmore_users, secret- and token-named text columns, blind indexes) from
// what the admin panel shows and searches. The cell cut-off would not hide
// them: a bcrypt hash is exactly 60 characters, the cut-off.
func adminVisibleColumns(app *App, table string, cols []Column) []Column {
	out := cols[:0:0]
	for _, c := range cols {
		if !apiHiddenColumn(app, table, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

// adminNamedColumns returns the columns of cols that names lists, in the
// order of names. A name that is no column of the table is skipped.
func adminNamedColumns(cols []Column, names []string) []Column {
	out := make([]Column, 0, len(names))
	for _, name := range names {
		for _, c := range cols {
			if identIs(c.Name, name) && !slices.ContainsFunc(out, func(have Column) bool { return have.Name == c.Name }) {
				out = append(out, c)
			}
		}
	}
	return out
}

// adminConfiguredColumns returns the columns admin.yaml's `columns:` gives a
// table's pages and forms, in its order, or cols when it names none.
func adminConfiguredColumns(app *App, table string, cols []Column) []Column {
	if names := app.adminConfig().VisibleColumns(table); len(names) > 0 {
		return adminNamedColumns(cols, names)
	}
	return cols
}

// adminSearchColumns returns the columns a list page's search matches:
// those admin.yaml's `search:` names (never a column no response carries),
// or the columns the page shows. A job's payload is never matched: the page
// shows it redacted (adminShownRows), and a match on the stored text would
// say what the redaction hides.
func adminSearchColumns(app *App, table string, all, shown []Column) []Column {
	if names := app.adminConfig().SearchColumns(table); len(names) > 0 {
		shown = adminNamedColumns(adminVisibleColumns(app, table, all), names)
	}
	if !identIs(table, adminJobsTable) {
		return shown
	}
	return slices.DeleteFunc(slices.Clone(shown), func(c Column) bool { return identIs(c.Name, "payload") })
}

// adminGlobalRoleForm is the user page's primary-role form. It posts to
// /_admin/set-role and offers the roles that endpoint accepts (user, admin and
// the roles app.yaml roles: declares), and says the role is global: it applies
// in every tenant, unlike a tenant role, which lives on the membership row
// (groups.role_field).
func adminGlobalRoleForm(app *App, userID, current, csrf string) string {
	roles := []string{"user", "admin"}
	if app.Roles != nil {
		for _, name := range app.Roles.KnownRoles() {
			if name != "user" && name != "admin" {
				roles = append(roles, name)
			}
		}
	}
	var opts strings.Builder
	listed := false
	for _, name := range roles {
		listed = listed || name == current
		fmt.Fprintf(&opts, `<option value="%s" %s>%s</option>`, html.EscapeString(name), sel(current, name), html.EscapeString(name))
	}
	if !listed && current != "" {
		fmt.Fprintf(&opts, `<option value="" selected disabled>%s (not declared)</option>`, html.EscapeString(current))
	}
	tenantNote := ""
	if app.Group != nil && app.Group.RoleField != "" {
		tenantNote = fmt.Sprintf(" A role inside one tenant is set on the user's %s row (%s).", html.EscapeString(app.Group.Table), html.EscapeString(app.Group.RoleField))
	}
	return fmt.Sprintf(`<div style="background:hsl(var(--card));border:1px solid hsl(var(--border));border-radius:8px;padding:24px;margin-top:16px;">
		<form method="POST" action="/_admin/set-role">
		<input type="hidden" name="_csrf" value="%s">
		<input type="hidden" name="user_id" value="%s">
		<label style="display:block;font-size:12px;font-weight:500;color:hsl(var(--muted-foreground));margin-bottom:4px;">Global role</label>
		<select name="role" style="width:100%%;height:36px;padding:0 12px;border:1px solid hsl(var(--border));border-radius:6px;background:hsl(var(--background));color:hsl(var(--foreground));font-size:13px;">%s</select>
		<p style="font-size:12px;color:hsl(var(--muted-foreground));margin:8px 0 12px;">A role set here is global: it applies in every tenant.%s</p>
		<button type="submit" style="padding:10px 24px;font-size:13px;font-weight:500;background:hsl(var(--primary));color:hsl(var(--primary-foreground));border:none;border-radius:6px;cursor:pointer;">Set role</button>
		</form></div>`, html.EscapeString(csrf), html.EscapeString(userID), opts.String(), tenantNote)
}

func sel(val, option string) string {
	if val == option {
		return "selected"
	}
	return ""
}
