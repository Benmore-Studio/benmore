//go:build !cli

package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// The rule: a device receives a notification only while the session that
// bound it would be accepted by getSession right now. A session refused for
// the idle timeout alone gets a notice with no content instead; one refused
// for any other reason gets nothing.
//
// pushRefusedSession is one way a session comes to be refused. auth is the
// app's auth configuration from the start (the session must be acceptable
// under it when the device subscribes); signIn, when set, makes the session
// (default: an ordinary sign-in); refuse puts the subscribed session into
// the refused state. idleOnly marks the states whose only fault is the idle
// timeout.
type pushRefusedSession struct {
	name     string
	auth     map[string]string
	idleOnly bool
	signIn   func(t *testing.T, p *pushApp, userID int64) string
	refuse   func(t *testing.T, p *pushApp, userID int64, token string)
}

// wantIdleNotice checks that payload, as a device decoded it, is the idle
// notice and nothing more: the app's name, the fixed sentence and the fixed
// tag. No title or body of the notification, no id, type or link.
func wantIdleNotice(t *testing.T, payload map[string]any) {
	t.Helper()
	want := map[string]any{"title": "Ledger", "body": webPushGenericBody, "tag": pushIdleNoticeTag}
	if !reflect.DeepEqual(payload, want) {
		t.Errorf("an idle session's device was sent %v, want exactly %v", payload, want)
	}
}

func pushRefusedSessions() []pushRefusedSession {
	sql := func(query string) func(*testing.T, *pushApp, int64, string) {
		return func(t *testing.T, p *pushApp, userID int64, _ string) { pushExec(t, p.app, query, userID) }
	}
	return []pushRefusedSession{
		{name: "signed out (the session row is gone)", refuse: sql("DELETE FROM _benmore_sessions WHERE user_id = ?")},
		{name: "expired", refuse: sql("UPDATE _benmore_sessions SET expires_at = datetime('now', '-1 minute') WHERE user_id = ?")},
		{name: "account deactivated", refuse: sql("UPDATE _benmore_users SET deactivated_at = CURRENT_TIMESTAMP WHERE id = ?")},
		{name: "account held for a password change", refuse: sql("UPDATE _benmore_users SET password_change_required = 1 WHERE id = ?")},
		{name: "idle past auth.idle_timeout", auth: map[string]string{"idle_timeout": "15m"}, idleOnly: true,
			refuse: sql("UPDATE _benmore_sessions SET last_seen_at = CAST(strftime('%s','now') AS INTEGER) - 3600 WHERE user_id = ?")},
		{name: "idle past the timeout compliance: hipaa sets", auth: map[string]string{"hipaa": "1"}, idleOnly: true,
			refuse: sql("UPDATE _benmore_sessions SET last_seen_at = CAST(strftime('%s','now') AS INTEGER) - 3600 WHERE user_id = ?")},
		{name: "email no longer verified under auth.require_verified", auth: map[string]string{"require_verified": "true"},
			refuse: sql("UPDATE _benmore_users SET verified = 0 WHERE id = ?")},
		{name: "held for MFA enrolment (auth.require_mfa_for_roles)", auth: map[string]string{"require_mfa_for_roles": "user"},
			refuse: sql("UPDATE _benmore_users SET totp_secret = '' WHERE id = ?")},
		{name: "MFA enrolment required after the device subscribed",
			refuse: func(t *testing.T, p *pushApp, _ int64, _ string) { p.app.Design.Auth["require_mfa_for_roles"] = "user" }},
		{name: "idle and held for a password change", auth: map[string]string{"idle_timeout": "15m"},
			refuse: func(t *testing.T, p *pushApp, userID int64, _ string) {
				pushExec(t, p.app, "UPDATE _benmore_sessions SET last_seen_at = CAST(strftime('%s','now') AS INTEGER) - 3600 WHERE user_id = ?", userID)
				pushExec(t, p.app, "UPDATE _benmore_users SET password_change_required = 1 WHERE id = ?", userID)
			}},
		{name: "idle and no longer verified under auth.require_verified", auth: map[string]string{"idle_timeout": "15m", "require_verified": "true"},
			refuse: func(t *testing.T, p *pushApp, userID int64, _ string) {
				pushExec(t, p.app, "UPDATE _benmore_sessions SET last_seen_at = CAST(strftime('%s','now') AS INTEGER) - 3600 WHERE user_id = ?", userID)
				pushExec(t, p.app, "UPDATE _benmore_users SET verified = 0 WHERE id = ?", userID)
			}},
		{name: "idle for longer than the idle notice is sent", auth: map[string]string{"idle_timeout": "15m"},
			refuse: sql("UPDATE _benmore_sessions SET last_seen_at = CAST(strftime('%s','now') AS INTEGER) - 31*86400 WHERE user_id = ?")},
		{name: "a token-exchange session after auth.api_tokens was turned off",
			signIn: func(t *testing.T, p *pushApp, userID int64) string {
				return createTokenExchangeSession(p.app.DB, userID, "ada@example.com", "", time.Hour, "")
			},
			refuse: func(t *testing.T, p *pushApp, _ int64, _ string) { p.app.Design.Auth["api_tokens"] = "false" }},
	}
}

// For every way getSession comes to refuse a session, the device that
// session bound receives nothing of the notification: one stored after the
// refusal is not queued, and a message queued while the session was still
// accepted is not sent. The one exception is a session refused for the idle
// timeout and nothing else: its device is sent the idle notice, which holds
// no content, in place of the notification, whether the notification was
// queued before or after the session went idle. Each state is shown to be
// one the real session check refuses, through a handler that calls it.
func TestWebPushDeliversOnlyWhileTheSessionWouldBeAccepted(t *testing.T) {
	for _, tc := range pushRefusedSessions() {
		t.Run(tc.name, func(t *testing.T) {
			p := newPushApp(t, "true")
			p.app.Design.Auth = map[string]string{}
			for key, value := range tc.auth {
				if key == "hipaa" {
					p.app.Design.Compliance = complianceHIPAA // 15 minutes without auth.idle_timeout
					continue
				}
				p.app.Design.Auth[key] = value
			}
			EnsureMFAColumns(p.app.DB)
			_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
			if tc.signIn != nil {
				token = tc.signIn(t, p, userID)
			}
			device := newPushDevice(t, p.svc, "ada-laptop")
			p.subscribe(t, token, device)
			if code, _ := p.call(t, "GET", "/api/_push/config", token, nil); code != http.StatusOK {
				t.Fatalf("fixture: the session is not accepted to begin with (%d)", code)
			}
			if got := p.notify(t, userID, "While signed in", "", ""); len(got) != 1 {
				t.Fatalf("fixture: %d message(s) while the session is accepted, want 1", len(got))
			}

			// A message is queued while the session is accepted; the sender
			// is stopped, so it waits.
			unregisterWebPushApp(p.app.DB)
			id, _, err := insertNotification(context.Background(), p.app.DB, userID, 0, "Payroll run 14 approved", "Net 48,210.00", "info", "/payroll/14")
			if err != nil {
				t.Fatal(err)
			}
			pushExec(t, p.app, `INSERT INTO _benmore_push_outbox (notification_id, channel, device_id, created_at)
				SELECT ?, 'web', id, ? FROM _benmore_push_subscriptions`, id, time.Now().UnixMilli())
			if p.queued(t) != 1 {
				t.Fatalf("fixture: %d message(s) queued, want 1", p.queued(t))
			}

			tc.refuse(t, p, userID, token)

			// Send time: the sender starts, finds the message and does not send it.
			RegisterWebPushRoutes(http.NewServeMux(), p.app)
			waitWebPushDeliveries(p.app.DB)
			got := p.svc.take()
			switch {
			case tc.idleOnly && len(got) == 1:
				// Queued with the session active, sent after it went idle.
				wantIdleNotice(t, device.read(t, got[0]))
			case tc.idleOnly:
				t.Errorf("%d message(s) for a device whose session is only idle, want the one idle notice", len(got))
			case len(got) != 0:
				t.Errorf("a message queued before the session was refused was sent: %v", device.read(t, got[0]))
			}
			if p.queued(t) != 0 {
				t.Errorf("%d message(s) kept for a device whose session is refused", p.queued(t))
			}

			// Queue time: with the sender stopped again, a notification stored
			// now leaves nothing in the queue.
			webPushStateFor(p.app.DB).closed.Store(true)
			if _, err := CreateNotification(p.app.DB, userID, "After the refusal", "", "info", ""); err != nil {
				t.Fatal(err)
			}
			wantQueued := 0
			if tc.idleOnly {
				wantQueued = 1
			}
			if p.queued(t) != wantQueued {
				t.Errorf("%d message(s) queued for a device whose session is refused, want %d", p.queued(t), wantQueued)
			}

			// And this is a state the session check itself refuses. Asked
			// last: for an idle session this request is what ends the row, and
			// delivery must have stopped before that, on its own.
			if code, _ := p.call(t, "GET", "/api/_push/config", token, nil); code != http.StatusUnauthorized {
				t.Fatalf("fixture: the session's own credential still answers %d; this is not a refused state", code)
			}
		})
	}
}

// Sending a push is not activity. A device keeps receiving while its
// session is inside auth.idle_timeout, the session's last activity stays
// where the person's own last request left it, and the session then goes
// idle on schedule; delivery stops there without ending the row (the
// holder's next request does that).
func TestWebPushDeliveryIsNotActivityForAnIdleSession(t *testing.T) {
	p := newPushApp(t, "true")
	p.app.Design.Auth = map[string]string{"idle_timeout": "15m"}
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "ada-laptop")
	p.subscribe(t, token, device)
	lastSeen := func() int64 {
		t.Helper()
		var v int64
		if err := p.app.DB.QueryRow("SELECT COALESCE(last_seen_at, 0) FROM _benmore_sessions WHERE user_id = ?", userID).Scan(&v); err != nil {
			t.Fatalf("the session row is gone: %v", err)
		}
		return v
	}

	// Ten minutes since the person's last request: a request now would
	// count as activity and move last_seen_at. Deliveries must not.
	tenMinutesAgo := time.Now().Unix() - 600
	pushExec(t, p.app, "UPDATE _benmore_sessions SET last_seen_at = ? WHERE user_id = ?", tenMinutesAgo, userID)
	for range 5 {
		if got := p.notify(t, userID, "Still inside the timeout", "", ""); len(got) != 1 {
			t.Fatalf("%d message(s) for a session inside its idle timeout, want 1", len(got))
		}
	}
	if got := lastSeen(); got != tenMinutesAgo {
		t.Fatalf("five deliveries moved the session's last activity by %d second(s): a push must not keep an idle session alive", got-tenMinutesAgo)
	}

	// Sixteen minutes: idle. The device gets the idle notice, and the row is
	// neither touched nor ended: the holder's next request does that.
	sixteenMinutesAgo := time.Now().Unix() - 960
	pushExec(t, p.app, "UPDATE _benmore_sessions SET last_seen_at = ? WHERE user_id = ?", sixteenMinutesAgo, userID)
	for range 3 {
		got := p.notify(t, userID, "Past the timeout", "Net 48,210.00", "/payroll/14")
		if len(got) != 1 {
			t.Fatalf("%d message(s) for a session idle past its timeout, want the idle notice", len(got))
		}
		wantIdleNotice(t, device.read(t, got[0]))
	}
	if got := lastSeen(); got != sixteenMinutesAgo {
		t.Fatalf("idle notices moved the session's last activity by %d second(s)", got-sixteenMinutesAgo)
	}
	if code, _ := p.call(t, "GET", "/api/_push/config", token, nil); code != http.StatusUnauthorized {
		t.Fatalf("the idle session's credential answers %d, want 401", code)
	}
}

// The idle notice is bounded and belongs to idle sessions only. It is sent
// for 30 days after the session's last activity and not after; an expired
// session gets nothing however recently it was used; and an app with no idle
// timeout is unchanged, whatever its sessions' last activity: the device
// gets the notification itself.
func TestWebPushIdleNoticeIsBoundedAndOnlyForIdleSessions(t *testing.T) {
	const day = int64(86400)
	p := newPushApp(t, "true")
	p.app.Design.Auth = map[string]string{"idle_timeout": "15m"}
	_, token, userID := loginTestUserAs(p.app, "ada@example.com", "user", false)
	device := newPushDevice(t, p.svc, "ada-laptop")
	p.subscribe(t, token, device)
	// A session that outlives the bound, as under a long auth.session_duration.
	pushExec(t, p.app, "UPDATE _benmore_sessions SET expires_at = datetime('now', '+300 days') WHERE user_id = ?", userID)
	idleFor := func(seconds int64) []pushServiceRequest {
		t.Helper()
		pushExec(t, p.app, "UPDATE _benmore_sessions SET last_seen_at = ? WHERE user_id = ?", time.Now().Unix()-seconds, userID)
		return p.notify(t, userID, "Payroll run 14 approved", "Net 48,210.00", "/payroll/14")
	}

	if got := idleFor(14 * 60); len(got) != 1 || device.read(t, got[0])["title"] != "Payroll run 14 approved" || device.read(t, got[0])["url"] != "/payroll/14" {
		t.Fatalf("a session inside its idle timeout did not get the notification itself (%d message(s))", len(got))
	}
	for _, seconds := range []int64{16 * 60, day, 29 * day} {
		got := idleFor(seconds)
		if len(got) != 1 {
			t.Fatalf("idle for %ds: %d message(s), want the idle notice", seconds, len(got))
		}
		wantIdleNotice(t, device.read(t, got[0]))
	}
	if pushIdleNoticeMaxIdle != 30*24*time.Hour {
		t.Fatalf("the idle notice is sent for %v; this test and the reference say 30 days", pushIdleNoticeMaxIdle)
	}
	for _, seconds := range []int64{30*day + 60, 31 * day, 200 * day} {
		if got := idleFor(seconds); len(got) != 0 || p.queued(t) != 0 {
			t.Fatalf("idle for %d days: %d message(s) sent, %d queued; nothing is sent past 30 days", seconds/day, len(got), p.queued(t))
		}
	}
	if n := p.subscriptions(t); n != 1 {
		t.Fatalf("delivery removed the device of a long-idle session (%d left)", n)
	}
	var sessions int
	p.app.DB.QueryRow("SELECT COUNT(*) FROM _benmore_sessions WHERE user_id = ?", userID).Scan(&sessions)
	if sessions != 1 {
		t.Fatalf("delivery ended the idle session row (%d left); only its holder's next request does", sessions)
	}
	// The session's own expiry comes first when it is sooner than the bound.
	pushExec(t, p.app, "UPDATE _benmore_sessions SET expires_at = datetime('now', '-1 minute') WHERE user_id = ?", userID)
	if got := idleFor(16 * 60); len(got) != 0 {
		t.Fatalf("an expired session that went idle 16 minutes ago was sent %d message(s)", len(got))
	}

	// No idle timeout: last activity decides nothing.
	plain := newPushApp(t, "true")
	_, token, userID = loginTestUserAs(plain.app, "ada@example.com", "user", false)
	device = newPushDevice(t, plain.svc, "ada-laptop")
	plain.subscribe(t, token, device)
	pushExec(t, plain.app, "UPDATE _benmore_sessions SET last_seen_at = ? WHERE user_id = ?", time.Now().Unix()-60*day, userID)
	got := plain.notify(t, userID, "Invoice paid", "ACME paid invoice 1042", "/invoices/1042")
	if len(got) != 1 {
		t.Fatalf("an app without an idle timeout: %d message(s), want 1", len(got))
	}
	payload := device.read(t, got[0])
	if payload["title"] != "Invoice paid" || payload["body"] != "ACME paid invoice 1042" || payload["url"] != "/invoices/1042" || payload["type"] != "success" || payload["id"] == nil || payload["tag"] != nil {
		t.Fatalf("an app without an idle timeout was sent %v, want the notification as before", payload)
	}
}

// pushSessionCheckReturns is how many ways each function on a request's
// path to its session has to answer "no session" (a return of nil or false,
// or of sessionLookupEnded or sessionTenantUndecided). The last two are a
// lookup that ended with its request or a tenant read that failed: they say
// nothing about the session itself, so delivery has nothing to follow, but
// they are counted so a new one is looked at. They are counted because push delivery does
// not run these functions: it asks storedSessionStateOf, which runs the
// stored-session load, sessionIdleVerdict and sessionAppGate, the functions
// these delegate their decisions to.
var pushSessionCheckReturns = map[string]map[string]int{
	"auth_sessions.go": {
		"getSession":               1,
		"requestCredentialSession": 0,
		"presentedRequestSession":  2,
		"resolveRequestSession":    7,
	},
	"auth_idle.go": {
		"getAppSession":      1,
		"sessionWithinIdle":  3,
		"sessionIdleVerdict": 0,
	},
}

// A new reason to refuse a session must stop its device's notifications
// too. That holds by construction for a reason added where the decisions
// live (loadStoredSessionChecked, sessionIdleVerdict, sessionAppGate): push
// delivery calls those. This test fails when one is added beside them, in a
// function only a request runs.
func TestWebPushSessionRuleCoversEveryRefusal(t *testing.T) {
	for file, want := range pushSessionCheckReturns {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if _, tracked := want[fn.Name.Name]; !tracked {
				continue
			}
			got[fn.Name.Name] = 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				ret, ok := n.(*ast.ReturnStmt)
				if !ok || len(ret.Results) == 0 {
					return true
				}
				switch v := ret.Results[0].(type) {
				case *ast.Ident:
					if v.Name == "nil" || v.Name == "false" {
						got[fn.Name.Name]++
					}
				case *ast.CallExpr:
					if name, ok := v.Fun.(*ast.Ident); ok && (name.Name == "sessionLookupEnded" || name.Name == "sessionTenantUndecided") {
						got[fn.Name.Name]++
					}
				}
				return true
			})
		}
		for name, n := range want {
			found, present := got[name]
			if !present {
				t.Errorf("%s: %s is gone or renamed. Push delivery relies on the session check being made of the functions listed in pushSessionCheckReturns; update the list and make sure storedSessionStateOf still runs every refusal.", file, name)
				continue
			}
			if found != n {
				t.Errorf("%s: %s now has %d way(s) to answer \"no session\", this test knows %d.\n"+
					"If a reason to refuse a session was added or removed here, push delivery must follow: a device may receive only while its session would be accepted.\n"+
					"Put the decision where storedSessionStateOf runs it (loadStoredSessionChecked, sessionIdleVerdict or sessionAppGate), add the state to pushRefusedSessions, then update the count.",
					file, name, found, n)
			}
		}
	}
}
