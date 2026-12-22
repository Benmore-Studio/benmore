//go:build !cli

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func (f *supportFixture) supportEnds() []map[string]any {
	f.t.Helper()
	rows, err := QueryRows(f.app.DB, `SELECT user_id, user_email, table_name, row_id, json_extract(new_values,'$.reason') AS reason,
		json_extract(new_values,'$.impersonated_by') AS admin, json_extract(new_values,'$.target_user') AS target,
		CAST(strftime('%s', json_extract(new_values,'$.ended_at')) - strftime('%s', json_extract(new_values,'$.started_at')) AS INTEGER) AS seconds
		FROM _benmore_audit_log WHERE action='impersonate_end'`)
	if err != nil {
		f.t.Fatal(err)
	}
	return rows
}

// Every way a support session stops writes one row that says who was in whose
// account, why it stopped and for how long it ran.
func TestEverySupportSessionEndIsRecorded(t *testing.T) {
	exec := func(query string, args ...any) func(*supportFixture, string, string) {
		return func(f *supportFixture, _, _ string) { mustExecArgs(f.t, f.app.DB, query, args...) }
	}
	sweep := func(then func(*supportFixture, string, string)) func(*supportFixture, string, string) {
		return func(f *supportFixture, starter, support string) {
			then(f, starter, support)
			if err := sweepSessions(f.app.DB); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	revokeAll := func(admin bool) func(*supportFixture, string, string) {
		return func(f *supportFixture, _, _ string) {
			id := f.memberID
			if admin {
				id = f.adminID
			}
			tx, err := f.app.DB.Begin()
			if err != nil {
				f.t.Fatal(err)
			}
			defer tx.Rollback()
			if err := revokePasswordCredentials(tx, id); err != nil {
				f.t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		reason  sessionEndReason
		seconds int64
		end     func(f *supportFixture, starter, support string)
	}{
		{"ended by the admin", sessionEndedByAdmin, 600, func(f *supportFixture, _, support string) {
			if w := f.send(http.MethodPost, "/api/_auth/end-impersonation", support, false, "", ""); w.Code != http.StatusOK {
				f.t.Fatalf("end: %d %s", w.Code, w.Body.String())
			}
		}},
		{"signed out", sessionEndedSignOut, 600, func(f *supportFixture, _, support string) {
			f.send(http.MethodPost, f.app.Paths.Logout, support, false, "", "")
		}},
		{"the admin signed out", sessionEndedSignOut, 600, func(f *supportFixture, starter, _ string) {
			f.send(http.MethodPost, f.app.Paths.Logout, starter, true, "", "")
		}},
		{"the admin's sign-in was revoked", sessionEndedRevoked, 600, func(f *supportFixture, starter, _ string) {
			f.send(http.MethodDelete, "/api/_auth/sessions/"+sessionOpaqueID(sessionStorageKey(starter)), f.adminSignIn(), false, "", "")
		}},
		{"an operator revoked it", sessionEndedRevoked, 600, func(f *supportFixture, _, support string) {
			if n, err := revokeSessionByOperatorID(f.app.DB, support); err != nil || n != 1 {
				f.t.Fatalf("revoke: %d %v", n, err)
			}
		}},
		{"idle", sessionEndedIdle, 600, func(f *supportFixture, _, support string) {
			f.app.Design = &DesignConfig{Auth: map[string]string{"idle_timeout": "5m"}}
			if f.signedInAs(support) != "" {
				f.t.Fatal("fixture: the session is not idle")
			}
		}},
		// It ran for eight of the ten minutes: the cleanup came later.
		{"expired", sessionEndedExpired, 480, sweep(exec("UPDATE _benmore_sessions SET expires_at=datetime('now','-2 minutes') WHERE is_impersonation=1"))},
		{"the admin's sign-in expired", sessionEndedExpired, 480, sweep(exec("UPDATE _benmore_sessions SET expires_at=datetime('now','-2 minutes') WHERE is_impersonation=0"))},
		{"the admin was demoted", sessionEndedAdminAccessEnded, 600, sweep(exec("UPDATE _benmore_users SET role='user' WHERE role='admin'"))},
		{"the app deleted the admin's sign-in", sessionEndedRevoked, 600, sweep(exec("DELETE FROM _benmore_sessions WHERE is_impersonation=0"))},
		{"the admin's password changed", sessionEndedCredentials, 600, revokeAll(true)},
		{"the customer's password changed", sessionEndedCredentials, 600, revokeAll(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSupportFixture(t)
			starter := f.adminSignIn()
			support := f.startSupport(starter, false)
			mustExec(t, f.app.DB, "UPDATE _benmore_sessions SET created_at=datetime('now','-10 minutes')")
			if err := sweepSessions(f.app.DB); err != nil || len(f.supportEnds()) != 0 {
				t.Fatalf("a live support session was swept: %v %v", err, f.supportEnds())
			}
			tc.end(f, starter, support)
			// Whatever comes after finds nothing left to record.
			if err := sweepSessions(f.app.DB); err != nil {
				t.Fatal(err)
			}
			ends := f.supportEnds()
			if len(ends) != 1 {
				t.Fatalf("%d rows record the end: %v", len(ends), ends)
			}
			e := ends[0]
			if toInt64(e["user_id"]) != f.adminID || e["user_email"] != supportAdminEmail || e["admin"] != supportAdminEmail || e["target"] != supportMemberEmail ||
				e["table_name"] != "_benmore_users" || e["row_id"] != strconv.FormatInt(f.memberID, 10) || e["reason"] != string(tc.reason) {
				t.Fatalf("recorded %v", e)
			}
			if got := toInt64(e["seconds"]); got < tc.seconds-1 || got > tc.seconds+20 {
				t.Fatalf("recorded a visit of %d seconds, want about %d", got, tc.seconds)
			}
			if f.signedInAs(support) != "" {
				t.Fatal("the support session still signs in")
			}
		})
	}
}

func TestOnlySupportSessionsRecordAnEnd(t *testing.T) {
	f := newSupportFixture(t)
	own := f.memberSignIn()
	tooling := createDelegatedSession(f.app.DB, f.memberID, supportMemberEmail, "", time.Hour)
	for _, token := range []string{own, tooling} {
		if err := deleteSessionFromDB(f.app.DB, token); err != nil || f.signedInAs(token) != "" {
			t.Fatalf("not signed out: %v", err)
		}
	}
	if ends := f.supportEnds(); len(ends) != 0 {
		t.Fatalf("recorded %v", ends)
	}
}

// Two ends of one support session at once record it once.
func TestSupportSessionEndIsRecordedOnceWhenEndedTwice(t *testing.T) {
	f := newSupportFixture(t)
	starter := f.adminSignIn()
	support := f.startSupport(starter, false)
	var wg sync.WaitGroup
	for _, token := range []string{support, starter, support, starter} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := deleteSessionFromDB(f.app.DB, token); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ends := f.supportEnds(); len(ends) != 1 {
		t.Fatalf("%d rows record one end: %v", len(ends), ends)
	}
}

// A session row deleted any other way would take the end of a support session
// with it unrecorded.
func TestSessionRowsAreDeletedThroughEndSessions(t *testing.T) {
	allowed := map[string]int{
		"support_session_end.go": 2, // endSessions itself
		"account_purge.go":       2, // recorded before the account's identity is erased
	}
	direct := regexp.MustCompile("(?i)DELETE FROM (main\\.)?\"?_benmore_sessions")
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 100 {
		t.Fatalf("source files: %d, %v", len(files), err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(direct.FindAll(src, -1)); n != allowed[name] {
			t.Errorf("%s deletes session rows directly in %d places, want %d: use endSessions", name, n, allowed[name])
		}
	}
}
