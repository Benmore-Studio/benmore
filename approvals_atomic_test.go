//go:build !cli

package main

import (
	"database/sql"
	"net/http"
	"testing"
)

// membershipFaultView turns the plain table `members` into a view over
// members_rows whose reads fail at run time ("integer overflow": not a
// cancellation, not a missing table) while the returned switch is on.
// Nothing else in the database is affected.
func membershipFaultView(t *testing.T, db *sql.DB) (fault func(on bool)) {
	t.Helper()
	mustExec(t, db, "ALTER TABLE members RENAME TO members_rows")
	mustExec(t, db, "CREATE TABLE members_fault (broken INTEGER NOT NULL)")
	mustExec(t, db, "INSERT INTO members_fault (broken) VALUES (0)")
	mustExec(t, db, `CREATE VIEW members AS SELECT m.* FROM members_rows m
		WHERE (SELECT CASE WHEN broken = 1 THEN abs(-9223372036854775808) ELSE 0 END FROM members_fault) = 0`)
	return func(on bool) {
		t.Helper()
		v := 0
		if on {
			v = 1
		}
		mustExecArgs(t, db, "UPDATE members_fault SET broken = ?", v)
	}
}

func approvalRows(t *testing.T, app *App) (n int, approver sql.NullInt64) {
	t.Helper()
	if err := app.DB.QueryRow("SELECT COUNT(*), MAX(approver_id) FROM _benmore_approvals").Scan(&n, &approver); err != nil {
		t.Fatal(err)
	}
	return n, approver
}

// approvalsAtomicApp is the two-tenant approvals app with a requester whose
// session needs no membership read (an admin who works in org-a), so a fault
// on the membership table fails only the approver's side of a request.
func approvalsAtomicApp(t *testing.T) (*App, *http.ServeMux, string, func(bool)) {
	t.Helper()
	app, mux, tokens := approvalsTenantApp(t)
	fault := membershipFaultView(t, app.DB)
	mustExecArgs(t, app.DB, "UPDATE _benmore_sessions SET group_id = 'org-a' WHERE id = ?", sessionStorageKey(tokens["boss"]))
	return app, mux, tokens["boss"], fault
}

// A request, who it is bound to and that person's notification are stored
// together or not at all. The request used to be inserted first and bound
// afterwards: a bind that failed (here, the approver's membership cannot be
// read) answered an error and left a pending request nobody was told about,
// which a retry then found and returned as if it were complete.
func TestApprovalRequestIsStoredWithItsApproverOrNotAtAll(t *testing.T) {
	app, mux, boss, fault := approvalsAtomicApp(t)
	const approver = "aappr@example.com"

	fault(true)
	if code, body, _ := approvalRequest(t, mux, boss, "purchase_requests", "1", approver, "Forklift"); code < 500 {
		t.Fatalf("a request whose approver could not be checked answered %d %s, want a server error", code, body)
	}
	if n, _ := approvalRows(t, app); n != 0 {
		t.Errorf("the failed request left %d approval row(s) behind", n)
	}
	if n := approvalNotifications(t, app, approver); n != 0 {
		t.Errorf("the failed request notified the approver %d time(s)", n)
	}

	// The retry, with the database reading again, starts clean.
	fault(false)
	code, _, id := approvalRequest(t, mux, boss, "purchase_requests", "1", approver, "Forklift")
	if code != http.StatusOK || id == 0 {
		t.Fatalf("retry: %d id=%d", code, id)
	}
	n, bound := approvalRows(t, app)
	if n != 1 || !bound.Valid || bound.Int64 != 2 { // aappr is user 2
		t.Errorf("after the retry: %d approval row(s), approver_id %v; want one row bound to the approver", n, bound)
	}
	if got := approvalNotifications(t, app, approver); got != 1 {
		t.Errorf("after the retry the approver has %d notification(s), want 1", got)
	}
	// A double submit returns the same request and tells nobody again.
	if code, _, again := approvalRequest(t, mux, boss, "purchase_requests", "1", approver, "Forklift"); code != http.StatusOK || again != id {
		t.Errorf("double submit: %d id=%d, want the stored request %d", code, again, id)
	}
	if n, _ := approvalRows(t, app); n != 1 || approvalNotifications(t, app, approver) != 1 {
		t.Errorf("double submit stored or notified again: %d row(s), %d notification(s)", n, approvalNotifications(t, app, approver))
	}
	// And that request is the approver's to decide.
	if rec := approvalDecide(t, mux, CreateSession(app.DB, 2, approver, "", app.SessionDuration), id, "approved"); rec.Code != http.StatusOK {
		t.Errorf("the bound approver could not decide: %d %s", rec.Code, rec.Body.String())
	}
}

// A pending request an earlier build left without its approver (inserted,
// then the bind failed) is completed by the next identical submit, once, or
// that submit fails: it is never answered as a finished request while the
// approver has not been told.
func TestApprovalLeftUnboundIsCompletedOrRefused(t *testing.T) {
	app, mux, boss, fault := approvalsAtomicApp(t)
	const approver = "aappr@example.com"
	res, err := app.DB.Exec(`INSERT INTO _benmore_approvals (table_name, row_id, requested_by, requested_email, approver_email, title)
		VALUES ('purchase_requests', '1', 4, 'boss@example.com', ?, 'Forklift')`, approver) // boss is user 4
	if err != nil {
		t.Fatal(err)
	}
	left, _ := res.LastInsertId()

	fault(true)
	if code, body, _ := approvalRequest(t, mux, boss, "purchase_requests", "1", approver, "Forklift"); code < 500 {
		t.Errorf("an unbound request whose approver could not be checked was answered %d %s, want a server error", code, body)
	}
	if _, bound := approvalRows(t, app); bound.Valid || approvalNotifications(t, app, approver) != 0 {
		t.Errorf("the failed attempt bound (%v) or notified", bound)
	}

	fault(false)
	for attempt := 1; attempt <= 2; attempt++ {
		code, _, id := approvalRequest(t, mux, boss, "purchase_requests", "1", approver, "Forklift")
		if code != http.StatusOK || id != left {
			t.Fatalf("attempt %d: %d id=%d, want the stored request %d", attempt, code, id, left)
		}
		n, bound := approvalRows(t, app)
		if n != 1 || !bound.Valid || bound.Int64 != 2 {
			t.Errorf("attempt %d: %d row(s), approver_id %v; want the one request bound to the approver", attempt, n, bound)
		}
		if got := approvalNotifications(t, app, approver); got != 1 {
			t.Errorf("attempt %d: the approver has %d notification(s), want exactly 1", attempt, got)
		}
	}

	// A request that names an account outside the record's tenant stays
	// unbound by design and is still answered: that says nothing about the
	// account, and nobody is notified.
	code, _, id := approvalRequest(t, mux, boss, "purchase_requests", "1", "bappr@example.com", "Forklift")
	if code != http.StatusOK || id == 0 || id == left {
		t.Fatalf("request to an outside account: %d id=%d", code, id)
	}
	var outside sql.NullInt64
	if err := app.DB.QueryRow("SELECT approver_id FROM _benmore_approvals WHERE id = ?", id).Scan(&outside); err != nil || outside.Valid {
		t.Errorf("an account outside the tenant was bound: %v %v", outside, err)
	}
	if n := approvalNotifications(t, app, "bappr@example.com"); n != 0 {
		t.Errorf("an account outside the tenant was notified %d time(s)", n)
	}
}
