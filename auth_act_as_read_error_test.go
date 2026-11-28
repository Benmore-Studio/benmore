//go:build !cli

package main

import (
	"net/http"
	"testing"
)

// POST /api/_auth/act_as checks that the tenant exists before the admin
// steps in. "No such tenant" is a read that found no row; a read that failed
// answered the same 404. It is a server error, as _switch_group answers, and
// nothing is written: no step-in on the session row, no audit row.
func TestActAsReadErrorStepsIntoNothing(t *testing.T) {
	f := newAdminAuditFixture(t, false)
	fault := membershipFaultView(t, f.app.DB)
	key := sessionStorageKey(f.sid)
	// The admin works in tenant 7, so the session itself needs no
	// membership read and still resolves while the table cannot be read.
	mustExecArgs(t, f.app.DB, "UPDATE _benmore_sessions SET group_id = '7' WHERE id = ?", key)
	actingAs := func() string {
		t.Helper()
		var g string
		if err := f.app.DB.QueryRow("SELECT COALESCE(acting_as_group, '') FROM _benmore_sessions WHERE id = ?", key).Scan(&g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	stepIn := func(group string) int {
		code, _ := f.call("POST", "/api/_auth/act_as", f.sid, map[string]string{"group_id": group, "password": accountAuditPassword})
		return code
	}

	if code := stepIn("999"); code != http.StatusNotFound {
		t.Fatalf("a tenant that does not exist answers %d, want 404", code)
	}
	fault(true)
	if code := stepIn("7"); code < 500 {
		t.Errorf("a step-in whose tenant could not be read answered %d, want a server error", code)
	}
	if g := actingAs(); g != "" {
		t.Errorf("the failed step-in wrote acting_as_group %q", g)
	}
	if rows := f.rows("act_as_start"); len(rows) != 0 {
		t.Errorf("the failed step-in wrote %d act_as_start audit row(s)", len(rows))
	}
	fault(false)
	if code := stepIn("7"); code != http.StatusOK || actingAs() != "7" {
		t.Errorf("step-in once the table reads again: %d, acting_as_group %q", code, actingAs())
	}
}
