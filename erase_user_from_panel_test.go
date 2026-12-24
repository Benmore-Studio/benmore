//go:build !cli

package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Deleting an account in the admin panel erases it: nothing it could sign in
// with is left, its app-added columns are emptied, the rows other tables keep
// for it stay valid, and the record names the admin and not the account.
func TestAdminPanelDeleteErasesTheAccount(t *testing.T) {
	f := newAdminFrameworkFixture(t)
	db := f.app.DB
	mustExec(t, db, `ALTER TABLE _benmore_users ADD COLUMN home_address TEXT`)
	mustExec(t, db, `ALTER TABLE _benmore_users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'`)
	mustExec(t, db, `INSERT INTO _benmore_users (username, email, phone, first_name, home_address, plan) VALUES ('leaver', 'leaver@example.com', '+15550100', 'Lee', '1 Elm Street', 'gold')`)
	var id int64
	if err := db.QueryRow("SELECT id FROM _benmore_users WHERE username='leaver'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	CreateSession(db, id, "leaver@example.com", "", time.Hour)
	mustExecArgs(t, db, `INSERT INTO _benmore_audit_log (action, table_name, row_id, user_id, user_email, new_values) VALUES ('update', '_benmore_users', ?, ?, 'leaver@example.com', '{"email":"leaver@example.com"}')`, fmt.Sprint(id), id)

	path := "/_admin/api/_benmore_users/delete/" + fmt.Sprint(id)
	if w, _ := f.post(path, url.Values{}); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT COUNT(*) FROM _benmore_sessions WHERE user_id=?", id); n != 0 {
		t.Errorf("%d sessions of the deleted account are left", n)
	}
	var row string
	if err := db.QueryRow(`SELECT username||'|'||COALESCE(email,'-')||'|'||COALESCE(phone,'-')||'|'||first_name||'|'||COALESCE(home_address,'-')||'|'||plan||'|'||(deactivated_at IS NOT NULL)
		FROM _benmore_users WHERE id=?`, id).Scan(&row); err != nil {
		t.Fatalf("the row other tables point at is gone: %v", err)
	}
	if !strings.HasPrefix(row, fmt.Sprintf("deleted-user-%d-", id)) || !strings.HasSuffix(row, "|-|-|Deleted|-|free|1") {
		t.Errorf("tombstone = %q", row)
	}
	if n := count("SELECT COUNT(*) FROM _benmore_audit_log WHERE action='account_purge' AND row_id=? AND user_id<>0 AND user_email<>''", fmt.Sprint(id)); n != 1 {
		t.Errorf("%d erasure rows name the admin, want 1", n)
	}
	if n := count("SELECT COUNT(*) FROM _benmore_audit_log WHERE instr(COALESCE(old_values,'')||COALESCE(new_values,'')||COALESCE(user_email,''), 'leaver@example.com')"); n != 0 {
		t.Errorf("%d audit rows still hold the address", n)
	}

	// The tombstone is an ordinary row: a second delete removes it.
	if w, _ := f.post(path, url.Values{}); w.Code != http.StatusOK || count("SELECT COUNT(*) FROM _benmore_users WHERE id=?", id) != 0 {
		t.Errorf("deleting the tombstone: %d %s", w.Code, w.Body.String())
	}
}
