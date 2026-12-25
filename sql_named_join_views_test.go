//go:build !cli

package main

import (
	"context"
	"database/sql"
	"html"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
)

// The engine fact behind the view rule: SQLite compiles a view's text when a
// statement reads the view, and the condition of a join by column name in that
// text reads its columns without asking the authorizer, exactly as one written
// in the statement does (from SQLite 3.54 the value a FULL named join returns
// is asked about, here as there). The statement that reads the view holds no join to find. A
// view that reads the table by name is reported, also when the statement
// joins the view by column name: only the text that holds the join matters.
func TestNamedJoinInsideAViewIsNotReportedToTheAuthorizer(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mustExec(t, db, `CREATE TABLE denied_rows(id INTEGER PRIMARY KEY, secret TEXT);
		INSERT INTO denied_rows VALUES (1, 'kept-from-the-caller');
		CREATE VIEW joined_view AS SELECT g.secret FROM (SELECT 'kept-from-the-caller' AS secret) g JOIN denied_rows USING (secret);
		CREATE VIEW full_joined_view AS SELECT secret FROM (SELECT NULL AS secret WHERE 0) g FULL JOIN denied_rows USING (secret);
		CREATE VIEW outer_view AS SELECT secret FROM joined_view;
		CREATE VIEW plain_view AS SELECT secret FROM denied_rows`)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	asked := 0
	if err := conn.Raw(func(raw any) error {
		mustSQLiteConn(raw).RegisterAuthorizer(func(action int, table, _, _ string) int {
			if action == sqlite3.SQLITE_READ && table == "denied_rows" {
				asked++
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer conn.Raw(func(raw any) error { restoreConnAuthorizer(mustSQLiteConn(raw)); return nil })
	read := func(statement string) (string, error) {
		var value sql.NullString
		err := conn.QueryRowContext(ctx, statement).Scan(&value)
		return value.String, err
	}
	for name, statement := range map[string]string{
		"a view that holds the join":         `SELECT secret FROM joined_view`,
		"a view that reads that view":        `SELECT secret FROM outer_view`,
		"an expression over the view":        `SELECT substr(secret, 1) FROM joined_view`,
		"the view under another name (CTE)":  `WITH c AS (SELECT secret AS s FROM outer_view) SELECT s FROM c`,
		"the view in a scalar subquery":      `SELECT (SELECT secret FROM joined_view)`,
		"the view named with its schema":     `SELECT secret FROM main."JOINED_VIEW"`,
		"the view named as a string literal": `SELECT secret FROM 'joined_view'`,
	} {
		asked = 0
		value, err := read(statement)
		if err != nil || value != "kept-from-the-caller" || asked != 0 {
			t.Errorf("%s: value=%q err=%v asked=%d; SQLite now reports this read, revisit sql_named_join.go", name, value, err, asked)
		}
	}
	// A view that reads the table by name is compiled like a subquery: the
	// authorizer is asked, whatever the statement around it does. So is the
	// value a FULL named join in a view returns, from SQLite 3.54.
	for name, statement := range map[string]string{
		"a view that holds a FULL join":     `SELECT secret FROM full_joined_view`,
		"a plain view":                      `SELECT secret FROM plain_view`,
		"a plain view joined by column":     `SELECT g.secret FROM (SELECT 'kept-from-the-caller' AS secret) g JOIN plain_view USING (secret)`,
		"a plain view in a FULL named join": `SELECT secret FROM (SELECT NULL AS secret WHERE 0) g FULL JOIN plain_view USING (secret)`,
	} {
		asked = 0
		if value, err := read(statement); err == nil || asked == 0 {
			t.Errorf("%s: value=%q err=%v asked=%d, want the read denied", name, value, err, asked)
		}
	}
}

func TestSQLNamedJoinTouchesThroughViews(t *testing.T) {
	views := map[string][]string{
		"otp_codes":   {`CREATE VIEW otp_codes AS SELECT code FROM (SELECT NULL AS code WHERE 0) g FULL JOIN _benmore_otp USING (code)`},
		"codes_again": {`CREATE VIEW codes_again AS SELECT code FROM "OTP_CODES"`},
		"pairs":       {`CREATE VIEW pairs AS SELECT a.id FROM notes a NATURAL JOIN tags b`},
		"sessions_on": {`CREATE VIEW sessions_on AS SELECT s.user_id FROM notes n JOIN _benmore_sessions s ON s.user_id = n.id`},
		"loop_a":      {`CREATE VIEW loop_a AS SELECT * FROM loop_b`},
		"loop_b":      {`CREATE VIEW loop_b AS SELECT * FROM loop_a`},
		// Two views of one name (main and temp): either may be the one read.
		"shadowed": {`CREATE VIEW shadowed AS SELECT 1 AS n`, `CREATE VIEW shadowed AS SELECT id FROM _benmore_users NATURAL JOIN notes`},
	}
	for statement, want := range map[string]string{
		`SELECT code FROM otp_codes`:                                    "_benmore_otp",
		`SELECT code FROM "Otp_Codes"`:                                  "_benmore_otp",
		`SELECT code FROM [otp_codes]`:                                  "_benmore_otp",
		`SELECT code FROM 'otp_codes'`:                                  "_benmore_otp",
		`SELECT code FROM main.otp_codes AS c`:                          "_benmore_otp",
		`WITH c AS (SELECT code AS x FROM codes_again) SELECT x FROM c`: "_benmore_otp",
		`SELECT n FROM shadowed`:                                        "_benmore_users",
		`SELECT id FROM pairs`:                                          "",
		`SELECT user_id FROM sessions_on`:                               "",
		`SELECT * FROM loop_a`:                                          "",
		`SELECT title FROM notes`:                                       "",
		// The statement's own join, as before.
		`SELECT code FROM _benmore_otp a FULL JOIN _benmore_otp b USING (code)`: "_benmore_otp",
		// A join in the statement does not make a view's reported reads a
		// refusal: the view text that names the table holds no such join.
		`SELECT n.id FROM notes n JOIN sessions_on USING (id)`: "",
	} {
		if got, _ := sqlNamedJoinTouchesIn(sqlTextsRead(statement, views), sqlNamesFrameworkTable); got != want {
			t.Errorf("%s: touches %q, want %q", statement, got, want)
		}
	}
	for statement, want := range map[string]bool{
		`SELECT code FROM otp_codes`:   true,
		`SELECT code FROM codes_again`: true,
		`SELECT id FROM pairs`:         false,
		`SELECT title FROM notes`:      false,
	} {
		if got := sqlNamedFullJoinIn(sqlTextsRead(statement, views)); got != want {
			t.Errorf("%s: full named join = %t, want %t", statement, got, want)
		}
	}
}

// A page's authored SQL: the hidden column, the read audit and the field
// masks follow what the statement read, and a view whose text joins by
// column name reads without being reported.
func TestPageQueryRefusesViewsThatJoinProtectedTablesByName(t *testing.T) {
	pages := map[string]string{
		"hidden.html":  legacyQueryPage("", "SELECT api_key FROM company_keys"),
		"renamed.html": legacyQueryPage("", "SELECT k AS shown FROM company_keys_again"),
		"audit.html":   legacyQueryPage("", "SELECT label FROM project_probe"),
		"plain.html":   legacyQueryPage("", "SELECT label FROM region_labels"),
		"on.html":      legacyQueryPage("", "SELECT name FROM project_names ORDER BY name"),
	}
	app := legacyQueryApp(t, pages)
	crudScopeMustExec(t, app.DB, "ALTER TABLE companies ADD COLUMN api_key TEXT")
	crudScopeMustExec(t, app.DB, "UPDATE companies SET api_key='must-stay-hidden'")
	crudScopeMustExec(t, app.DB, "CREATE TABLE regions(id INTEGER PRIMARY KEY, label TEXT); INSERT INTO regions VALUES (1, 'north')")
	crudScopeMustExec(t, app.DB, "CREATE TABLE region_notes(id INTEGER PRIMARY KEY, note TEXT); INSERT INTO region_notes VALUES (1, 'n')")
	crudScopeMustExec(t, app.DB, `CREATE VIEW company_keys AS SELECT api_key FROM (SELECT NULL AS api_key WHERE 0) g FULL JOIN companies USING (api_key)`)
	crudScopeMustExec(t, app.DB, `CREATE VIEW company_keys_again AS SELECT api_key AS k FROM company_keys`)
	crudScopeMustExec(t, app.DB, `CREATE VIEW project_probe AS SELECT g.label FROM (SELECT 1 AS company_id, 'a project of company one exists' AS label) g JOIN projects USING (company_id)`)
	crudScopeMustExec(t, app.DB, `CREATE VIEW region_labels AS SELECT r.label FROM regions r JOIN region_notes USING (id)`)
	crudScopeMustExec(t, app.DB, `CREATE VIEW project_names AS SELECT p.name FROM projects p JOIN companies c ON c.id = p.company_id`)
	for i := range app.Tables {
		if app.Tables[i].Name == "companies" {
			var err error
			if app.Tables[i].Columns, err = GetTableColumns(app.DB, "companies"); err != nil {
				t.Fatal(err)
			}
		}
	}
	app.Design = &DesignConfig{Auth: map[string]string{"read_audit": "projects"}}
	InitReadAudit(app, false)
	mux := buildAppMux(app, false, legacyQueryBaseURL)
	viewer, uid := tenantMember(t, app, "viewer@example.com", "user", 1, "viewer")
	audited := func() int {
		t.Helper()
		FlushReadAudit(app)
		var n int
		if err := app.DB.QueryRow("SELECT count(*) FROM _benmore_read_audit WHERE table_name='projects' AND user_id=? AND query_type='page_query'", uid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, name := range []string{"hidden", "renamed", "audit"} {
		before := audited()
		w := ssrGet(mux, "/"+name, viewer)
		body := html.UnescapeString(w.Body.String())
		for _, secret := range []string{"must-stay-hidden", "a project of company one exists"} {
			if strings.Contains(body, secret) {
				t.Errorf("%s: answered %q: %d %s", name, secret, w.Code, body)
			}
		}
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s: status %d, want the query refused: %s", name, w.Code, body)
		}
		if after := audited(); after != before {
			t.Errorf("%s: a refused query wrote %d read-audit row(s)", name, after-before)
		}
	}
	_, _, err := runPageQuery(context.Background(), app, nil, nil, newPageQueryPolicy(app, nil, nil, false), "SELECT label FROM project_probe")
	if err == nil || !strings.Contains(err.Error(), "write the join with ON") || !strings.Contains(err.Error(), "projects") || !strings.Contains(err.Error(), "view") {
		t.Errorf("refusal = %v", err)
	}
	// A view over tables nothing applies to, and a view that joins a
	// protected table with ON (reported, so audited), are answered.
	if rows := legacyQueryRows(t, mux, "/plain", viewer); len(rows) != 1 || rows[0]["label"] != "north" {
		t.Errorf("view over unprotected tables: %v", rows)
	}
	before := audited()
	if rows := legacyQueryRows(t, mux, "/on", viewer); len(rows) != 2 {
		t.Errorf("view with ON: %v", rows)
	}
	if after := audited(); after != before+1 {
		t.Errorf("view with ON wrote %d read-audit row(s), want 1", after-before)
	}
}
