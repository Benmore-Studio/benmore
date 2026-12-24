//go:build !cli

package main

import (
	"strings"
	"testing"
)

func TestSQLUsesColumn(t *testing.T) {
	// invoices also has a note column; clients does not.
	sharedBy := func(table string) bool { return table == "invoices" }
	for query, want := range map[string]bool{
		"SELECT id, note FROM orders":                                                    true,
		`UPDATE "Orders" SET "Note" = :note WHERE id = :id`:                              true,
		"INSERT INTO orders (user_id, note) VALUES (:user_id, :n)":                       true,
		"SELECT o.note FROM clients c JOIN orders AS o ON o.client_id = c.id":            true,
		"SELECT note FROM clients, orders":                                               true,
		"SELECT orders.note, i.id FROM orders JOIN invoices i ON i.order_id = orders.id": true,
		"SELECT i.note FROM orders o JOIN invoices i ON i.order_id = o.id":               false,
		"SELECT note FROM orders o JOIN invoices i ON i.order_id = o.id":                 false,
		"SELECT note FROM invoices":                                                      false,
		"SELECT id FROM orders WHERE title = :note AND kind = 'note'":                    false,
		"SELECT id FROM orders WHERE title = {{note}}":                                   false,
		"SELECT title AS note FROM orders ORDER BY note":                                 false,
		"SELECT id FROM orders -- note":                                                  false,
		"SELECT id FROM orders; SELECT note FROM invoices":                               false,
		"SELECT id FROM reorders WHERE note = 1":                                         false,
	} {
		if got := sqlUsesColumn(query, "orders", "note", sharedBy); got != want {
			t.Errorf("%s: %v, want %v", query, got, want)
		}
	}
}

// A column that left schema.prisma stays in the database. SQL that still uses
// it is named with its file and step; a column nothing uses is not.
func TestCheckNamesSQLOnAColumnOnlyThisDatabaseHas(t *testing.T) {
	const flow = "on:\n  request: { method: POST, path: /api/close, auth: required }\njobs:\n  close:\n    steps:\n      - id: mark\n        run: sql\n        with:\n          query: UPDATE orders SET note = 'closed' WHERE id = 1\n"
	dir := t.TempDir()
	schema := func(fields string) string {
		return "model Order {\n  id Int @id @default(autoincrement())\n  title String?\n" + fields + "}\n"
	}
	writeTestFile(t, dir, "app.yaml", "site_name: Orders\n")
	writeTestFile(t, dir, "schema.prisma", schema("  note String?\n  spare String?\n"))
	writeTestFile(t, dir, "migrations/0001_rank.sql", "ALTER TABLE orders ADD COLUMN rank INTEGER;\n")
	writeTestFile(t, dir, "flows/close.yaml", flow)
	writeTestFile(t, dir, "hooks.yaml", "on_insert:\n  orders:\n    - sql: UPDATE orders SET note = 'new' WHERE id = {{id}}\n")
	writeTestFile(t, dir, "cron.yaml", "tidy:\n  schedule: \"@daily\"\n  sql: UPDATE orders SET rank = 0, title = 'x'\n")
	app, err := loadApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	app.Shutdown()
	uses := func() (out []CheckFinding) {
		for _, f := range RunCompleteCheck(dir, "").Findings {
			if strings.Contains(f.Message, "exists only in this database") {
				out = append(out, f)
			}
		}
		return out
	}
	if got := uses(); len(got) != 0 {
		t.Fatalf("declared columns are named: %+v", got)
	}
	writeTestFile(t, dir, "schema.prisma", schema(""))
	got := uses()
	if len(got) != 2 {
		t.Fatalf("%d findings, want the flow and the hook: %+v", len(got), got)
	}
	for i, want := range []struct{ file, text string }{
		{"flows/close.yaml", `orders.note exists only in this database, not in schema.prisma; the SQL of job "close", step "mark", uses it`},
		{"hooks.yaml", "the SQL of on_insert hook on orders, entry 1, uses it"},
	} {
		if got[i].File != want.file || got[i].Severity != "warning" || !strings.Contains(got[i].Message, want.text) {
			t.Errorf("finding %d = %+v, want %s: %s", i, got[i], want.file, want.text)
		}
	}
}

// An app that shows its history out of the audit log is told once which of its
// own writes are missing there; one that does not read it is not.
func TestCheckNamesWritesMissingFromAShownHistory(t *testing.T) {
	flow := func(name, query string) string {
		return "on:\n  request: { method: POST, path: /api/" + name + ", auth: required }\njobs:\n  " + name + ":\n    steps:\n      - run: sql\n        with:\n          query: \"" + query + "\"\n"
	}
	gaps := func(dir, written string) (out []CheckFinding) {
		for _, f := range hipaaFlowFindings(dir, written) {
			if f.Source == "audit" {
				out = append(out, f)
			}
		}
		return out
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "app.yaml", "site_name: Orders\n")
	writeTestFile(t, dir, "flows/close.yaml", flow("close", "UPDATE orders SET closed = 1 WHERE id = :id"))
	writeTestFile(t, dir, "flows/open.yaml", flow("open", "UPDATE orders SET closed = 0; INSERT INTO _benmore_audit_log (action, table_name) SELECT 'open', name FROM kinds"))
	writeTestFile(t, dir, "cron.yaml", "tidy:\n  schedule: \"@daily\"\n  sql: DELETE FROM drafts\n")
	if got := gaps(dir, ""); len(got) != 0 {
		t.Fatalf("no part of the app reads the audit log: %+v", got)
	}
	writeTestFile(t, dir, "history.html", "<query name=\"h\">SELECT action FROM _benmore_audit_log WHERE table_name = 'orders'</query>")
	got := gaps(dir, "")
	if len(got) != 1 || got[0].File != "history.html" || got[0].Severity != "warning" {
		t.Fatalf("got %+v, want one warning on history.html", got)
	}
	for want, there := range map[string]bool{`flows/close.yaml job "close" (orders)`: true, `cron.yaml job "tidy" (drafts)`: true, "flows/open.yaml": false, "hipaa": false} {
		if strings.Contains(got[0].Message, want) != there {
			t.Errorf("%q in the message = %v, want %v: %s", want, !there, there, got[0].Message)
		}
	}
	// A write is judged alone.
	if got := gaps(dir, "flows/close.yaml"); len(got) != 1 || strings.Contains(got[0].Message, "cron.yaml") {
		t.Errorf("after a write of one flow: %+v", got)
	}
	if got := gaps(dir, "flows/open.yaml"); len(got) != 0 {
		t.Errorf("a write that records itself: %+v", got)
	}
}
