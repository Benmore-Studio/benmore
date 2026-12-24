//go:build !cli

package main

import (
	"database/sql"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// TestTranslateRaiseAbort covers the documented `RAISE(ABORT,'msg')`
// before-hook idiom (which SQLite rejects outside a trigger): it is
// rewritten into the framework's working abort shape.
func TestTranslateRaiseAbort(t *testing.T) {
	cases := []struct{ in, want string }{
		{
			`SELECT CASE WHEN amount > 10000 THEN RAISE(ABORT, 'over limit') END`,
			`SELECT CASE WHEN amount > 10000 THEN 'over limit' END AS error`,
		},
		{
			// nested subquery in the condition
			`SELECT CASE WHEN (SELECT pinned FROM notes WHERE id = {{id}}) = 1 THEN RAISE(ABORT, 'cannot delete pinned') END`,
			`SELECT CASE WHEN (SELECT pinned FROM notes WHERE id = {{id}}) = 1 THEN 'cannot delete pinned' END AS error`,
		},
		{
			// FAIL/ROLLBACK + ELSE clause + trailing semicolon, case-insensitive
			`select case when role != 'admin' then raise(FAIL, 'forbidden') else 1 end;`,
			`SELECT case when role != 'admin' then 'forbidden' else NULL end AS error`,
		},
		{
			// every branch, a nested CASE, a field named like a keyword
			`SELECT CASE WHEN (CASE WHEN {{end}} > 1 THEN 1 END) = 1 THEN RAISE(ABORT, 'it''s a') WHEN b THEN RAISE(ABORT, '') ELSE RAISE(ABORT, 'c') END`,
			`SELECT CASE WHEN (CASE WHEN {{end}} > 1 THEN 1 END) = 1 THEN 'it''s a' WHEN b THEN ` + hookEmptyAbortMessage + ` ELSE 'c' END AS error`,
		},
		{
			`SELECT CASE WHEN a THEN RAISE(ABORT, 'a') END, CASE WHEN b THEN RAISE(ABORT, 'b') END`,
			`SELECT COALESCE(CASE WHEN a THEN 'a' END, CASE WHEN b THEN 'b' END) AS error`,
		},
		{
			// its own FROM and WHERE, a column name, a comment at the end
			"SELECT CASE WHEN n > 3 THEN RAISE(ABORT, 'full') END AS result FROM t WHERE id = {{id}} -- seats\n;",
			"SELECT error FROM (SELECT CASE WHEN n > 3 THEN 'full' END AS error FROM t WHERE id = {{id}} -- seats\n\n) WHERE error IS NOT NULL LIMIT 1",
		},
		{
			`SELECT RAISE(ABORT, 'closed') WHERE EXISTS (SELECT 1 FROM days WHERE closed = 1)`,
			`SELECT 'closed' AS error WHERE EXISTS (SELECT 1 FROM days WHERE closed = 1)`,
		},
	}
	for _, c := range cases {
		if got := translateRaiseAbort(c.in); got != c.want {
			t.Errorf("translateRaiseAbort(%q)\n  got  %q\n  want %q", c.in, got, c.want)
		}
	}

	// Other SQL passes through untouched; what still says RAISE fails to run,
	// so the write is refused.
	for _, passthrough := range []string{
		`SELECT 'x' AS error WHERE 1=1`,
		`SELECT CASE WHEN a THEN RAISE(ABORT, 'a') END UNION ALL SELECT 1`,
		`SELECT CASE WHEN a THEN RAISE(ABORT, 'a') END FROM t WHERE CASE WHEN b THEN RAISE(ABORT, 'b') END`,
		`SELECT CASE WHEN a THEN (CASE WHEN b THEN RAISE(ABORT, 'b') END) END`,
		`SELECT CASE WHEN a THEN 1 END`,
	} {
		if got := translateRaiseAbort(passthrough); got != passthrough {
			t.Errorf("passthrough mutated: %q", got)
		}
	}
}

// A rule over the rows of another table refuses when any of them does, as the
// trigger it is written like would, and not only when the first one does.
func TestRaiseOverRowsRefusesForAnyRow(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE seats(day TEXT, n INTEGER); INSERT INTO seats VALUES ('mon', 1), ('mon', 9), ('tue', 1)`); err != nil {
		t.Fatal(err)
	}
	for day, want := range map[string]string{"mon": "full", "tue": ""} {
		var got string
		err := db.QueryRow(translateRaiseAbort(`SELECT CASE WHEN n > 3 THEN RAISE(ABORT, 'full') END FROM seats WHERE day = '` + day + `'`)).Scan(&got)
		if (err != nil && err != sql.ErrNoRows) || got != want {
			t.Errorf("%s: %q %v, want %q", day, got, err, want)
		}
	}
}

// TestFireBeforeHooks_FailClosed: a before-hook whose SQL cannot be
// evaluated must REJECT the mutation (fail closed), not let it through.
func TestFireBeforeHooks_FailClosed(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	app := &App{DB: db, Dir: t.TempDir(), Hooks: &HookConfig{
		BeforeInsert: map[string][]Hook{
			// References a column/table that doesn't exist → SQL errors.
			"orders": {{SQL: "SELECT error FROM nonexistent_gate WHERE 1=1"}},
		},
	}}

	err = FireBeforeHooks(app, "insert", "orders", map[string]any{"amount": 5})
	if err == nil {
		t.Fatal("broken before-hook SQL returned nil (write would proceed); it must fail closed")
	}
}

// TestFireBeforeHooks_RaiseAbortAborts is the end-to-end of the two above:
// a hook using the documented RAISE(ABORT) pattern actually aborts with
// the intended message when the condition holds, and passes when it
// doesn't.
func TestFireBeforeHooks_RaiseAbortAborts(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	app := &App{DB: db, Dir: t.TempDir(), Hooks: &HookConfig{
		BeforeInsert: map[string][]Hook{
			"orders": {{SQL: "SELECT CASE WHEN {{amount}} > 10000 THEN RAISE(ABORT, 'over limit') END"}},
		},
	}}

	// Over the limit → abort with the documented message.
	err = FireBeforeHooks(app, "insert", "orders", map[string]any{"amount": 50000})
	if err == nil {
		t.Fatal("expected abort for amount over limit, got nil")
	}
	if !strings.Contains(err.Error(), "over limit") {
		t.Fatalf("expected 'over limit' message, got %q", err.Error())
	}

	// Under the limit → allowed.
	if err = FireBeforeHooks(app, "insert", "orders", map[string]any{"amount": 5}); err != nil {
		t.Fatalf("expected pass for under-limit amount, got %q", err.Error())
	}

	// CRITICAL: row values arrive as STRINGS (form/JSON parsing). A bare
	// {{amount}} bound as TEXT would make '5' > 10000 evaluate TRUE in
	// SQLite (text sorts above numbers), wrongly aborting an under-limit
	// write. coerceNumericBind must make this compare numerically.
	if err = FireBeforeHooks(app, "insert", "orders", map[string]any{"amount": "5"}); err != nil {
		t.Fatalf("string '5' under limit must pass (SQLite text-affinity trap), got %q", err.Error())
	}
	if err = FireBeforeHooks(app, "insert", "orders", map[string]any{"amount": "50000"}); err == nil {
		t.Fatal("string '50000' over limit must abort")
	}
}

// TestCoerceNumericBind locks the string→number coercion that defeats
// SQLite's text-affinity trap, plus the identifier-shaped exceptions.
func TestCoerceNumericBind(t *testing.T) {
	num := func(v any) bool {
		switch v.(type) {
		case int64, float64:
			return true
		}
		return false
	}
	// Coerced to numeric:
	for _, s := range []string{"42", "-5", "0", "3.14", "-0.5", "1000000"} {
		if !num(coerceNumericBind(s)) {
			t.Errorf("coerceNumericBind(%q) should be numeric, got %T", s, coerceNumericBind(s))
		}
	}
	// Left as TEXT (identifier-shaped or non-numeric):
	for _, s := range []string{"007", "00123", "", "1.2.3", "1e5", "42abc", "abc", "+5"} {
		if num(coerceNumericBind(s)) {
			t.Errorf("coerceNumericBind(%q) should stay string, got numeric", s)
		}
	}
	// Non-strings pass through untouched.
	if got := coerceNumericBind(float64(9)); got != float64(9) {
		t.Errorf("float64 passthrough broke: %v", got)
	}
}

// Every rule of a before-hook is enforced: each branch of one CASE, and each
// statement of a hook that has several.
func TestFireBeforeHooks_EveryRuleRefuses(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for name, hook := range map[string]string{
		"branches":   `SELECT CASE WHEN length({{title}}) < 3 THEN RAISE(ABORT, 'too short') WHEN {{amount}} > 100 THEN RAISE(ABORT, 'too much') END`,
		"statements": `SELECT 'too short' AS error WHERE length({{title}}) < 3; SELECT 'too much' AS error WHERE {{amount}} > 100; -- done`,
		"reversed":   `SELECT CASE WHEN {{amount}} > 100 THEN RAISE(ABORT, 'too much') END; SELECT CASE WHEN length({{title}}) < 3 THEN RAISE(ABORT, 'too short') END;`,
	} {
		app := &App{DB: db, Dir: t.TempDir(), Hooks: &HookConfig{BeforeInsert: map[string][]Hook{"orders": {{SQL: hook}}}}}
		for _, c := range []struct {
			title  string
			amount int
			want   string
		}{{"ab", 5, "too short"}, {"a; long title", 500, "too much"}, {"long title", 5, ""}} {
			got := ""
			if err := FireBeforeHooks(app, "insert", "orders", map[string]any{"title": c.title, "amount": c.amount}); err != nil {
				got = err.Error()
			}
			if got != c.want {
				t.Errorf("%s: title %q amount %d: got %q, want %q", name, c.title, c.amount, got, c.want)
			}
		}
	}
}

func TestHookSQLViolation(t *testing.T) {
	for _, c := range []struct{ section, sql, want string }{
		{"before_insert", "SELECT CASE WHEN a THEN RAISE(ABORT, 'x') WHEN b THEN RAISE(ABORT, 'y') END", ""},
		{"before_insert", "SELECT CASE WHEN a THEN RAISE(ABORT, 'x') END UNION ALL SELECT 1", "every such write to orders would be refused"},
		{"before_update", "SELECT 'say RAISE(ABORT)' AS error WHERE 1 = 0", ""},
		{"on_update", "SELECT RAISE(ABORT, 'x') WHERE a", "Move the rule to before_update"},
		{"on_insert", "INSERT INTO totals (id) SELECT id FROM src ON CONFLICT (id) DO NOTHING", "WHERE true"},
		{"on_insert", "INSERT INTO totals (id) SELECT id FROM src WHERE id > 1 ON CONFLICT (id) DO NOTHING", ""},
	} {
		msg := ValidateOnWrite("hooks.yaml", c.section+":\n  orders:\n    - sql: \""+c.sql+"\"\n")
		if (c.want == "" && msg != "") || !strings.Contains(msg, c.want) {
			t.Errorf("%s %q: got %q, want %q", c.section, c.sql, msg, c.want)
		}
	}
}
