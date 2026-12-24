//go:build !cli

package main

// Tests for the unified RunCompleteCheck - the single entry point
// shared by `benmore check` (CLI) and the post-write loop in the
// MCP. Goal: writing a broken file should surface every related
// issue in one report, ranked by severity, with prescriptive
// migrations in each message.

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeApp(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		full := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(full), 0755)
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Orphaned tables (in DB, no `model` in schema.prisma) are not
// suppressed in RunCompleteCheck as "informational only": auto-CRUD
// still mounts /api/<table> against them, which can shadow or collide
// with a flow at the same path, and describe() lists a table no source
// file explains. They surface as warnings with a prescriptive fix.
func TestRunCompleteCheck_OrphanedTableSurfacedAsWarning(t *testing.T) {
	dir := writeApp(t, map[string]string{
		"app.yaml": `seo:
  site_name: T`,
		"schema.prisma": `model Note {
  id    Int    @id @default(autoincrement())
  title String
}`,
	})
	// Open the live DB the app will hit and create an extra table
	// that no model declares. This simulates the "agent removed
	// model Shipment from schema.prisma, but Prisma migrations are
	// additive so the shipments table sticks around" footgun.
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE shipments (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	rpt := RunCompleteCheck(dir, "")

	var found bool
	for _, f := range rpt.Findings {
		if f.Source == "drift" && strings.Contains(f.Message, "extra_table") && strings.Contains(f.Message, "shipments") {
			found = true
			if f.Severity != "warning" {
				t.Errorf("orphan table should be warning, got severity=%q", f.Severity)
			}
			if !strings.Contains(f.Message, "migrations/") {
				t.Errorf("orphan warning should suggest a migrations/ drop, got: %s", f.Message)
			}
		}
	}
	if !found {
		t.Errorf("expected extra_table warning for shipments, got:\n%s", FormatReport(rpt))
	}
}

func TestRunCompleteCheck_CleanApp(t *testing.T) {
	dir := writeApp(t, map[string]string{
		"app.yaml": `seo:
  site_name: T
theme: zinc`,
		"schema.prisma": `model Note {
  id    Int    @id @default(autoincrement())
  title String
}`,
	})
	rpt := RunCompleteCheck(dir, "")
	if !rpt.Clean() {
		t.Errorf("expected clean, got errors:\n%s", FormatReport(rpt))
	}
}

func TestRunCompleteCheck_BadPrismaSurfacesSyntaxError(t *testing.T) {
	dir := writeApp(t, map[string]string{
		"app.yaml": `seo:
  site_name: T`,
		"schema.prisma": `model Note {
  id missing_type_keyword @id
`, /* unclosed brace */
	})
	rpt := RunCompleteCheck(dir, "")
	if rpt.Clean() {
		t.Fatal("expected errors for unclosed model")
	}
	found := false
	for _, f := range rpt.Findings {
		if f.Source == "syntax" && f.File == "schema.prisma" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected syntax error on schema.prisma, got:\n%s", FormatReport(rpt))
	}
}

func TestRunCompleteCheck_MultipleErrorsAtOnce(t *testing.T) {
	// Goal: a multi-file mistake produces one finding per file, not
	// just the first one. The agent should see everything in one
	// response so they can fix in one turn.
	dir := writeApp(t, map[string]string{
		"app.yaml": `made_up_key: yes`,
		"hooks.yaml": `on_create:
  notes:
    - sql: SELECT 1`,
		"schema.prisma": `model Note {
  id Int @id @default(autoincrement())
  title String
}`,
	})
	rpt := RunCompleteCheck(dir, "")
	if rpt.Errors < 2 {
		t.Errorf("expected >= 2 errors, got %d:\n%s", rpt.Errors, FormatReport(rpt))
	}
	// Verify each error has prescriptive content.
	for _, f := range rpt.Findings {
		if f.Severity != "error" {
			continue
		}
		if len(f.Message) < 30 {
			t.Errorf("error message too short to be actionable: %q", f.Message)
		}
	}
}

func TestRunCompleteCheck_CrossFileWarning(t *testing.T) {
	// hooks.yaml references a table that doesn't exist in
	// schema.prisma - that's a warning, NOT an error (the agent
	// might be writing schema next).
	dir := writeApp(t, map[string]string{
		"schema.prisma": `model Note {
  id Int @id @default(autoincrement())
}`,
		"hooks.yaml": `on_insert:
  contacts:
    - sql: SELECT 1`,
	})
	rpt := RunCompleteCheck(dir, "")
	if rpt.Errors > 0 {
		t.Errorf("orphan ref should be warning, not error:\n%s", FormatReport(rpt))
	}
	if rpt.Warnings == 0 {
		t.Errorf("expected cross-file warning, got none:\n%s", FormatReport(rpt))
	}
}

func TestRunCompleteCheck_FormatReport(t *testing.T) {
	t.Parallel()
	// FormatReport is the CLI-facing renderer. Verify both clean and
	// dirty paths produce sensible strings.
	clean := FormatReport(CheckReport{})
	if !strings.Contains(clean, "clean") {
		t.Errorf("clean report should mention 'clean', got: %s", clean)
	}
	dirty := FormatReport(CheckReport{
		Errors:   1,
		Findings: []CheckFinding{{Severity: "error", Source: "syntax", File: "x.html", Message: "bad"}},
	})
	if !strings.Contains(dirty, "1 error") || !strings.Contains(dirty, "x.html") {
		t.Errorf("dirty report missing fields: %s", dirty)
	}
}

// Findings of one rule are printed once with the other places; findings of
// another rule, or with another reason, keep their own entry.
func TestFormatReportJoinsFindingsOfOneRule(t *testing.T) {
	t.Parallel()
	warn := func(file, message string) CheckFinding {
		return CheckFinding{Severity: "warning", Source: "flows", File: file, Message: file + ": " + message, Docs: "flows.webhook"}
	}
	report := CheckReport{Warnings: 5, Findings: []CheckFinding{
		warn("flows/a.yaml", `job "go" step steps[0] ("ping"): no payload`),
		warn("flows/a.yaml", `job "go" step steps[3] ("pong"): no payload`),
		warn("flows/b.yaml", `job "go" step steps[0] ("ping"): no payload`),
		warn("flows/b.yaml", `job "go" step steps[0] ("ping"): no address`),
		warn("flows/a.yaml", `job "go" step steps[0] ("ping"): no payload`),
	}}
	got := FormatReport(report)
	if strings.Count(got, "no payload") != 1 || strings.Count(got, "no address") != 1 || !strings.Contains(got, "check: 5 warning(s)") {
		t.Errorf("the report does not join one rule's findings:\n%s", got)
	}
	if !strings.Contains(got, `The same in: flows/a.yaml steps[3] "pong"; flows/b.yaml`+"\n") {
		t.Errorf("the report does not list the other places:\n%s", got)
	}
}

func TestAgentDocs_LegacyTopicsRedirectToBuild(t *testing.T) {
	t.Parallel()
	// The `build` doc covers what separate topics once did. Calling
	// help with any of the legacy names must return the `build` body -
	// back-compat for older client code or callers who remember those
	// names. ("deploy" is not a legacy name: it is a doc of its own
	// where the edition ships one.)
	for _, legacy := range []string{
		"auth", "pages", "queries", "directives", "flows", "hooks",
		"workflows", "schema", "security", "quickstart", "realtime",
		"gotchas", "overview", "cli", "mcp",
	} {
		body := AgentDocs(legacy)
		if body == "" {
			t.Errorf("legacy topic %q resolved to empty body", legacy)
			continue
		}
		// `build`'s H1 is "# Build a Benmore app".
		if !strings.Contains(body, "Build a Benmore app") {
			preview := body
			if len(preview) > 200 {
				preview = preview[:200]
			}
			t.Errorf("legacy topic %q didn't redirect to build, got:\n%s", legacy, preview)
		}
	}
}

func TestAgentDocs_TopicsList(t *testing.T) {
	t.Parallel()
	// The `deploy` guide is listed only where docs/agent/deploy.md is
	// present (it is a cloud-edition guide). A new topic is a deliberate act.
	topics := AgentDocsTopics()
	want := []string{"build", "changes", "connector"}
	if _, err := os.Stat("docs/agent/deploy.md"); err == nil {
		want = append(want, "deploy")
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	want = append(want, "harness")
	if len(topics) != len(want) {
		t.Fatalf("expected topics %v, got %v", want, topics)
	}
	for i := range want {
		if topics[i] != want[i] {
			t.Fatalf("expected topics %v, got %v", want, topics)
		}
	}
}

// The write-path check must never open the app's live database: it can run in
// another process (a hosting router) while the app's own process is mid-reload
// on the same data.db, and the migration/trigger work in the app-load layer
// contends for SQLite's write lock (_txlock=immediate). Hold the write
// lock from another connection and prove the source check neither blocks nor
// reports app-load/drift findings; the full check still does.
func TestRunSourceCheck_NeverTouchesLiveDB(t *testing.T) {
	dir := writeApp(t, map[string]string{
		"app.yaml": `seo:
  site_name: T
theme: zinc`,
		"schema.prisma": `model Note {
  id    Int    @id @default(autoincrement())
  title String
}`,
		// Valid file, invalid SQL: only the app-load layer can see it.
		"migrations/001_bad.sql": "CREATE TABLEX nope (id INTEGER);\n",
	})
	full := RunCompleteCheck(dir, "")
	sawAppLoad := false
	for _, f := range full.Findings {
		if f.Source == "app_load" {
			sawAppLoad = true
		}
	}
	if !sawAppLoad {
		t.Fatalf("full check should still surface the app-load failure:\n%s", FormatReport(full))
	}

	// Hold the SQLite write lock the way a mid-reload app process does.
	holder, err := sql.Open("sqlite3", filepath.Join(dir, "data.db")+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	tx, err := holder.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	start := time.Now()
	src := RunSourceCheck(dir, "schema.prisma")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("source check blocked on the live DB write lock for %s", took)
	}
	for _, f := range src.Findings {
		if f.Source == "app_load" || f.Source == "drift" {
			t.Fatalf("source check ran a live-DB layer: %+v", f)
		}
	}
	if !src.Clean() {
		t.Fatalf("source check should be clean for valid source:\n%s", FormatReport(src))
	}
}

// A write that no other file depends on re-validates only itself; a write to
// a shared file (schema.prisma) re-validates the whole tree. The pre-write gate
// already validated the written file, so the post-write walk exists only for
// cross-file effects.
func TestRunSourceCheck_ScopesToWrittenFile(t *testing.T) {
	dir := writeApp(t, map[string]string{
		"app.yaml": `seo:
  site_name: T
theme: zinc`,
		"schema.prisma": `model Note {
  id    Int    @id @default(autoincrement())
  title String
}`,
		"flows/broken.yaml": "name: broken\nsteps: [\n",
		"static/app.tsx":    "export const x = 1;\n",
	})
	if rpt := RunSourceCheck(dir, "static/app.tsx"); rpt.Errors != 0 {
		t.Fatalf("a .tsx write re-validated unrelated files:\n%s", FormatReport(rpt))
	}
	if rpt := RunSourceCheck(dir, "schema.prisma"); rpt.Errors == 0 {
		t.Fatalf("a schema write must re-validate the whole tree:\n%s", FormatReport(rpt))
	}
	if rpt := RunCompleteCheck(dir, ""); rpt.Errors == 0 {
		t.Fatalf("the full check must re-validate the whole tree:\n%s", FormatReport(rpt))
	}
}
