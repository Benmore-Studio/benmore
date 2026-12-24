//go:build !cli

package main

import (
	"bytes"
	"database/sql"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	unappliedSchemaV1 = `model Note {
  id       Int       @id @default(autoincrement())
  body     String    @unique
  priority Int       @default(0)
  dueAt    DateTime?
  code     String    @default("")
  archived Boolean   @default(false)
}`
	// Every change the generator does not apply, at once.
	unappliedSchemaV2 = `model Note {
  id       Int      @id @default(autoincrement())
  body     String
  priority String   @default("0")
  dueAt    DateTime
  code     String   @default("X")
}`
)

func unappliedFixture(t *testing.T) (string, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	loadSchemaForTest(t, db, dir, unappliedSchemaV1)
	mustExec(t, db, `INSERT INTO notes (body, priority, archived) VALUES ('first', 3, 1)`)
	return dir, db
}

// Changing Int to String (or nullability, a default, or removing a field)
// writes no migration, and the live column keeps its old shape. Each change
// is named with what the live database does instead.
func TestUnappliedSchemaChangesAreNamed(t *testing.T) {
	dir, db := unappliedFixture(t)
	changes, err := prismaUnappliedChanges(db, unappliedSchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(changes, "\n")
	for _, want := range []string{
		"type changed: notes.priority INTEGER → TEXT",
		`"007" is stored as 7`,
		"now required: notes.due_at",
		"still accepts NULL",
		"default changed: notes.code '' → 'X'",
		"keeps the default it was created with",
		"field removed: notes.archived",
		"ALTER TABLE notes DROP COLUMN archived;",
		"@unique removed: notes.body",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("unapplied changes missing %q:\n%s", want, all)
		}
	}
	if again, _ := prismaUnappliedChanges(db, unappliedSchemaV1); len(again) != 0 {
		t.Fatalf("the applied schema reported changes: %v", again)
	}

	// `benmore check` reports the same list before the app reloads.
	if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte(unappliedSchemaV2), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := schemaUnappliedFindings(dir)
	if len(findings) != len(changes) {
		t.Fatalf("check findings %+v, want %d", findings, len(changes))
	}
	for i, f := range findings {
		if f.Severity != "warning" || f.Source != "schema_not_applied" || f.Message != changes[i] {
			t.Fatalf("finding %d = %+v, want warning %q", i, f, changes[i])
		}
	}

	// The load leaves the column alone and says so in its log.
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	name, err := ApplyPrismaMigration(db, dir, unappliedSchemaV2)
	log.SetOutput(os.Stderr)
	if err != nil || name != "" {
		t.Fatalf("migration = %q, %v; want no file", name, err)
	}
	if !strings.Contains(logged.String(), "SCHEMA CHANGE NOT APPLIED to the live database: type changed: notes.priority") {
		t.Fatalf("load did not log the unapplied type change:\n%s", logged.String())
	}
	var liveType string
	if err := db.QueryRow(`SELECT type FROM pragma_table_info('notes') WHERE name = 'priority'`).Scan(&liveType); err != nil || liveType != "INTEGER" {
		t.Fatalf("live priority type = %q, %v", liveType, err)
	}
	if after, _ := prismaUnappliedChanges(db, unappliedSchemaV2); len(after) != 0 {
		t.Fatalf("after the load recorded the schema, still reported: %v", after)
	}
}

// A changed or removed @@index / @@unique leaves the old index in the database:
// the old unique rule keeps refusing rows the new schema allows. Each is named
// with the statement that drops it, and nothing is dropped.
func TestRemovedIndexesAreNamedAndKept(t *testing.T) {
	model := func(rules string) string {
		return "model Seat {\n  id Int @id @default(autoincrement())\n  row Int\n  num Int\n  hall Int\n  code String" + rules + "\n}"
	}
	prev := model("\n  @@index([row])\n  @@index([hall])\n  @@unique([row, num])\n  @@unique([code])")
	next := model(" @unique\n  @@index([hall])\n  @@index([row, hall])\n  @@unique([row, num, hall])")
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	loadSchemaForTest(t, db, dir, prev)
	changes, err := prismaUnappliedChanges(db, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 ||
		!strings.HasPrefix(changes[0], "@@index removed: seats(row) ") || !strings.Contains(changes[0], "`DROP INDEX idx_seats_row;`") ||
		!strings.HasPrefix(changes[1], "@@unique removed: seats(row, num) ") || !strings.Contains(changes[1], "`DROP INDEX uniq_seats_row_num;`") {
		t.Fatalf("changes = %q", changes)
	}
	// The statements named are the ones that work on this database.
	loadSchemaForTest(t, db, dir, next)
	mustExec(t, db, `DROP INDEX idx_seats_row`)
	mustExec(t, db, `DROP INDEX uniq_seats_row_num`)
}

// A database without a recorded schema gets every table created from the new
// source, so nothing is left unapplied.
func TestUnappliedSchemaChangesNeedARecordedSchema(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if changes, err := prismaUnappliedChanges(db, unappliedSchemaV2); err != nil || len(changes) != 0 {
		t.Fatalf("fresh database: %v %v", changes, err)
	}
	if findings := schemaUnappliedFindings(t.TempDir()); len(findings) != 0 {
		t.Fatalf("app without data: %+v", findings)
	}
}

// The recorded schema moves on with every load and the column does not: a
// change that never reached the column and is undone leaves nothing to report,
// and a column that differs from the schema for good is drift.
func TestUnappliedChangesCompareWithTheLiveColumn(t *testing.T) {
	const v1 = "model Task {\n  id Int @id @default(autoincrement())\n  dueOn String @map(\"due_on\")\n  state String @default(\"new\")\n}\n"
	v2 := strings.NewReplacer("dueOn String ", "dueOn String? ", `"new"`, `"draft"`).Replace(v1)
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "data.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	loadSchemaForTest(t, db, dir, v1)
	changes := func(src string) string {
		list, err := prismaUnappliedChanges(db, src)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(list, "\n")
	}
	drift := func(src string) string {
		models, err := ParsePrismaSchema(src)
		if err != nil {
			t.Fatal(err)
		}
		found, err := DetectSchemaDrift(db, models)
		if err != nil {
			t.Fatal(err)
		}
		return FormatDriftReport(found)
	}
	if got := changes(v2); !strings.Contains(got, "now optional: tasks.due_on") || !strings.Contains(got, "default changed: tasks.state 'new'") || !strings.Contains(got, `api(at:"schema.change_column")`) {
		t.Fatalf("v2: %s", got)
	}
	if _, err := ApplyPrismaMigration(db, dir, v2); err != nil {
		t.Fatal(err)
	}
	if got := drift(v2); !strings.Contains(got, "[not_null] tasks.due_on") {
		t.Errorf("no drift for an optional field on a NOT NULL column: %s", got)
	}
	if got := changes(v1); got != "" {
		t.Errorf("undoing a change the table never had is reported: %s", got)
	}
	if got := drift(v1); strings.Contains(got, "not_null") {
		t.Errorf("drift on the schema the table was made from: %s", got)
	}
}

// The file of schema.change_column, on a table another table references.
func TestChangeColumnRecipe(t *testing.T) {
	recipe, err := os.ReadFile("docs/reference/schema/change_column.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, file, _ := strings.Cut(string(recipe), "\n\n")
	file, _, _ = strings.Cut(file, "\n\n")
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(dir, "data.db")+"?_foreign_keys=on&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mustExec(t, db, `CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT, due_on DATETIME NOT NULL)`)
	mustExec(t, db, `CREATE INDEX idx_tasks_due_on ON tasks (due_on)`)
	mustExec(t, db, `CREATE TABLE comments (id INTEGER PRIMARY KEY, task_id INTEGER REFERENCES tasks(id))`)
	mustExec(t, db, `INSERT INTO tasks VALUES (7, 'a', '2026-01-02')`)
	mustExec(t, db, `INSERT INTO comments VALUES (1, 7)`)
	writeMig(t, dir, "0007_tasks_due_on_optional.sql", file)
	if err := RunMigrations(db, dir); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO tasks (id, title) VALUES (8, 'b')`)
	var due string
	var indexes int
	if err := db.QueryRow(`SELECT CAST(due_on AS TEXT), (SELECT count(*) FROM sqlite_master WHERE name = 'idx_tasks_due_on') FROM tasks JOIN comments ON comments.task_id = tasks.id`).Scan(&due, &indexes); err != nil || due != "2026-01-02" || indexes != 1 {
		t.Fatalf("after the file: due_on %q, %d index (%v)", due, indexes, err)
	}
}
