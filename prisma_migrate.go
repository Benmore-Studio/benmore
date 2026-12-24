//go:build !cli

package main

// Prisma → SQL migration generator. When schema.prisma changes, the
// runtime computes a diff against the last applied state and writes a
// numbered SQL file under migrations/. The file is git-trackable,
// readable, and gives the developer a record of every schema change -
// same model Prisma, Rails, Django, and Alembic all use.
//
// State tracking:
//   _benmore_migrations table   id, name, applied_at, source
//
// On every app load:
//   1. Read schema.prisma, parse to models.
//   2. Read the most recent _benmore_migrations.source (the snapshot
//      of schema.prisma at last apply).
//   3. Diff old models vs new models.
//   4. If empty diff → no-op.
//   5. Else → write migrations/NNNN_<slug>.sql with the diff SQL,
//      apply it, record the row.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MigrationDiff describes what changed between two schema snapshots.
// It carries enough structure that the SQL emitter and the
// human-readable summary can be generated from one source of truth.
type MigrationDiff struct {
	TablesAdded    []PrismaModel            // new model: CREATE TABLE + indexes + triggers
	TablesDropped  []string                 // model removed: DROP TABLE
	ColumnsAdded   map[string][]PrismaField // table → new fields: ALTER ADD COLUMN
	IndexesAdded   map[string][]PrismaIndex // table → new @@index entries
	UniquesAdded   map[string][]PrismaIndex // table → new @@unique entries
	RelationsAdded map[string][]PrismaField // populated from live FK metadata, including legacy drift
	Warnings       []string                 // schema changes we can't safely auto-apply
}

// Empty reports whether the diff actually changes anything.
func (d MigrationDiff) Empty() bool {
	return len(d.TablesAdded) == 0 &&
		len(d.TablesDropped) == 0 &&
		len(d.ColumnsAdded) == 0 &&
		len(d.IndexesAdded) == 0 &&
		len(d.UniquesAdded) == 0 &&
		len(d.RelationsAdded) == 0
}

// DiffSchemas computes the changes needed to transform `prev` into `curr`.
// Both arguments are the parsed PrismaModel slices from
// ParsePrismaSchema. Order in either slice doesn't matter.
//
// What we can express as SQL:
//   - New table → CREATE TABLE (with indexes + triggers)
//   - Dropped table → DROP TABLE
//   - New column on existing table → ALTER TABLE ADD COLUMN
//   - New @@index → CREATE INDEX
//   - New @@unique → CREATE UNIQUE INDEX
//
// What we can't safely auto-apply (surfaced as warnings, each naming the
// column and what the live database does instead; schema_unapplied.go):
//   - Column type changed (would require a table rebuild + data copy)
//   - Column dropped (SQLite supports DROP COLUMN in 3.35+ but
//     destructive - better to make the user explicit about it)
//   - Column renamed (looks like drop+add at the diff level; ambiguous)
//   - Default value changed (no portable ALTER)
//   - Nullability changed (NOT NULL on existing rows etc.)
//   - @unique, @@unique or @@index removed (the live index stays)
func DiffSchemas(prev, curr []PrismaModel) MigrationDiff {
	d := MigrationDiff{
		ColumnsAdded: map[string][]PrismaField{},
		IndexesAdded: map[string][]PrismaIndex{},
		UniquesAdded: map[string][]PrismaIndex{},
	}

	// Key by TABLE, not model name: renaming a model while @@map keeps its
	// table is not a drop + create. Keyed by name, the rename would emit DROP
	// TABLE for the mapped table while the live reconcile skips the CREATE
	// (the table still exists), and the rows would be lost.
	prevByTable := map[string]PrismaModel{}
	for _, m := range prev {
		prevByTable[m.Table] = m
	}
	currByTable := map[string]PrismaModel{}
	for _, m := range curr {
		currByTable[m.Table] = m
	}

	// New tables.
	for _, m := range curr {
		if _, ok := prevByTable[m.Table]; !ok {
			d.TablesAdded = append(d.TablesAdded, m)
		}
	}
	// Dropped tables.
	for _, m := range prev {
		if _, ok := currByTable[m.Table]; !ok {
			d.TablesDropped = append(d.TablesDropped, m.Table)
		}
	}
	// Per-table column + index diffs.
	for _, currModel := range curr {
		prevModel, ok := prevByTable[currModel.Table]
		if !ok {
			continue // handled above as TablesAdded
		}
		prevCols := map[string]PrismaField{}
		for _, f := range prevModel.Fields {
			prevCols[f.Column] = f
		}
		currCols := map[string]PrismaField{}
		for _, f := range currModel.Fields {
			currCols[f.Column] = f
		}
		// New columns.
		for _, f := range currModel.Fields {
			if _, ok := prevCols[f.Column]; !ok {
				d.ColumnsAdded[currModel.Table] = append(d.ColumnsAdded[currModel.Table], f)
			}
		}
		// Dropped columns (warning, not auto-applied).
		for _, f := range prevModel.Fields {
			if _, ok := currCols[f.Column]; !ok {
				d.Warnings = append(d.Warnings, unappliedColumnRemoved(currModel.Table, f.Column))
			}
		}
		// Changed columns (type / nullability / default - also warnings), in
		// declaration order so the list reads the same on every run.
		var gainedUnique []string
		for _, currF := range currModel.Fields {
			col := currF.Column
			prevF, ok := prevCols[col]
			if !ok {
				continue
			}
			if prevF.Type != currF.Type {
				d.Warnings = append(d.Warnings, unappliedTypeChange(currModel.Table, col, prevF.Type, currF.Type))
			}
			if prevF.Optional != currF.Optional && !currF.IsID {
				d.Warnings = append(d.Warnings, unappliedNullabilityChange(currModel.Table, col, currF.Optional))
			}
			if prevF.Default != currF.Default && !currF.Autoincr && !prevF.Autoincr {
				d.Warnings = append(d.Warnings, unappliedDefaultChange(currModel.Table, col, prevF.Default, currF.Default))
			}
			// A field that gains @unique on a live table needs its own index:
			// CREATE TABLE IF NOT EXISTS never re-runs, so the inline UNIQUE
			// only exists on tables created with it. Same name the new-column
			// path uses, so a later reconcile sees it as present.
			if currF.IsUnique && !prevF.IsUnique {
				gainedUnique = append(gainedUnique, col)
			}
			if prevF.IsUnique && !currF.IsUnique && len(prismaIndexesMissing([]PrismaIndex{{Columns: []string{col}}}, currModel.Uniques)) > 0 {
				d.Warnings = append(d.Warnings, fmt.Sprintf(
					"@unique removed: %s.%s - the live database still refuses duplicate values in it. An index named uniq_%s_%s can be dropped in a migrations/ file (`DROP INDEX uniq_%s_%s;`); a UNIQUE the table was created with needs a table rebuild.",
					currModel.Table, col, currModel.Table, col, currModel.Table, col))
			}
		}
		sort.Strings(gainedUnique) // map order would make the file nondeterministic
		for _, col := range gainedUnique {
			d.UniquesAdded[currModel.Table] = append(d.UniquesAdded[currModel.Table], PrismaIndex{Columns: []string{col}})
		}
		// New and removed indexes, by column list. A removed one stays in the
		// live database: dropping it is the author's to write, a unique rule
		// because rows may depend on it.
		if added := prismaIndexesMissing(currModel.Indexes, prevModel.Indexes); len(added) > 0 {
			d.IndexesAdded[currModel.Table] = append(d.IndexesAdded[currModel.Table], added...)
		}
		for _, i := range prismaIndexesMissing(prevModel.Indexes, currModel.Indexes) {
			d.Warnings = append(d.Warnings, unappliedIndexRemoved(currModel.Table, i.Columns))
		}
		if added := prismaIndexesMissing(currModel.Uniques, prevModel.Uniques); len(added) > 0 {
			d.UniquesAdded[currModel.Table] = append(d.UniquesAdded[currModel.Table], added...)
		}
		for _, i := range prismaIndexesMissing(prevModel.Uniques, currModel.Uniques) {
			// @@unique([a]) rewritten as @unique on a is the same rule under
			// the same index name.
			if len(i.Columns) == 1 && currCols[i.Columns[0]].IsUnique {
				continue
			}
			d.Warnings = append(d.Warnings, unappliedUniqueRemoved(currModel.Table, i.Columns))
		}
	}

	// Deterministic order for stable migration files.
	sort.SliceStable(d.TablesAdded, func(i, j int) bool { return d.TablesAdded[i].Name < d.TablesAdded[j].Name })
	sort.Strings(d.TablesDropped)
	return d
}

// prismaIndexesMissing lists the entries of list whose column list no entry of
// other has.
func prismaIndexesMissing(list, other []PrismaIndex) []PrismaIndex {
	have := map[string]bool{}
	for _, i := range other {
		have[strings.Join(i.Columns, ",")] = true
	}
	var missing []PrismaIndex
	for _, i := range list {
		if !have[strings.Join(i.Columns, ",")] {
			missing = append(missing, i)
		}
	}
	return missing
}

// migrationUpDownMarker separates the UP and DOWN sections of a
// migration file. The applier reads everything before this marker;
// the rollback journal reads everything after it.
const migrationUpDownMarker = "-- DOWN --"

// EmitMigrationSQL turns a diff into the SQL we'll write to the
// migration file AND execute against the live database. The file has
// two halves separated by `-- DOWN --`:
//   - UP: the forward statements (executed on apply)
//   - DOWN: the reverse statements (executed on `migrate rollback`)
//
// Top of the file is a header comment naming the diff in
// human-readable form.
// migrationBodyHash hashes a migration's SQL with comment + blank lines
// stripped, so a re-emitted copy of the same diff (which differs only in
// the `-- Generated:` header and `-- Migration:` name) keys identically.
func migrationBodyHash(sqlText string) string {
	var b strings.Builder
	for _, line := range strings.Split(sqlText, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "--") {
			continue
		}
		b.WriteString(t)
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// findExistingFailedDup returns the basename of an existing .failed file
// in migDir whose SQL body matches sqlText, or "" when this failure is
// new. Used to keep ONE .failed artifact per distinct broken migration
// instead of one per retry.
func findExistingFailedDup(migDir, sqlText string) string {
	want := migrationBodyHash(sqlText)
	entries, err := os.ReadDir(migDir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".failed") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(migDir, e.Name()))
		if err != nil {
			continue
		}
		if migrationBodyHash(string(data)) == want {
			return e.Name()
		}
	}
	return ""
}

func EmitMigrationSQL(diff MigrationDiff, name, timestamp string) string {
	var out strings.Builder
	fmt.Fprintf(&out, "-- Migration: %s\n", name)
	fmt.Fprintf(&out, "-- Generated: %s\n", timestamp)
	out.WriteString("--\n")
	for _, w := range diff.Warnings {
		fmt.Fprintf(&out, "-- WARNING: %s\n", w)
	}
	if len(diff.Warnings) > 0 {
		out.WriteString("--\n")
	}

	out.WriteString("-- UP --\n")
	out.WriteString(emitUpSQL(diff))
	out.WriteString("\n")
	out.WriteString(migrationUpDownMarker)
	out.WriteString("\n")
	out.WriteString(emitDownSQL(diff))
	return out.String()
}

// notNullBackfillDefault picks a type-appropriate DEFAULT for back-filling a
// new NOT NULL column on an existing table, so the back-fill value matches the
// column's SQLite affinity instead of jamming a text ” into a numeric/date
// column (which read-side numeric coercion then silently mangles).
func notNullBackfillDefault(sqlType string) string {
	switch strings.ToUpper(strings.TrimSpace(sqlType)) {
	case "INTEGER", "INT", "BIGINT", "REAL", "FLOAT", "DOUBLE", "NUMERIC", "DECIMAL", "BOOLEAN", "BOOL":
		return "0"
	case "DATETIME", "TIMESTAMP", "DATE", "TIME":
		return "CURRENT_TIMESTAMP"
	default: // TEXT, BLOB, and anything unknown → empty string is the safe zero.
		return "''"
	}
}

// prismaAddColumnDefault is the DEFAULT an added column carries: the declared
// one, or for a required column without one the type's zero backfill.
func prismaAddColumnDefault(f PrismaField) string {
	if !f.Optional && f.Default == "" && f.FKTable == "" {
		return notNullBackfillDefault(f.Type)
	}
	return f.Default
}

// sqliteNonConstantDefault reports a default SQLite refuses in ALTER TABLE ADD
// COLUMN once the table holds rows ("Cannot add a column with non-constant
// default"): CURRENT_TIMESTAMP/DATE/TIME or a parenthesized expression.
func sqliteNonConstantDefault(def string) bool {
	d := strings.ToUpper(strings.TrimSpace(def))
	return d == "CURRENT_TIMESTAMP" || d == "CURRENT_DATE" || d == "CURRENT_TIME" || strings.HasPrefix(d, "(")
}

// prismaAddColumnDefinition is the column definition an added field gets in
// ALTER TABLE ADD COLUMN or in a table rebuild.
func prismaAddColumnDefinition(f PrismaField) string {
	parts := []string{ddlIdent(f.Column), f.Type}
	if !f.Optional {
		if f.Default == "" && f.FKTable == "" {
			// Back-fill existing rows with a TYPE-APPROPRIATE zero
			// value. A '' default would store a text empty string
			// into INTEGER/REAL/DATETIME columns, which then
			// silently fails numeric coercion on read (corrupt
			// sentinel). Pick a default matching the column affinity.
			parts = append(parts, "NOT NULL DEFAULT "+notNullBackfillDefault(f.Type))
		} else {
			parts = append(parts, "NOT NULL")
		}
	}
	if f.Default != "" {
		parts = append(parts, "DEFAULT "+f.Default)
	}
	if f.FKTable != "" {
		parts = append(parts, "REFERENCES "+quoteIdent(f.FKTable)+"("+quoteIdent(f.FKColumn)+")")
	}
	return strings.Join(parts, " ")
}

// prismaAddedColumnFollowUpSQL is what an added column needs after it exists:
// its unique index, and for @updatedAt the AFTER UPDATE trigger (the CREATE
// TABLE path gets it from EmitSQL; the ALTER path closes that gap here).
func prismaAddedColumnFollowUpSQL(t string, f PrismaField) string {
	var out strings.Builder
	if f.IsUnique {
		fmt.Fprintf(&out, "CREATE UNIQUE INDEX IF NOT EXISTS uniq_%s_%s ON %s(%s);\n", t, f.Column, ddlIdent(t), ddlExprIdent(f.Column))
	}
	if f.UpdatedAt {
		out.WriteString(prismaUpdatedAtTriggerSQL(t, f.Column) + "\n")
	}
	return out.String()
}

// emitUpSQL renders the forward direction of a diff.
func emitUpSQL(diff MigrationDiff) string {
	var out strings.Builder

	// Dropped tables first - frees up the namespace before new CREATEs.
	for _, t := range diff.TablesDropped {
		fmt.Fprintf(&out, "DROP TABLE IF EXISTS %s;\n", ddlIdent(t))
	}
	if len(diff.TablesDropped) > 0 {
		out.WriteString("\n")
	}

	// New tables (with their indexes + @updatedAt triggers).
	if len(diff.TablesAdded) > 0 {
		out.WriteString(EmitSQL(diff.TablesAdded))
	}

	// New columns on existing tables.
	if len(diff.ColumnsAdded) > 0 {
		out.WriteString("\n")
		var tables []string
		for t := range diff.ColumnsAdded {
			tables = append(tables, t)
		}
		sort.Strings(tables)
		for _, t := range tables {
			for _, f := range diff.ColumnsAdded[t] {
				// SQLite refuses ADD COLUMN with a non-constant default on a
				// table that holds rows; applyPrismaMigration adds these
				// itself (addNonConstantDefaultColumns) and journals what ran.
				if sqliteNonConstantDefault(prismaAddColumnDefault(f)) {
					continue
				}
				fmt.Fprintf(&out, "ALTER TABLE %s ADD COLUMN %s;\n", ddlIdent(t), prismaAddColumnDefinition(f))
				out.WriteString(prismaAddedColumnFollowUpSQL(t, f))
			}
		}
	}

	// New @@index entries.
	if len(diff.IndexesAdded) > 0 {
		out.WriteString("\n")
		var tables []string
		for t := range diff.IndexesAdded {
			tables = append(tables, t)
		}
		sort.Strings(tables)
		for _, t := range tables {
			for _, idx := range diff.IndexesAdded[t] {
				fmt.Fprintf(&out, "CREATE INDEX IF NOT EXISTS idx_%s_%s ON %s(%s);\n",
					t, strings.Join(idx.Columns, "_"),
					ddlIdent(t), strings.Join(ddlExprIdents(idx.Columns), ", "))
			}
		}
	}

	// New @@unique entries.
	if len(diff.UniquesAdded) > 0 {
		var tables []string
		for t := range diff.UniquesAdded {
			tables = append(tables, t)
		}
		sort.Strings(tables)
		for _, t := range tables {
			for _, idx := range diff.UniquesAdded[t] {
				fmt.Fprintf(&out, "CREATE UNIQUE INDEX IF NOT EXISTS uniq_%s_%s ON %s(%s);\n",
					t, strings.Join(idx.Columns, "_"),
					ddlIdent(t), strings.Join(ddlExprIdents(idx.Columns), ", "))
			}
		}
	}

	return out.String()
}

// emitDownSQL renders the reverse direction of a diff. Each UP
// statement gets a paired DOWN statement that undoes it. Where SQLite
// can't safely undo a forward change (column type changes, dropped
// columns without backup), we emit a `-- skip:` comment so the file
// stays self-documenting about what won't be reversed.
//
// Note: TablesDropped's reverse would require the OLD column shape
// to CREATE TABLE again. The applier stores the previous schema
// source in _benmore_migrations.source, so the rollback command
// re-parses + re-emits the dropped-table CREATE from there rather
// than relying on this file. Same for column drops if we ever
// add them.
func emitDownSQL(diff MigrationDiff) string {
	var out strings.Builder

	// Reverse @@unique additions.
	if len(diff.UniquesAdded) > 0 {
		var tables []string
		for t := range diff.UniquesAdded {
			tables = append(tables, t)
		}
		sort.Strings(tables)
		for _, t := range tables {
			for _, idx := range diff.UniquesAdded[t] {
				fmt.Fprintf(&out, "DROP INDEX IF EXISTS uniq_%s_%s;\n",
					t, strings.Join(idx.Columns, "_"))
			}
		}
	}

	// Reverse @@index additions.
	if len(diff.IndexesAdded) > 0 {
		var tables []string
		for t := range diff.IndexesAdded {
			tables = append(tables, t)
		}
		sort.Strings(tables)
		for _, t := range tables {
			for _, idx := range diff.IndexesAdded[t] {
				fmt.Fprintf(&out, "DROP INDEX IF EXISTS idx_%s_%s;\n",
					t, strings.Join(idx.Columns, "_"))
			}
		}
	}

	// Reverse column additions - SQLite supports DROP COLUMN as of 3.35.
	if len(diff.ColumnsAdded) > 0 {
		var tables []string
		for t := range diff.ColumnsAdded {
			tables = append(tables, t)
		}
		sort.Strings(tables)
		for _, t := range tables {
			for _, f := range diff.ColumnsAdded[t] {
				if f.UpdatedAt {
					fmt.Fprintf(&out, "DROP TRIGGER IF EXISTS trg_%s_%s_updated;\n", t, f.Column)
				}
				if f.IsUnique {
					fmt.Fprintf(&out, "DROP INDEX IF EXISTS uniq_%s_%s;\n", t, f.Column)
				}
				fmt.Fprintf(&out, "ALTER TABLE %s DROP COLUMN %s;\n", ddlIdent(t), ddlIdent(f.Column))
			}
		}
	}

	// Reverse table additions - drop them (children before parents would
	// matter for FKs, but our model store doesn't track that ordering
	// reliably; SQLite's foreign_keys pragma is OFF by default so DROP
	// works regardless).
	if len(diff.TablesAdded) > 0 {
		// Drop in reverse-name order for determinism.
		names := make([]string, len(diff.TablesAdded))
		for i, m := range diff.TablesAdded {
			names[i] = m.Table
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		for _, n := range names {
			fmt.Fprintf(&out, "DROP TABLE IF EXISTS %s;\n", ddlIdent(n))
		}
	}

	// Reverse table drops: re-emit the dropped table's CREATE from the
	// previous source. This is best-effort; the rollback applier
	// re-parses the prior source to get accurate CREATE statements
	// (see rollbackPrismaMigration). Emit a sentinel comment so the
	// file documents which drops would need to be recovered.
	for _, t := range diff.TablesDropped {
		fmt.Fprintf(&out, "-- recreate %s - applier re-emits from previous schema source\n", t)
	}

	return out.String()
}

// extractMigrationSection splits a migration file into UP / DOWN halves.
// Either may be empty (a no-op migration on one direction).
func extractMigrationSection(content string) (up, down string) {
	idx := strings.Index(content, migrationUpDownMarker)
	if idx < 0 {
		// No DOWN marker - treat entire file as UP: a migration file
		// may carry the forward statements alone.
		return content, ""
	}
	up = content[:idx]
	down = content[idx+len(migrationUpDownMarker):]
	// Strip leading "-- UP --" header if present in the up half.
	up = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(up), "-- UP --"))
	down = strings.TrimSpace(down)
	return up, down
}

// describeDiff produces the short slug that goes in the migration
// file name, so a listing of `migrations/` says what each migration
// did.
func describeDiff(d MigrationDiff) string {
	if len(d.TablesAdded) == 1 && len(d.TablesDropped) == 0 && len(d.ColumnsAdded) == 0 {
		return "create_" + d.TablesAdded[0].Table
	}
	if len(d.TablesDropped) == 1 && len(d.TablesAdded) == 0 && len(d.ColumnsAdded) == 0 {
		return "drop_" + d.TablesDropped[0]
	}
	if len(d.TablesAdded) == 0 && len(d.TablesDropped) == 0 && len(d.ColumnsAdded) == 1 {
		// Single table, single column → "add_<col>_to_<table>"
		for t, cols := range d.ColumnsAdded {
			if len(cols) == 1 {
				return "add_" + cols[0].Column + "_to_" + t
			}
			return "alter_" + t
		}
	}
	parts := []string{}
	if len(d.TablesAdded) > 0 {
		parts = append(parts, fmt.Sprintf("add_%d_tables", len(d.TablesAdded)))
	}
	if len(d.TablesDropped) > 0 {
		parts = append(parts, fmt.Sprintf("drop_%d_tables", len(d.TablesDropped)))
	}
	if len(d.ColumnsAdded) > 0 {
		cols := 0
		for _, fs := range d.ColumnsAdded {
			cols += len(fs)
		}
		parts = append(parts, fmt.Sprintf("add_%d_cols", cols))
	}
	if len(parts) == 0 {
		return "update"
	}
	return strings.Join(parts, "_")
}

// ApplyPrismaMigration runs the migration lifecycle for one app:
// parse schema.prisma, diff against the most recent applied
// snapshot, write the new migration file, apply, record.
//
// Returns the migration's filename (or "" if no diff) and the
// compiled SQL that should be passed to LoadSchema's existing
// executor for IF-NOT-EXISTS idempotency. The caller still runs
// the standard schema execution path - this function just keeps
// the migrations/ folder + _benmore_migrations table in sync.
// reconcileDiffAgainstLive drops migration steps that would conflict
// with what the live database already contains. The point: make the
// migration ADD COLUMN / CREATE INDEX statements idempotent against
// drift between the parsed-from-_benmore_migrations "prev" schema and
// the actual live tables. Without this, a column the live table already
// has fails the migration with "duplicate column name" on every restart.
//
// What's reconciled:
//
//   - ColumnsAdded: drop entries whose column already exists in the
//     live PRAGMA table_info(<table>).
//   - IndexesAdded: drop entries whose index name already exists in
//     sqlite_master.
//   - UniquesAdded: same as IndexesAdded.
//   - TablesAdded: dropped entirely if the table already exists.
//
// What's NOT reconciled (still warnings):
//
//   - Column type / nullability / default changes - too many ways for
//     SQLite's affinity rules to mis-coerce. The developer gets the
//     warning and decides (recordedModelsAsLive has compared nullability
//     and default with the live column).
func reconcileDiffAgainstLive(diff MigrationDiff, db sqlQuerier) MigrationDiff {
	// Build the live snapshot: which tables exist + which columns each
	// has + which indexes are named what. If the table list cannot be
	// read we leave the diff untouched, so a conflicting statement
	// still fails the migration loudly.
	liveTables := map[string]bool{}
	liveColumns := map[string]map[string]bool{}
	tableRows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return diff
	}
	for tableRows.Next() {
		var name string
		if err := tableRows.Scan(&name); err != nil {
			continue
		}
		liveTables[name] = true
	}
	if finishRows(tableRows) != nil {
		return diff
	}
	for table := range liveTables {
		cols := map[string]bool{}
		colRows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			continue
		}
		for colRows.Next() {
			var n string
			if err := colRows.Scan(&n); err == nil {
				cols[n] = true
			}
		}
		if finishRows(colRows) != nil {
			return diff
		}
		liveColumns[table] = cols
	}
	liveIndexes := map[string]bool{}
	idxRows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='index'`)
	if err == nil {
		for idxRows.Next() {
			var n string
			if err := idxRows.Scan(&n); err == nil {
				liveIndexes[n] = true
			}
		}
		if finishRows(idxRows) != nil {
			return diff
		}
	}

	// Drop already-present TablesAdded.
	keptTables := diff.TablesAdded[:0]
	for _, m := range diff.TablesAdded {
		if !liveTables[m.Table] {
			keptTables = append(keptTables, m)
		}
	}
	diff.TablesAdded = keptTables

	// Drop already-present ColumnsAdded entries (per table).
	for table, fields := range diff.ColumnsAdded {
		liveCols := liveColumns[table]
		kept := fields[:0]
		for _, f := range fields {
			if !liveCols[f.Column] {
				kept = append(kept, f)
			}
		}
		if len(kept) == 0 {
			delete(diff.ColumnsAdded, table)
		} else {
			diff.ColumnsAdded[table] = kept
		}
	}

	// Drop already-present indexes / unique constraints. The emitted
	// SQL uses CREATE INDEX IF NOT EXISTS / CREATE UNIQUE INDEX IF
	// NOT EXISTS anyway, so this is belt-and-braces - but it also
	// keeps Empty() honest: an idempotent re-run with nothing real
	// to do reports diff.Empty()==true and skips writing a migration
	// file altogether.
	keepNamedIndex := func(byTable map[string][]PrismaIndex, prefix string) {
		for table, list := range byTable {
			kept := list[:0]
			for _, idx := range list {
				name := indexName(prefix, table, idx)
				if !liveIndexes[name] {
					kept = append(kept, idx)
				}
			}
			if len(kept) == 0 {
				delete(byTable, table)
			} else {
				byTable[table] = kept
			}
		}
	}
	keepNamedIndex(diff.IndexesAdded, "idx")
	keepNamedIndex(diff.UniquesAdded, "uniq")

	return diff
}

// indexName mirrors the convention EmitMigrationSQL uses when writing
// CREATE INDEX / CREATE UNIQUE INDEX statements. Keeping both sides in
// sync here lets us pre-check existence without re-parsing SQL.
func indexName(prefix, table string, idx PrismaIndex) string {
	return prefix + "_" + table + "_" + strings.Join(idx.Columns, "_")
}

// PrismaTablesDroppedOnLoad previews the table drops ApplyPrismaMigration
// would run for dir's schema.prisma against db: tables the last applied
// source declared that the current one doesn't, and that hold data now. Each
// entry is "<table> (<n> rows)". Read-only; promote's preflight uses it
// because its column diff only walks tables dev still declares.
func PrismaTablesDroppedOnLoad(db *sql.DB, dir string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "schema.prisma"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return PrismaTablesDroppedBySource(db, string(data))
}

// PrismaTablesDroppedBySource is PrismaTablesDroppedOnLoad for a schema.prisma
// source that is not on disk yet (a write about to land).
func PrismaTablesDroppedBySource(db *sql.DB, src string) ([]string, error) {
	data := []byte(src)
	currModels, err := ParsePrismaSchema(src)
	if err != nil {
		return nil, fmt.Errorf("schema.prisma: %w", err)
	}
	if ok, err := tableExists(db, "_benmore_migrations"); err != nil || !ok {
		return nil, err
	}
	// The user-migration runner records each file it applies with an empty
	// source. Those rows are skipped: read as the newest row, one would mean
	// "no prior schema" and the preview would name no drops.
	var lastHash, lastSource string
	err = db.QueryRow(`SELECT source_hash, source FROM _benmore_migrations WHERE source <> '' ORDER BY id DESC LIMIT 1`).Scan(&lastHash, &lastSource)
	if err == sql.ErrNoRows || lastSource == "" || lastHash == schemaHash(string(data)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	prevModels, _ := ParsePrismaSchema(lastSource)
	var dropped []string
	for _, table := range DiffSchemas(prevModels, currModels).TablesDropped {
		if ok, err := tableExists(db, table); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		var n int64
		if err := db.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(table)).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			dropped = append(dropped, fmt.Sprintf("%s (%d rows)", table, n))
		}
	}
	return dropped, nil
}

// dbHasAppTables reports whether the database holds a table other than the
// framework's own and SQLite's.
func dbHasAppTables(db *sql.DB) bool {
	var one int
	return db.QueryRow(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\_benmore\_%' ESCAPE '\' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' LIMIT 1`).Scan(&one) == nil
}

// prismaMigrationPlan is what a load's Prisma step will do for a source, read
// from the database without changing it. A load and the write-time dry run
// both start here, so they generate the same migration.
type prismaMigrationPlan struct {
	upToDate   bool // the ledger is at this source and no relation is missing
	prevModels []PrismaModel
	lastSource string
	diff       MigrationDiff
}

func planPrismaMigration(q mutationQuerier, hash string, currModels []PrismaModel) (*prismaMigrationPlan, error) {
	plan := &prismaMigrationPlan{}
	// The last schema this instance applied, skipping the runner's file rows
	// (empty source): diffing from "no schema" would generate again the
	// migrations the instance already holds under another name. Same rule as
	// acknowledgedPrismaModels.
	var lastHash string
	row := q.QueryRow(`SELECT source_hash, source FROM _benmore_migrations WHERE source <> '' ORDER BY id DESC LIMIT 1`)
	_ = row.Scan(&lastHash, &plan.lastSource)
	missingRelations, err := missingPrismaForeignKeys(q, currModels)
	if err != nil {
		return nil, err
	}
	if lastHash == hash && len(missingRelations) == 0 {
		plan.upToDate = true
		return plan, nil
	}
	if plan.lastSource != "" {
		plan.prevModels, _ = ParsePrismaSchema(plan.lastSource)
	}
	// Reconcile the diff against the LIVE schema before emitting SQL.
	// A prev→curr diff alone is wrong when the live DB has ALTER'd
	// state the prev model doesn't know about (e.g. a prior partial
	// migration, a manual ALTER, a hot-reload where
	// _benmore_migrations got truncated): the generated SQL would
	// try ADD COLUMN again and fail with "duplicate column name".
	// So the diff is filtered against the live PRAGMA table_info and
	// already-present columns / indexes are dropped from the
	// migration.
	plan.diff = reconcileDiffAgainstLive(DiffSchemas(recordedModelsAsLive(plan.prevModels, currModels, q), currModels), q)
	plan.diff.RelationsAdded = missingRelations
	return plan, nil
}

// applyGeneratedPrismaMigrationTx runs a generated migration in tx: its UP
// section, the columns whose default is not a constant, the relation rebuilds
// and the foreign-key checks. journal receives the file's text whenever a step
// adds to it. The caller records the ledger row and ends tx.
func applyGeneratedPrismaMigrationTx(tx *sql.Tx, diff MigrationDiff, currModels []PrismaModel, sqlText string, journal func(string) error) error {
	// Apply only the UP section. The DOWN section lives in the file
	// for the rollback journal to read later - it must not run
	// during a forward apply.
	upSQL, _ := extractMigrationSection(sqlText)
	for _, stmt := range splitStatements(upSQL) {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || strings.HasPrefix(stmt, "--") {
			continue
		}
		if err := dropFrameworkIndexesForStatement(tx, stmt); err != nil { // scoping_indexes.go
			return &migrationStatementError{stmt, fmt.Errorf("%s: %w", truncate(stmt, 100), err)}
		}
		if _, err := tx.Exec(stmt); err != nil {
			return &migrationStatementError{stmt, fmt.Errorf("%s: %w", truncate(stmt, 100), err)}
		}
	}
	// Columns whose default is not a constant (prisma_migrate_nonconst.go).
	if deferred := prismaNonConstantColumns(diff); len(deferred) > 0 {
		statements, addErr := addNonConstantDefaultColumns(tx, deferred)
		if len(statements) > 0 {
			sqlText = appendPrismaUpJournal(sqlText, statements)
			if err := journal(sqlText); err != nil {
				return fmt.Errorf("write migration journal: %w", err)
			}
		}
		if addErr != nil {
			return addErr
		}
	}
	// New columns carry REFERENCES inline. Relations attached to existing
	// columns (including legacy same-source drift) need a preserving rebuild.
	// Reinspect inside this transaction, after CREATE/ALTER, so both paths share
	// one physical FK contract and either all schema/ledger changes commit or none.
	remaining, err := missingPrismaForeignKeys(tx, currModels)
	if err != nil {
		return err
	}
	var relationTables []string
	for table := range remaining {
		relationTables = append(relationTables, table)
	}
	sort.Strings(relationTables)
	for _, table := range relationTables {
		statements, repairErr := rebuildPrismaRelations(tx, table, remaining[table])
		sqlText = appendPrismaRelationJournal(sqlText, statements)
		if err := journal(sqlText); err != nil {
			return fmt.Errorf("write relation migration journal: %w", err)
		}
		if repairErr != nil {
			return repairErr
		}
	}
	// SQLite permits ADD COLUMN REFERENCES with a non-null default when the
	// connection has foreign_keys disabled. Validate those new inline FKs too;
	// constraint presence alone does not prove the existing backfill is valid.
	for table := range diff.RelationsAdded {
		if err := validateTableForeignKeys(tx, table); err != nil {
			return err
		}
	}
	return nil
}

func ApplyPrismaMigration(db *sql.DB, dir, prismaSrc string) (string, error) {
	return applyPrismaMigration(db, dir, prismaSrc, false)
}

const prismaRuntimeJournalPrefix = "runtime-prisma/"

func applyPrismaMigration(db *sql.DB, dir, prismaSrc string, runtimeJournal bool) (string, error) {
	return applyPrismaMigrationCtx(context.Background(), db, dir, prismaSrc, runtimeJournal, false)
}

// Reviewed app source must stay byte-identical after startup. Keep generated
// Prisma journals in the DB so snapshots retain both rollback SQL and ledger.
// ctx bounds the pending migration files it adopts, which are tenant-authored.
// checkOnly is a validation load (tryLoadApp; pre-migrate snapshots throttled).
func applyPrismaMigrationCtx(ctx context.Context, db *sql.DB, dir, prismaSrc string, runtimeJournal, checkOnly bool) (string, error) {
	// Runs in the app process at every boot: repair migration files created
	// owner-only under a restrictive umask, so the other process in the
	// app's group can read them (app_source_perms.go).
	repairAppSourceModes(dir)
	// Ensure the tracking table exists. Idempotent.
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS _benmore_migrations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			applied_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			source TEXT NOT NULL,
			source_hash TEXT NOT NULL
		)
	`); err != nil {
		return "", fmt.Errorf("create _benmore_migrations: %w", err)
	}
	if runtimeJournal {
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_prisma_runtime_journals (
			name TEXT PRIMARY KEY, sql TEXT NOT NULL
		)`); err != nil {
			return "", fmt.Errorf("create runtime migration journal: %w", err)
		}
	}

	currModels, err := ParsePrismaSchema(prismaSrc)
	if err != nil {
		return "", err
	}

	// Source equality is insufficient: a ledger row can record relations on
	// existing tables that have no physical FK. Check that contract on load.
	hash := schemaHash(prismaSrc)
	if os.Getenv("BENMORE_TEST_BOOT") == "1" {
		_, _ = db.Exec(`INSERT INTO _benmore_migrations (name, source, source_hash) VALUES (?, ?, ?)`,
			"test_schema", prismaSrc, hash)
		return "", nil
	}
	plan, err := planPrismaMigration(db, hash, currModels)
	if err != nil {
		return "", err
	}
	if plan.upToDate {
		if !runtimeJournal && !checkOnly {
			removeResolvedFailedMigrations(dir)
		}
		return "", nil
	}
	// Changes the generator does not apply (a type, nullability or default
	// change, a removed field or @unique) are in no migration file and leave
	// the live column in its old shape, so they are logged. The write that
	// made them answers with the same list (schemaWriteUnappliedChanges);
	// the load says it too.
	for _, w := range plan.diff.Warnings {
		log.Printf("SCHEMA CHANGE NOT APPLIED to the live database: %s", w)
	}
	for _, n := range prismaBackfillNotices(plan.diff) {
		log.Printf("SCHEMA BACKFILL: %s", n)
	}
	diff, prevModels, lastSource := plan.diff, plan.prevModels, plan.lastSource
	if diff.Empty() {
		// No SQL to run: the source changed only in formatting or in what
		// the generator does not apply (logged above). Record the new hash
		// so we stop diffing on every boot, but don't write a migration
		// file. This row is not a link in the file chain (prismaChainModels).
		_, _ = db.Exec(`INSERT INTO _benmore_migrations (name, source, source_hash) VALUES (?, ?, ?)`,
			"no_schema_change", prismaSrc, hash)
		if !runtimeJournal && !checkOnly {
			removeResolvedFailedMigrations(dir)
		}
		return "", nil
	}

	// The schema this database was last brought to.
	ackModels := prevModels
	if lastSource == "" {
		ackModels = acknowledgedPrismaModels(db)
	}
	// The schema the last migration file brought it to. A generated file
	// names it (Schema-From) so the app's other instance, which receives the
	// files, can reuse the file instead of generating its own for the same
	// change (prisma_migrate_adopt.go).
	chainModels := prismaChainModels(db)
	if !runtimeJournal {
		adopted, err := adoptPendingPrismaMigrations(ctx, db, dir, ackModels, currModels, prismaSrc, hash, checkOnly)
		if err != nil {
			return "", err
		}
		if len(adopted) > 0 {
			fmt.Fprintf(os.Stderr, "migration: applied %s for this schema change (copied from the app's other instance; no new file written)\n", strings.Join(adopted, ", "))
			if !checkOnly {
				removeResolvedFailedMigrations(dir)
			}
			return "", nil
		}
	}

	// Number the migration. Format: NNNN_YYYYMMDDHHMMSS_<slug>.sql so
	// they sort lexicographically and the timestamp + slug are both
	// readable.
	migDir := filepath.Join(dir, "migrations")
	next := 1
	if runtimeJournal {
		if err := db.QueryRow("SELECT COALESCE(MAX(id),0)+1 FROM _benmore_migrations").Scan(&next); err != nil {
			return "", err
		}
	} else {
		if err := os.MkdirAll(migDir, 0755); err != nil {
			return "", fmt.Errorf("create migrations/: %w", err)
		}
		_ = os.Chmod(migDir, appSourceDirMode)
		next = nextMigrationNumber(migDir)
	}
	// A restrictive umask degrades the directory's mode to 0700. Another
	// process in the app's group must be able to write shipped
	// migrations/*.sql into this dir, so it is widened to group-writable
	// (appSourceDirMode), as writeAppSourceFile does for files.
	timestamp := time.Now().UTC().Format("20060102T150405Z")
	slug := describeDiff(diff)
	filename := fmt.Sprintf("%04d_%s_%s.sql", next, timestamp, slug)
	filePath := filepath.Join(migDir, filename)
	ledgerName := filename
	if runtimeJournal {
		ledgerName = prismaRuntimeJournalPrefix + filename
	}

	// Destructive migrations (table drops) permanently delete every row in
	// the dropped table. Take a fresh VACUUM-INTO snapshot BEFORE applying so
	// `benmore restore` / auto-restore has a pre-drop backup to recover from.
	// The boot-time backup in loadApp runs AFTER LoadSchema (which calls us),
	// so without this the only "pre-migrate" backup would already reflect the
	// post-drop state, and a dropped table could not be recovered.
	// Every other change gets the ordinary pre-migrate snapshot here, for the
	// same reason: the loader's own one (schema_backup) is taken after this
	// returns, when it already holds the migrated database. A validation
	// load reuses one from the last checkBackupMinInterval, as the
	// loader does, so a failing migration retried on every edit cannot fill
	// the disk with copies. A database with no app table yet has nothing to
	// keep. The loader reuses the snapshot taken here instead of copying the
	// database a second time (noteLoadSnapshot).
	if len(diff.TablesDropped) == 0 && dbHasAppTables(db) && !(checkOnly && recentPreMigrateBackup(dir, checkBackupMinInterval)) {
		bkPath, err := preparePreMigrationBackup(dir, true)
		if err != nil {
			return "", err
		}
		noteLoadSnapshot(ctx, bkPath)
	}
	if len(diff.TablesDropped) > 0 {
		if bkPath, bkErr := backupDatabase(dir); bkErr != nil {
			return "", fmt.Errorf("pre-drop backup required before destructive migration %s: %w", filename, bkErr)
		} else if bkPath == "" {
			return "", fmt.Errorf("pre-drop backup required before destructive migration %s: no database snapshot created", filename)
		} else {
			noteLoadSnapshot(ctx, bkPath)
			log.Printf("DESTRUCTIVE MIGRATION %s: dropping table(s) %v - backed up to %s before applying",
				filename, diff.TablesDropped, filepath.Base(bkPath))
		}
	}

	sqlText := EmitMigrationSQL(diff, slug, timestamp)
	if !runtimeJournal {
		sqlText = withSchemaChainHeader(sqlText, prismaModelsDigest(chainModels), prismaModelsDigest(currModels))
		if err := writeAppSourceFile(filePath, []byte(sqlText)); err != nil {
			return "", fmt.Errorf("write migration: %w", err)
		}
	}

	// Apply the migration atomically. Every statement runs inside a
	// single transaction so a mid-batch failure leaves the database
	// in its pre-migration state. The _benmore_migrations row is
	// recorded inside the same transaction - either everything
	// commits (schema + bookkeeping in lockstep) or nothing does.
	//
	// SQLite quirk: CREATE TRIGGER / DROP TRIGGER inside a
	// transaction is fine, but `CREATE TABLE` followed by `INSERT`
	// into that table all in one tx works as expected. ALTER TABLE
	// ADD COLUMN is transactional too as of SQLite 3.25+.
	tx, err := db.BeginTx(withLongWriteTx(context.Background(), "prisma migration"), nil)
	if err != nil {
		return ledgerName, fmt.Errorf("begin migration tx: %w", err)
	}
	rollback := func(cause error) (string, error) {
		_ = tx.Rollback()
		if runtimeJournal {
			return "", fmt.Errorf("apply migration %s: %w", ledgerName, cause)
		}
		// Move the failed migration to <filename>.failed so it stays
		// visible to operators (the SQL that broke is the most valuable
		// artifact for debugging). Deleting it would lose that. The
		// .failed file is skipped by RunMigrations (it only reads
		// *.sql), and ApplyPrismaMigration's diff path sees only the
		// schema source hash - it doesn't care about files on disk for
		// the fast-path check.
		//
		// On next boot, the diff will re-emit the same migration with a
		// fresh timestamp + name. If the underlying schema bug is fixed,
		// the new migration succeeds. If not, the failure DEDUPS against
		// the .failed file already on disk (same SQL body, comments
		// stripped) and the retry copy is deleted, so a migration that
		// fails on every boot keeps one .failed file, not one per boot.
		if dup := findExistingFailedDup(migDir, sqlText); dup != "" {
			_ = os.Remove(filePath)
			log.Printf("MIGRATION FAILED (same failure already recorded at migrations/%s - retry copy not kept). Cause: %s",
				dup, cause)
		} else if mvErr := os.Rename(filePath, filePath+".failed"); mvErr != nil {
			// Fall back to delete if rename couldn't work (cross-fs etc).
			_ = os.Remove(filePath)
		} else {
			log.Printf("MIGRATION FAILED - kept the SQL at migrations/%s.failed for inspection. Cause: %s",
				filepath.Base(filename), cause)
		}
		return "", fmt.Errorf("apply migration %s: %w", filename, cause)
	}
	if err := applyGeneratedPrismaMigrationTx(tx, diff, currModels, sqlText, func(text string) error {
		sqlText = text
		if runtimeJournal {
			return nil
		}
		return writeAppSourceFile(filePath, []byte(text))
	}); err != nil {
		return rollback(err)
	}
	if _, err := tx.Exec(`INSERT INTO _benmore_migrations (name, source, source_hash) VALUES (?, ?, ?)`,
		ledgerName, prismaSrc, hash); err != nil {
		return rollback(fmt.Errorf("record migration: %w", err))
	}
	if runtimeJournal {
		if _, err := tx.Exec("INSERT INTO _benmore_prisma_runtime_journals(name,sql) VALUES (?,?)", ledgerName, sqlText); err != nil {
			return rollback(fmt.Errorf("record runtime migration journal: %w", err))
		}
	}
	if err := tx.Commit(); err != nil {
		return rollback(fmt.Errorf("commit migration: %w", err))
	}
	if !runtimeJournal && !checkOnly {
		removeResolvedFailedMigrations(dir)
	}
	return ledgerName, nil
}

// removeResolvedFailedMigrations deletes the failed generated migrations kept
// in migrations/ once the database is at the declared schema: the generator
// always diffs from the last applied schema, so a failure recorded before is
// superseded. Left in place, such a file would read as drift between an
// app's instances. A file that cannot be removed is left; the files are
// opened through the app root so a link cannot point the removal elsewhere.
func removeResolvedFailedMigrations(dir string) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	f, err := root.Open("migrations")
	if err != nil {
		return
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !isGeneratedFailedMigration("migrations/"+e.Name()) {
			continue
		}
		if err := root.Remove("migrations/" + e.Name()); err == nil {
			log.Printf("migration: removed migrations/%s - the schema is now migrated, so this earlier failure no longer applies", e.Name())
		}
	}
}

func prismaMigrationArtifactPath(name string) (string, error) {
	if strings.HasPrefix(name, prismaRuntimeJournalPrefix) {
		name = strings.TrimPrefix(name, prismaRuntimeJournalPrefix)
	}
	if name == "" || strings.ContainsAny(name, `/\\`) || !strings.HasSuffix(name, ".sql") {
		return "", fmt.Errorf("invalid Prisma migration artifact name")
	}
	return "migrations/" + name, nil
}

// RollbackPrismaMigration undoes the most recent N applied migrations.
// For each, it reads the DOWN section from the DB journal or conventional
// migration file, executes the reverse statements inside a transaction,
// and deletes the ledger and DB journal rows. If delete=true it also removes
// conventional migration files from disk.
//
// Tables dropped by the forward migration are recreated by re-emitting
// the previous schema's CREATE TABLE statements from the second-most-
// recent _benmore_migrations.source - the file's DOWN section can't
// hold the dropped table's shape because we don't know its columns
// when emitting forward.
//
// Returns the list of rolled-back migration filenames (most-recent
// first). On the first error, stops and reports it; rows already
// rolled back are kept rolled back (each was its own transaction).
func RollbackPrismaMigration(db *sql.DB, dir string, count int, deleteFiles bool) ([]string, error) {
	if count <= 0 {
		count = 1
	}
	rows, err := db.Query(
		`SELECT id, name, source FROM _benmore_migrations ORDER BY id DESC LIMIT ?`,
		count)
	if err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	type migRow struct {
		id     int64
		name   string
		source string
	}
	var pending []migRow
	for rows.Next() {
		var m migRow
		if err := rows.Scan(&m.id, &m.name, &m.source); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan migration row: %w", err)
		}
		pending = append(pending, m)
	}
	if err := finishRows(rows); err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	if len(pending) == 0 {
		return nil, fmt.Errorf("no migrations to roll back")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var done []string

	for i, m := range pending {
		path, err := prismaMigrationArtifactPath(m.name)
		if err != nil {
			return done, err
		}
		var fileData []byte
		runtimeJournal := strings.HasPrefix(m.name, prismaRuntimeJournalPrefix)
		if runtimeJournal {
			err = db.QueryRow("SELECT sql FROM _benmore_prisma_runtime_journals WHERE name=?", m.name).Scan(&fileData)
		} else {
			fileData, err = root.ReadFile(path)
		}
		if err != nil {
			return done, fmt.Errorf("read %s: %w", m.name, err)
		}
		_, downSQL := extractMigrationSection(string(fileData))
		if strings.Contains(downSQL, prismaRelationExplicitRollback) {
			return done, fmt.Errorf("rollback %s: added relations require an explicit migration that preserves current data and related rows", m.name)
		}

		// Figure out which prior source we should use as the
		// "restored" state. After rolling THIS migration back, the
		// schema should match the source from the migration BEFORE
		// this one. That's whatever row has the next-lower id in
		// _benmore_migrations - which may NOT be in the rollback set
		// (if we're only rolling back the most recent and prior
		// migrations stay applied, prior == row with id = m.id-1...
		// but ids aren't guaranteed contiguous, so query by ordering).
		var priorSource string
		if i+1 < len(pending) {
			// Next-deeper migration in the rollback set is the
			// "prior" relative to m.
			priorSource = pending[i+1].source
		} else {
			// We're at the deepest rollback. Ask the DB for the
			// migration that comes just before m in id order - that
			// row stays applied, so it's the schema state we should
			// restore TO.
			_ = db.QueryRow(
				`SELECT source FROM _benmore_migrations WHERE id < ? ORDER BY id DESC LIMIT 1`,
				m.id).Scan(&priorSource)
		}

		// Re-emit CREATE TABLE for any tables this migration dropped.
		// We discover them by diffing the prior source against the
		// current source (one we're rolling back from): tables that
		// exist in prior but not current need to be recreated.
		var recreateSQL string
		if priorSource != "" {
			priorModels, _ := ParsePrismaSchema(priorSource)
			currModels, _ := ParsePrismaSchema(m.source)
			// By table, as DiffSchemas decides drops: a renamed model that
			// kept its table is not a drop.
			currTables := map[string]bool{}
			for _, cm := range currModels {
				currTables[cm.Table] = true
			}
			var toRecreate []PrismaModel
			for _, pm := range priorModels {
				if !currTables[pm.Table] {
					toRecreate = append(toRecreate, pm)
				}
			}
			if len(toRecreate) > 0 {
				recreateSQL = EmitSQL(toRecreate)
			}
		}

		tx, err := db.BeginTx(withLongWriteTx(context.Background(), "prisma migration rollback"), nil)
		if err != nil {
			return done, fmt.Errorf("begin rollback tx: %w", err)
		}
		txRollback := func(cause error) error {
			_ = tx.Rollback()
			return fmt.Errorf("rollback %s: %w", m.name, cause)
		}
		// First the DOWN statements from the file.
		for _, stmt := range splitStatements(downSQL) {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || strings.HasPrefix(stmt, "--") {
				continue
			}
			if err := dropFrameworkIndexesForStatement(tx, stmt); err != nil { // scoping_indexes.go
				return done, txRollback(fmt.Errorf("%s: %w", truncate(stmt, 100), err))
			}
			if _, err := tx.Exec(stmt); err != nil {
				return done, txRollback(fmt.Errorf("%s: %w", truncate(stmt, 100), err))
			}
		}
		// Then recreate dropped tables.
		if recreateSQL != "" {
			for _, stmt := range splitStatements(recreateSQL) {
				stmt = strings.TrimSpace(stmt)
				if stmt == "" || strings.HasPrefix(stmt, "--") {
					continue
				}
				if _, err := tx.Exec(stmt); err != nil {
					return done, txRollback(fmt.Errorf("recreate %s: %w", truncate(stmt, 100), err))
				}
			}
		}
		// Drop the bookkeeping row.
		if _, err := tx.Exec(`DELETE FROM _benmore_migrations WHERE name = ?`, m.name); err != nil {
			return done, txRollback(fmt.Errorf("delete row: %w", err))
		}
		if runtimeJournal {
			if _, err := tx.Exec("DELETE FROM _benmore_prisma_runtime_journals WHERE name=?", m.name); err != nil {
				return done, txRollback(fmt.Errorf("delete runtime journal: %w", err))
			}
		}
		if err := tx.Commit(); err != nil {
			return done, txRollback(err)
		}

		if deleteFiles && !runtimeJournal {
			_ = root.Remove(path)
		}
		done = append(done, m.name)
	}
	return done, nil
}

// nextMigrationNumber scans migrations/ for the highest existing
// NNNN_ prefix and returns the next integer. Starts at 1.
func nextMigrationNumber(migDir string) int {
	entries, err := os.ReadDir(migDir)
	if err != nil {
		return 1
	}
	max := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		m := migrationNumberRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		var n int
		fmt.Sscanf(m[1], "%d", &n)
		if n > max {
			max = n
		}
	}
	return max + 1
}

var migrationNumberRe = regexp.MustCompile(`^(\d+)_`)

func schemaHash(src string) string {
	h := sha256.Sum256([]byte(src))
	return hex.EncodeToString(h[:])
}
