//go:build !cli

package main

import (
	"strings"
	"testing"
)

const accessOpensSchema = `model Task {
  id Int @id @default(autoincrement())
  title String
  user_id Int?
}
model Project {
  id Int @id @default(autoincrement())
  name String
  org_id Int
}
model Page {
  id Int @id @default(autoincrement())
  title String
  published Boolean @default(false)
}
model Org {
  id Int @id @default(autoincrement())
  name String
}
model Member {
  id Int @id @default(autoincrement())
  org_id Int
  user_id Int
  status String @default("active")
  active Boolean @default(true)
}
`

const accessOpensGroups = "groups: {table: members, key: org_id, user_field: user_id}\n"

// Declarations whose effect a builder does not see from the file: who can do
// what today, and the line to write. The second half of each pair says it.
func TestAccessDeclarationWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, appYAML string
		want          []string // in one warning; empty = no warning holding `not`
		not           string
		docs          string
	}{
		{"write covers creates only, owner table", "access:\n  tasks: {write: admin}\n",
			[]string{"access.tasks: `write: admin` covers creates only", "update and delete has no rule", "row's user_id", "`update: admin` and `delete: admin`"}, "", "access.operations"},
		{"write covers creates only, tenant table", accessOpensGroups + "access:\n  projects: {write: \"role:lead\", update: admin}\n",
			[]string{"access.projects: `write: role:lead`", "every member of the row's tenant (org_id)", "`delete: admin`"}, "", "access.operations"},
		{"every operation has a rule", "access:\n  tasks: {write: admin, update: self, delete: admin}\n", nil, "covers creates only", ""},
		{"all covers every operation", "access:\n  tasks: {all: admin}\n", nil, "covers creates only", ""},
		{"creates open to the owner", "access:\n  tasks: {write: self}\n", nil, "covers creates only", ""},
		{"no owner and no tenant key", "access:\n  pages: {write: admin}\n", nil, "covers creates only", ""},

		{"public_read_when under anon", "access:\n  pages: {read: anon}\nscopes:\n  pages: {public_read_when: \"published = 1\"}\n",
			[]string{"scopes.pages.public_read_when is not applied", "access.pages.read is `anon`", "`read: admin`"}, "", "scoping.how"},
		{"public_read_when under everyone", "access:\n  tasks: {read: everyone}\nscopes:\n  tasks: {public_read_when: \"title = 'x'\"}\n",
			[]string{"every signed-in user reads every row", "`read: self`"}, "", "scoping.how"},
		{"public_read_when under self", "access:\n  tasks: {read: self}\nscopes:\n  tasks: {public_read_when: \"title = 'x'\"}\n", nil, "public_read_when", ""},

		{"scopes leave out a table access opens", "roles:\n  user: {scopes: \"pages:read\"}\naccess:\n  tasks: {read: self}\n  pages: {read: everyone}\n",
			[]string{"roles: and access: disagree", "tasks: read (self)", "table_scopes: access"}, "", "rbac.gotchas"},
		{"table_scopes: access", "table_scopes: access\nroles:\n  user: {scopes: \"pages:read\"}\naccess:\n  tasks: {read: self}\n", nil, "disagree", ""},
		{"scopes agree", "roles:\n  user: {scopes: \"pages:read tasks:read\"}\naccess:\n  tasks: {read: self}\n", nil, "disagree", ""},

		{"text active_field", "groups: {table: members, key: org_id, user_field: user_id, active_field: status}\n",
			[]string{"groups.active_field is members.status, a text column", "`suspended`", "`active_field: active`"}, "", "scoping.live_membership"},
		{"boolean active_field", "groups: {table: members, key: org_id, user_field: user_id, active_field: active}\n", nil, "active_field", ""},

		{"read_audit_sync alone", "auth: {read_audit_sync: true}\n",
			[]string{"auth.read_audit_sync is on and auth.read_audit is not set", "no read is recorded"}, "", "audit.read_coverage"},
		{"read_audit names no table", "auth: {read_audit: \"tasks,tasks:admin\"}\n",
			[]string{`auth.read_audit names "tasks:admin", which`, "a role included"}, "", "audit.read_coverage"},
		{"read_audit names tables", "auth: {read_audit: \"tasks, from_migration\", read_audit_sync: true}\n", nil, "read_audit", ""},
		{"read_audit of every table", "auth: {read_audit: \"*\"}\n", nil, "read_audit", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeApp(t, map[string]string{"schema.prisma": accessOpensSchema, "app.yaml": tc.appYAML,
				"migrations/001_extra.sql": "CREATE TABLE IF NOT EXISTS from_migration (id INTEGER PRIMARY KEY);\n"})
			for _, f := range RunSourceCheck(dir, "").Findings {
				if len(tc.want) == 0 {
					if strings.Contains(f.Message, tc.not) {
						t.Errorf("unexpected finding: %+v", f)
					}
					continue
				}
				matched := true
				for _, want := range tc.want {
					matched = matched && strings.Contains(f.Message, want)
				}
				if matched {
					if f.Severity != "warning" {
						t.Errorf("severity %q, want warning", f.Severity)
					}
					if at := checkFindingDocs(f); at != tc.docs {
						t.Errorf("docs %q, want %q", at, tc.docs)
					}
					return
				}
			}
			if len(tc.want) > 0 {
				t.Errorf("no finding holds all of %q in %+v", tc.want, RunSourceCheck(dir, "").Findings)
			}
		})
	}
}

// A rule inside a role list can never match: the write gate refuses it and
// names the way to combine the two.
func TestRoleListRefusesAnotherMode(t *testing.T) {
	for _, mode := range []string{"owner_or_role:manager,member-of:members(org_id, user_id)", "role:perm:tasks:read", "owner_or_role:role:manager"} {
		if msg := ValidateOnWrite("app.yaml", "access:\n  tasks: {read: \""+mode+"\"}\n"); !strings.Contains(msg, "access.tasks") || !strings.Contains(msg, "member-of:") {
			t.Errorf("%s: %q", mode, msg)
		}
	}
	if msg := ValidateOnWrite("app.yaml", "access:\n  tasks: {read: \"owner_or_role:manager,lead\"}\n"); msg != "" {
		t.Errorf("a plain role list is refused: %s", msg)
	}
}

// A member-of: rule whose membership source is a view, or the protected table
// itself, creates the row and adds no membership row; one read through an
// ordinary membership table still joins the creator.
func TestMemberOfViewAndSelfTakeNoAutoJoin(t *testing.T) {
	app, _ := auditApp(t)
	mustExec(t, app.DB, `CREATE TABLE students (id INTEGER PRIMARY KEY, assigned_tutor_id INTEGER, name TEXT)`)
	mustExec(t, app.DB, `CREATE VIEW room_readers AS SELECT room_id, member_id FROM room_members`)
	for _, tc := range []struct {
		table, rule string
		want        bool
	}{
		{"rooms", "member-of:room_members(room_id, member_id)", true},
		{"rooms", "member-of:room_readers(room_id, member_id)", false},
		{"rooms", "member-of:room_readers(room_id=id, member_id)", false},
		{"students", "member-of:students(id, assigned_tutor_id)", false},
	} {
		rule := parseMemberOf(tc.rule)
		if rule == nil {
			t.Fatalf("%s does not parse", tc.rule)
		}
		if got := memberOfAutoJoins(app.DB, app, tc.table, rule); got != tc.want {
			t.Errorf("%s on %s: auto-join %v, want %v", tc.rule, tc.table, got, tc.want)
		}
	}
}
