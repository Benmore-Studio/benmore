//go:build !cli

package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// accessRecipeFiles is one app built from the recipes the reference shows for
// shapes no access mode states by itself. TestAccessRecipesWork runs them;
// TestAccessRecipesAreInTheReference holds the reference to the same text.
var accessRecipeFiles = map[string]string{
	"schema.prisma": `model Patient {
  id Int @id @default(autoincrement())
  name String
  user_id Int?
}
model Clinic {
  id Int @id @default(autoincrement())
  name String
}
model ClinicMember {
  id Int @id @default(autoincrement())
  clinic_id Int
  user_id Int
  member_role String @default("nurse")
  active Boolean @default(true)
  off_by_clinic Boolean @default(false)
  @@unique([clinic_id, user_id])
}
model Doctor {
  id Int @id @default(autoincrement())
  user_id Int
}
model CareLink {
  id Int @id @default(autoincrement())
  patient_id Int
  doctor_id Int
}
model Student {
  id Int @id @default(autoincrement())
  name String
  assigned_tutor_id Int?
}
model Reading {
  id Int @id @default(autoincrement())
  value Int
  source String @default("manual")
  user_id Int?
}
model Diary {
  id Int @id @default(autoincrement())
  entry String
  user_id Int?
  @@map("diaries")
}
model Project {
  id Int @id @default(autoincrement())
  name String
  user_id Int?
  tasks Task[]
}
model Task {
  id Int @id @default(autoincrement())
  title String
  user_id Int?
  project_id Int
  project Project @relation(fields: [project_id], references: [id])
}
model Deal {
  id Int @id @default(autoincrement())
  title String
  start_date DateTime?
  end_date DateTime?
  user_id Int?
}
model Setting {
  id Int @id @default(autoincrement())
  key String
  value String
  user_id Int?
  @@unique([user_id, key])
}
model RolePermission {
  id Int @id @default(autoincrement())
  clinic_id Int
  member_role String
  permission String
  @@unique([clinic_id, member_role, permission])
}
model AdminGranter {
  id Int @id @default(autoincrement())
  user_id Int
}
model Product {
  id Int @id @default(autoincrement())
  name String
  user_id Int?
  @@fulltext([name])
}
`,
	"app.yaml": `site_name: Recipes
auth: {identifier: email}
groups:
  table: clinic_members
  key: clinic_id
  user_field: user_id
  role_field: member_role
  active_field: active
access:
  patients:
    read: "member-of:patient_readers(patient_id=id, reader_id)"
    write: everyone
    update: self
    delete: self
  students:
    read: "member-of:students(id, assigned_tutor_id)"
    write: everyone
    update: "member-of:students(id, assigned_tutor_id)"
    delete: admin
  readings: {all: self}
  diaries: {all: "off"}
  role_permissions: {read: group, write: "role:clinic_admin", update: "role:clinic_admin", delete: "role:clinic_admin"}
`,
	"admin.yaml":                 "tables:\n  _benmore_users: {readonly: true}\n",
	"migrations/001_recipes.sql": accessRecipeView + accessRecipeCascade + accessRecipeDates + accessRecipeAdminGrant,
	"hooks.yaml":                 accessRecipeReadOnlyHook,
	"flows/my-diary.yaml":        recipeFlow("GET", "/api/my-diary", "", "SELECT id, entry FROM diaries WHERE user_id = :user_id"),
	"flows/setting.yaml":         recipeFlow("PUT", "/api/my-settings", "", accessRecipeUpsert),
	"flows/invite.yaml":          recipeFlow("POST", "/api/invite", "org: \"${{ user.group_id || 0 }}\"", accessRecipeInvite),
	"flows/close.yaml": `on:
  request: {method: POST, path: /api/close-case, auth: required}
jobs:
  run:
    steps:
      - id: may
        run: sql
        with:
          params: { org: "${{ user.group_id || 0 }}" }
          query: |
            ` + strings.ReplaceAll(accessRecipePermission, "\n", "\n            ") + `
      - if: ${{ !steps.may.outputs.rows }}
        run: respond
        with: { status: 403, json: { error: forbidden } }
      - run: respond
        with: { status: 200, json: { closed: true } }
`,
	"flows/patients-only.yaml": `on:
  request: {method: GET, path: /api/patients-only, auth: required}
jobs:
  run:
    steps:
      - if: ${{ user.role != 'patient' }}
        run: respond
        with: { status: 403, json: { error: forbidden } }
      - run: respond
        with: { status: 200, json: { welcome: true } }
`,
	"flows/suggest.yaml": recipeFlow("GET", "/api/suggest", "", accessRecipeSuggest),
}

func recipeFlow(method, path, params, query string) string {
	flow := "on:\n  request: {method: " + method + ", path: " + path + ", auth: required}\njobs:\n  run:\n    steps:\n      - id: found\n        run: sql\n        with:\n"
	if params != "" {
		flow += "          params: { " + params + " }\n"
	}
	return flow + "          query: |\n            " + strings.ReplaceAll(strings.TrimSpace(query), "\n", "\n            ") +
		"\n      - run: respond\n        with: { status: 200, json: { rows: \"${{ steps.found.outputs.rows }}\" } }\n"
}

const accessRecipeView = `CREATE VIEW patient_readers AS
  SELECT id AS patient_id, user_id AS reader_id FROM patients WHERE user_id IS NOT NULL
  UNION SELECT c.patient_id, d.user_id FROM care_links c JOIN doctors d ON d.id = c.doctor_id
  UNION SELECT p.id, u.id FROM patients p JOIN _benmore_users u ON u.role = 'manager';
`

const accessRecipeCascade = `CREATE TRIGGER projects_take_tasks BEFORE DELETE ON projects
BEGIN DELETE FROM tasks WHERE project_id = OLD.id; END;
`

const accessRecipeDates = `CREATE TRIGGER deals_dates_new BEFORE INSERT ON deals WHEN NEW.end_date < NEW.start_date
BEGIN SELECT RAISE(ABORT, 'End date must be after start date'); END;
CREATE TRIGGER deals_dates_change BEFORE UPDATE ON deals WHEN NEW.end_date < NEW.start_date
BEGIN SELECT RAISE(ABORT, 'End date must be after start date'); END;
`

const accessRecipeAdminGrant = `CREATE TRIGGER only_granters_make_admins BEFORE INSERT ON _benmore_user_roles
WHEN NEW.role = 'admin' AND NOT EXISTS (SELECT 1 FROM admin_granters WHERE user_id = NEW.granted_by)
BEGIN SELECT RAISE(ABORT, 'this account may not make admins'); END;
`

const accessRecipeReadOnlyHook = `before_update:
  readings:
    - sql: "SELECT 'Imported readings cannot be changed' AS error"
      when: "old_source = 'import'"
before_delete:
  readings:
    - sql: "SELECT 'Imported readings cannot be deleted' AS error"
      when: "source = 'import'"
`

const accessRecipeUpsert = `INSERT INTO settings (user_id, key, value) VALUES (:user_id, :key, :value)
ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value
RETURNING id, key, value`

const accessRecipeInvite = `INSERT INTO clinic_members (clinic_id, user_id, member_role)
SELECT :org, u.id, 'nurse' FROM _benmore_users u
WHERE u.email = :email AND EXISTS (SELECT 1 FROM clinic_members me
  WHERE me.clinic_id = :org AND me.user_id = :user_id AND me.active = 1 AND me.member_role = 'clinic_admin')
RETURNING id, member_role`

const accessRecipePermission = `SELECT 1 AS ok FROM clinic_members m
JOIN role_permissions p ON p.clinic_id = m.clinic_id AND p.member_role = m.member_role
WHERE m.clinic_id = :org AND m.user_id = :user_id AND m.active = 1 AND p.permission = 'cases.close'`

const accessRecipeSuggest = `WITH RECURSIVE pieces(i, piece) AS (
  SELECT 1, substr(lower(:q), 1, 3)
  UNION ALL SELECT i + 1, substr(lower(:q), i + 1, 3) FROM pieces WHERE i + 3 <= length(:q) AND i < 60)
SELECT p.id, p.name, (SELECT COUNT(DISTINCT piece) FROM pieces WHERE instr(lower(p.name), piece) > 0) AS matched
FROM products_fts JOIN products p ON p.rowid = products_fts.rowid
WHERE products_fts MATCH (SELECT group_concat('"' || replace(piece, '"', '""') || '"', ' OR ') FROM pieces)
  AND p.user_id = :user_id
ORDER BY matched DESC, p.name LIMIT 5`

func TestAccessRecipesWork(t *testing.T) {
	dir := writeApp(t, accessRecipeFiles)
	for _, f := range RunSourceCheck(dir, "").Findings {
		t.Errorf("check: %+v", f)
	}
	app, err := loadAppForServerTests(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	mux := buildAppMux(app, false, "https://recipes.example.com")
	owner, ownerSID := gateUser(t, app, "owner@example.com")
	doctor, doctorSID := gateUser(t, app, "doctor@example.com")
	other, otherSID := gateUser(t, app, "other@example.com")
	manager, _ := gateUser(t, app, "manager@example.com")
	mustExec(t, app.DB, fmt.Sprintf("UPDATE _benmore_users SET role = 'manager' WHERE id = %d", manager))
	managerSID := CreateSession(app.DB, manager, "manager@example.com", "manager", 0)
	call := func(method, path, body, sid string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "https://recipes.example.com"+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Authorization", "Bearer "+sid)
		mux.ServeHTTP(w, r)
		return fmt.Sprintf("%d %s", w.Code, strings.TrimSpace(w.Body.String())) + " " + w.Header().Get("X-Member-Of-AutoJoin")
	}
	expect := func(what, got, prefix string, holds ...string) {
		t.Helper()
		if !strings.HasPrefix(got, prefix) {
			t.Errorf("%s: %s, want %s", what, got, prefix)
		}
		for _, want := range holds {
			if not, ok := strings.CutPrefix(want, "!"); ok == strings.Contains(got, strings.TrimPrefix(want, "!")) && ok {
				t.Errorf("%s: %s, must not hold %q", what, got, not)
			} else if !ok && !strings.Contains(got, want) {
				t.Errorf("%s: %s, want it to hold %q", what, got, want)
			}
		}
	}

	// A view as the membership source: the owner, the linked doctor and the
	// role holder read the row, nobody else; creates work on every route.
	expect("create a patient", call("POST", "/api/patients", `{"name":"Ada"}`, ownerSID), "200", "!failed")
	expect("batch", call("POST", "/api/patients/batch", `[{"name":"Grace"}]`, ownerSID), "20", "!error")
	expect("transaction", call("POST", "/api/_transaction", `{"operations":[{"action":"insert","table":"patients","data":{"name":"Edsger"}}]}`, ownerSID), "200", "!\"error\"")
	mustExec(t, app.DB, fmt.Sprintf("INSERT INTO doctors (id, user_id) VALUES (5, %d)", doctor))
	mustExec(t, app.DB, "INSERT INTO care_links (patient_id, doctor_id) VALUES (1, 5)")
	expect("owner reads", call("GET", "/api/patients", "", ownerSID), "200", "Ada", "Grace", "Edsger")
	expect("doctor reads", call("GET", "/api/patients", "", doctorSID), "200", "Ada", "!Grace")
	expect("role holder reads", call("GET", "/api/patients", "", managerSID), "200", "Ada", "Grace")
	expect("another user reads", call("GET", "/api/patients", "", otherSID), "200 []")

	// A table that names itself: another owner column.
	expect("create a student", call("POST", "/api/students", fmt.Sprintf(`{"name":"Lin","assigned_tutor_id":%d}`, doctor), ownerSID), "200", "!failed")
	expect("tutor reads", call("GET", "/api/students", "", doctorSID), "200", "Lin")
	expect("creator does not", call("GET", "/api/students", "", ownerSID), "200 []")

	// Rows marked by a column are read-only.
	mustExec(t, app.DB, fmt.Sprintf("INSERT INTO readings (id, value, source, user_id) VALUES (1, 5, 'import', %d), (2, 6, 'manual', %d)", owner, owner))
	expect("change an imported row", call("PATCH", "/api/readings/1", `{"value":9}`, ownerSID), "422", "Imported readings cannot be changed")
	expect("unmark it", call("PATCH", "/api/readings/1", `{"source":"manual"}`, ownerSID), "422")
	expect("delete it", call("DELETE", "/api/readings/1", "", ownerSID), "422", "Imported readings cannot be deleted")
	expect("change a manual row", call("PATCH", "/api/readings/2", `{"value":9}`, ownerSID), "200")

	// Rows no admin reads through the table's API.
	mustExec(t, app.DB, fmt.Sprintf("INSERT INTO diaries (entry, user_id) VALUES ('mine', %d), ('theirs', %d)", owner, other))
	adminSID := adminGateUser(t, app, "admin@example.com")
	expect("admin on an off table", call("GET", "/api/diaries", "", adminSID), "404")
	expect("own diary", call("GET", "/api/my-diary", "", ownerSID), "200", "mine", "!theirs")

	// A trigger deletes the children with the parent.
	expect("project", call("POST", "/api/projects", `{"name":"P"}`, ownerSID), "200")
	expect("task", call("POST", "/api/tasks", `{"title":"T","project_id":1}`, ownerSID), "200")
	expect("delete the project", call("DELETE", "/api/projects/1", "", ownerSID), "200")
	assertCount(t, app, "SELECT COUNT(*) FROM tasks", 0)

	// A trigger holds on every write and its text reaches the caller.
	expect("bad dates", call("POST", "/api/deals", `{"title":"D","start_date":"2026-05-02","end_date":"2026-05-01"}`, ownerSID), "4", "End date must be after start date")
	expect("good dates", call("POST", "/api/deals", `{"title":"D","start_date":"2026-05-01","end_date":"2026-05-02"}`, ownerSID), "200")

	// Upsert.
	expect("first value", call("PUT", "/api/my-settings", `{"key":"theme","value":"dark"}`, ownerSID), "200", "dark")
	expect("second value", call("PUT", "/api/my-settings", `{"key":"theme","value":"light"}`, ownerSID), "200", "light")
	assertCount(t, app, "SELECT COUNT(*) FROM settings", 1)

	// Invite with a role, by a tenant admin only; the tenant's own permissions.
	mustExec(t, app.DB, fmt.Sprintf("INSERT INTO clinic_members (clinic_id, user_id, member_role) VALUES (1, %d, 'clinic_admin')", owner))
	expect("tenant admin sets a permission", call("POST", "/api/role_permissions", `{"member_role":"clinic_admin","permission":"cases.close"}`, ownerSID), "200", `"member_role":"clinic_admin"`)
	expect("invite", call("POST", "/api/invite", `{"email":"doctor@example.com"}`, ownerSID), "200", "nurse")
	expect("invite by a nurse", call("POST", "/api/invite", `{"email":"other@example.com"}`, doctorSID), "200", `"rows":[]`)
	expect("permission held", call("POST", "/api/close-case", `{}`, ownerSID), "200", "closed")
	expect("a nurse sets none", call("POST", "/api/role_permissions", `{"member_role":"nurse","permission":"cases.close"}`, doctorSID), "403")
	expect("permission not held", call("POST", "/api/close-case", `{}`, doctorSID), "403")
	mustExec(t, app.DB, fmt.Sprintf("UPDATE _benmore_users SET role = 'patient' WHERE id = %d", other))
	patientSID := CreateSession(app.DB, other, "other@example.com", "patient", 0)
	expect("a patient's page", call("GET", "/api/patients-only", "", patientSID), "200", "welcome")
	expect("a patient's page, admin", call("GET", "/api/patients-only", "", adminSID), "403")

	// Switching a tenant off through its members, and back on.
	expect("a member's tenant", call("GET", "/api/_auth/profile", "", doctorSID), "200", `"group_id":"1"`)
	mustExec(t, app.DB, "UPDATE clinic_members SET active = 0, off_by_clinic = 1 WHERE clinic_id = 1 AND active = 1")
	expect("switched off", call("GET", "/api/_auth/profile", "", doctorSID), "200", `"group_id":null`)
	expect("own membership row", call("GET", "/api/clinic_members", "", doctorSID), "200", `"member_role":"nurse"`)
	mustExec(t, app.DB, "UPDATE clinic_members SET active = 1, off_by_clinic = 0 WHERE clinic_id = 1 AND off_by_clinic = 1")
	expect("switched on", call("GET", "/api/_auth/profile", "", doctorSID), "200", `"group_id":"1"`)

	// Suggestions for a misspelt search stay inside the caller's rows.
	mustExec(t, app.DB, fmt.Sprintf("INSERT INTO products (name, user_id) VALUES ('Accommodation', %d), ('Transport', %d), ('Accommodation of another', %d)", owner, owner, other))
	expect("suggest", call("GET", "/api/suggest?q=acomodation", "", ownerSID), "200", `"Accommodation"`, "!Transport", "!another")
	expect("suggest, quote", call("GET", "/api/suggest?q=%22a%22b", "", ownerSID), "200")
	expect("suggest, short", call("GET", "/api/suggest?q=a", "", ownerSID), "200", `"rows":[]`)

	// Only a listed account makes admins; the panel's role form is closed.
	grant := fmt.Sprintf("/api/_auth/users/%d/roles", other)
	expect("grant refused", call("POST", grant, `{"role":"admin"}`, adminSID), "500", "grant failed")
	mustExec(t, app.DB, "INSERT INTO admin_granters (user_id) SELECT id FROM _benmore_users WHERE email = 'admin@example.com'")
	expect("grant allowed", call("POST", grant, `{"role":"admin"}`, adminSID), "20")
}

// The reference shows the SQL and hooks the test above runs, so a recipe that
// stops working cannot stay in the reference unnoticed.
func TestAccessRecipesAreInTheReference(t *testing.T) {
	squeeze := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for _, r := range []struct{ topic, key, recipe string }{
		{"access", "member_of", accessRecipeView},
		{"schema", "referential_actions", accessRecipeCascade},
		{"schema", "cross_field_validators", accessRecipeDates},
		{"auth", "who_makes_admins", accessRecipeAdminGrant},
		{"flows", "upsert_select", accessRecipeUpsert},
		{"scoping", "tenant_roles", accessRecipeInvite},
		{"rbac", "tenant_permissions", strings.NewReplacer("clinic_id", "company_id", "clinic_members", "company_members").Replace(accessRecipePermission)},
		{"search", "matching", accessRecipeSuggest},
		{"access", "gotchas", `sql: "SELECT 'Imported readings cannot be changed' AS error", when: "old_source = 'import'"`},
		{"access", "gotchas", `sql: "SELECT 'Imported readings cannot be deleted' AS error", when: "source = 'import'"`},
	} {
		if !strings.Contains(squeeze(recipeText(topicRecipes[r.topic][r.key])), squeeze(r.recipe)) {
			t.Errorf("%s.%s does not show the tested recipe:\n%s", r.topic, r.key, r.recipe)
		}
	}
}

// recipeText joins every string of a reference value.
func recipeText(v any) string {
	var parts []string
	switch v := v.(type) {
	case string:
		return v
	case []string:
		parts = v
	case []any:
		for _, x := range v {
			parts = append(parts, recipeText(x))
		}
	case map[string]any:
		for _, x := range v {
			parts = append(parts, recipeText(x))
		}
	case map[string]string:
		for _, x := range v {
			parts = append(parts, x)
		}
	}
	return strings.Join(parts, "\n")
}
