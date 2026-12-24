//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sqlAdviceSchema = `
model Note {
  id Int @id @default(autoincrement())
  userId Int @map("user_id")
  title String
  shareToken String @map("share_token")
}
model Project {
  id Int @id @default(autoincrement())
  companyId Int @map("company_id")
  status String @default("open")
  name String
}
model City {
  id Int @id @default(autoincrement())
  name String
}
model Patient {
  id Int @id @default(autoincrement())
  userId Int @map("user_id")
  name String
  ssn String
  phone String
}
`

const sqlAdviceAppYAML = `
groups: { table: company_members, key: company_id, user_field: user_id }
access:
  cities: { read: everyone }
`

// sqlAdviceMessages writes the files over a fixed app and returns the
// findings whose source is one of sources.
func sqlAdviceMessages(t *testing.T, files map[string]string, sources ...string) []string {
	t.Helper()
	dir := t.TempDir()
	all := map[string]string{
		"schema.prisma":  sqlAdviceSchema,
		"app.yaml":       sqlAdviceAppYAML,
		"encrypted.yaml": "tables:\n  patients:\n    fields: [ssn, phone]\n    blind_index: [ssn]\n",
		"workflows.yaml": "project_flow:\n  table: projects\n  field: status\n  initial: open\n  transitions:\n    open:\n      closed: {}\n",
	}
	for name, content := range files {
		all[name] = content
	}
	for name, content := range all {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	for _, f := range RunSourceCheck(dir, "").Findings {
		for _, source := range sources {
			if f.Source != source {
				continue
			}
			if f.Severity != "warning" {
				t.Errorf("%s is refused: %s", f.File, f.Message)
			}
			if f.Docs == "" {
				t.Errorf("no documentation address for %s", f.Message)
			}
			out = append(out, f.Message)
		}
	}
	return out
}

func requestFlow(on, steps string) string {
	return "on:\n  request: { method: GET, path: /api/x, " + on + " }\njobs:\n  main:\n    steps:\n" + steps + "\n      - run: respond\n        with: { status: 200, json: { ok: true } }\n"
}

func sqlStep(query string) string {
	return "      - id: q\n        run: sql\n        with:\n          query: \"" + query + "\"\n"
}

func TestCheckWarnsWhenAFlowNamesTheCallerNowhere(t *testing.T) {
	cases := []struct{ name, on, steps, want string }{
		{"a scoped read", "auth: required", sqlStep("SELECT id, title FROM notes WHERE id = :id"), "SELECT from notes (read: self)"},
		{"a scoped update", "auth: required", sqlStep("UPDATE notes SET title = :title WHERE id = :id"), "UPDATE notes (update: self)"},
		{"a tenant table", "auth: required", sqlStep("DELETE FROM projects WHERE id = :id"), "`AND company_id = :tenant`"},
		{"a nested step", "auth: required", "      - if: ${{ params.all }}\n        steps:\n          - run: sql\n            with: { query: 'SELECT count(*) AS n FROM notes' }\n", "SELECT from notes"},
		{"bound to the caller", "auth: required", sqlStep("SELECT id FROM notes WHERE user_id = ${{ user.id }}"), ""},
		{"a flat caller parameter", "auth: required", sqlStep("SELECT id FROM notes WHERE user_id = :user_id"), ""},
		{"a condition on the caller", "auth: required", "      - if: user_role == 'admin'\n        steps:\n          - run: sql\n            with: { query: 'SELECT id FROM notes' }\n", ""},
		{"a table everyone reads", "auth: required", sqlStep("SELECT id FROM cities"), ""},
		{"a role gate", "auth: required, role: admin", sqlStep("SELECT id FROM notes"), ""},
		{"a public flow", "auth: none", sqlStep("SELECT id FROM notes"), ""},
		{"a row found by its token", "auth: required", sqlStep("SELECT id FROM notes WHERE share_token = :key"), ""},
		{"an insert", "auth: required", sqlStep("INSERT INTO cities (name) VALUES (:name)"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(sqlAdviceMessages(t, map[string]string{"flows/x.yaml": requestFlow(c.on, c.steps)}, "flow_sql"), "\n")
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestCheckWarnsOnEncryptedColumnsUsedInSQL(t *testing.T) {
	schema := newAppSQLSchema([]crudTableDefinition{
		{name: "patients", allColumns: map[string]bool{"id": true, "name": true, "ssn": true, "phone": true}},
		{name: "contacts", allColumns: map[string]bool{"id": true, "phone": true, "patient_id": true}},
	}, nil, []byte("tables:\n  patients:\n    fields: [ssn, phone]\n    blind_index: [ssn]\n"), nil)
	cases := []struct{ query, want string }{
		{"SELECT substr(ssn, -4) AS last4 FROM patients", "patients.ssn in substr()"},
		{"SELECT id FROM patients WHERE ssn = :ssn", "`ssn_blind = benmore_blind_index(:value)`"},
		{"SELECT id FROM patients p WHERE p.phone LIKE '%' || :q || '%'", "patients.phone in `LIKE`"},
		{"SELECT id FROM patients WHERE :q = phone", "patients.phone in `=`"},
		{"SELECT id FROM patients WHERE phone NOT IN (:a, :b)", "in `NOT IN`"},
		{"SELECT json_group_array(json_object('p', phone)) FROM patients", "json_object()"},
		{"UPDATE patients SET name = :name WHERE \"SSN\" = :ssn", "patients.ssn in `=`"},
		{"SELECT ssn, coalesce(phone, '') AS phone, count(ssn) FROM patients GROUP BY id", ""},
		{"SELECT substr(benmore_decrypt(ssn), -4) FROM patients WHERE ssn_blind = benmore_blind_index(:ssn)", ""},
		{"UPDATE patients SET ssn = :ssn, phone = :phone WHERE id = :id", ""},
		{"INSERT INTO patients (ssn, phone) VALUES (:ssn, :phone) ON CONFLICT (id) DO UPDATE SET ssn = excluded.ssn", ""},
		{"SELECT id FROM patients WHERE ssn IS NOT NULL AND phone != ''", ""},
		{"SELECT name AS phone FROM patients WHERE id = :phone", ""},
		{"SELECT c.id FROM contacts c JOIN patients p ON p.id = c.patient_id WHERE c.phone = :phone", ""},
		{"SELECT id FROM contacts WHERE phone = :phone", ""},
		{"SELECT 'ssn = 1' AS note FROM patients -- ssn = 1", ""},
	}
	for _, c := range cases {
		got := strings.Join(sqlEncryptedColumnUses(c.query, schema), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s\n got %q\nwant %q", c.query, got, c.want)
		}
	}
	got := sqlAdviceMessages(t, map[string]string{
		"flows/find.yaml": requestFlow("auth: required, role: admin", sqlStep("SELECT id FROM patients WHERE ssn = :ssn")),
		"hooks.yaml":      "on_insert:\n  notes:\n    - sql: UPDATE patients SET name = lower(phone) WHERE id = :id\n",
		"cron.yaml":       "jobs:\n  - id: tidy\n    schedule: \"0 3 * * *\"\n    sql: DELETE FROM patients WHERE phone LIKE '555%'\n",
	}, "encryption")
	if len(got) != 3 {
		t.Errorf("want one warning for the flow, the hook and the cron job, got %q", got)
	}
}

func TestCheckWarnsWhenSQLSetsAWorkflowState(t *testing.T) {
	got := sqlAdviceMessages(t, map[string]string{
		"flows/close.yaml":  requestFlow("auth: required", sqlStep("UPDATE Projects SET name = :name, \\\"Status\\\" = 'closed' WHERE company_id = ${{ user.group_id }}")),
		"flows/rename.yaml": requestFlow("auth: required", sqlStep("UPDATE projects SET name = :name WHERE status = 'open' AND company_id = ${{ user.group_id }}")),
		"hooks.yaml":        "on_insert:\n  notes:\n    - sql: UPDATE projects SET (status, name) = ('closed', 'x') WHERE id = :id\n",
	}, "workflows")
	if len(got) != 2 || !strings.Contains(strings.Join(got, "\n"), "flows/close.yaml") || !strings.Contains(strings.Join(got, "\n"), "hooks.yaml") {
		t.Errorf("got %q", got)
	}
}

func TestFlowFileSQLWarnings(t *testing.T) {
	write := "      - run: sql\n        with: { query: \"UPDATE notes SET title = :title WHERE user_id = ${{ user.id }}\" }\n"
	compute := "      - id: calc\n        run: compute\n        with: { script: \"return 1\" }\n"
	call := "      - run: api\n        with: { url: \"https://example.com\" }\n"
	branch := "      - if: ${{ params.a }}\n        steps:\n    " + strings.ReplaceAll(strings.TrimRight(write, "\n"), "\n", "\n    ") + "\n        else:\n    " + strings.ReplaceAll(strings.TrimRight(write, "\n"), "\n", "\n    ") + "\n"
	boolean := "auth: required, inputs: { done: { type: bool } }"
	cases := []struct{ name, on, steps, want string }{
		{"a raw bool", boolean, sqlStep("UPDATE notes SET done = :done WHERE user_id = ${{ user.id }}"), "binds the input `done`"},
		{"a bool through params", boolean, "      - run: sql\n        with:\n          query: \"UPDATE notes SET done = :done\"\n          params: { done: '${{ params.done }}' }\n", ""},
		{"a bool compared as text", boolean, sqlStep("SELECT id FROM notes WHERE :done = 'true'"), ""},
		{"two writes", "auth: required", write + write, "has 2 write steps and no transaction"},
		{"two writes in a transaction", "auth: required, transaction: true", write + write, ""},
		{"one write in either branch", "auth: required", branch, ""},
		{"a call between two writes", "auth: required", write + call + write, ""},
		{"a compute between two writes in a transaction", "auth: required, transaction: true", write + compute + write, "runs `run: compute` (step calc) between two writes"},
		{"a compute before the first write", "auth: required, transaction: true", compute + write + write, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(ghaFlowSQLWarnings(requestFlow(c.on, c.steps)), "\n")
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestSchemaAdviceWarnings(t *testing.T) {
	const partial = "\n  @@unique([companyId], name: \"one_open\", where: { status: \"open\" })\n"
	withPartial := strings.Replace(sqlAdviceSchema, "  name String\n}\nmodel City", "  name String\n"+partial+"}\nmodel City", 1)
	schema := withPartial + `
model Person { id Int @id @default(autoincrement())
  name String }
model News { id Int @id @default(autoincrement())
  name String }
model Child { id Int @id @default(autoincrement())
  name String
  @@map("childs") }
model Address { id Int @id @default(autoincrement())
  apiKey String @map("api_key")
  secretId Int @map("secret_id")
  webhookToken String @map("webhook_token") }
`
	got := strings.Join(sqlAdviceMessages(t, map[string]string{"schema.prisma": schema,
		"encrypted.yaml": "tables:\n  addresses:\n    fields: [webhook_token]\n    unmask_roles: [admin]\n"}, "schema"), "\n")
	for _, want := range []string{"model Person has no @@map, so its table is `persons`", `@@map("people")`, "its table is `newss`",
		"addresses.api_key is left out of every API answer", "notes.share_token", "`where:` is not supported"} {
		if !strings.Contains(got, want) {
			t.Errorf("no warning says %q:\n%s", want, got)
		}
	}
	for _, not := range []string{"model Child", "model Address", "model City", "secret_id", "webhook_token"} {
		if strings.Contains(got, not) {
			t.Errorf("a warning names %s:\n%s", not, got)
		}
	}
	// The gate refuses a line the app does not have yet, and only that.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte(sqlAdviceSchema), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := validateOnWriteIn(dir, "schema.prisma", withPartial, true); !strings.Contains(msg, "CREATE UNIQUE INDEX") || !strings.Contains(msg, "schema.attributes") {
		t.Errorf("a new partial index is not refused: %q", msg)
	}
	if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte(withPartial), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := validateOnWriteIn(dir, "schema.prisma", withPartial+"\nmodel Extra { id Int @id }\n", true); msg != "" {
		t.Errorf("a schema that already carries one cannot be edited: %q", msg)
	}
}
