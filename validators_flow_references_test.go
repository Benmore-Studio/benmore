//go:build !cli

package main

import (
	"strings"
	"testing"
)

func TestFlowReferenceWarnings(t *testing.T) {
	const caller = "flows/contact.yaml"
	const worker = "flows/notify-owner.yaml"
	const send = `on:
  request: {method: POST, path: /api/contact, auth: required}
jobs:
  submit:
    steps:
      - if: 'true'
        steps:
          - run: sql
            with: {query: "INSERT INTO messagess (id) VALUES (1)"}
            on_error:
              - query: SELECT * FROM missing_log
        else:
          - query: SELECT * FROM messagess
          - run: enqueue
            with: {flow: notify}
      - run: enqueue
        with: {flow: notify-owner}
`
	const receive = `on:
  request: {method: POST, path: /api/notify, role: admin}
jobs:
  notify:
    steps:
      - query: SELECT * FROM main.MESSAGES
`
	dir := writeApp(t, map[string]string{caller: send, worker: receive, "schema.sql": "CREATE TABLE messages (id INTEGER PRIMARY KEY);"})
	for _, written := range []string{"", caller, "schema.sql"} {
		got := flowReferenceWarnings(dir, written, loadSchemaTableNames(dir))
		if len(got) != 3 || !strings.Contains(got[0], `flows/contact.yaml: flow "contact" queries table "messagess"`) || !strings.Contains(got[1], `"missing_log"`) || !strings.Contains(got[2], `queues "notify"`) {
			t.Fatalf("after %q: %v", written, got)
		}
		for i, want := range []string{"flows.gotchas_sql_steps", "flows.gotchas_sql_steps", "flows.enqueue"} {
			if at := checkFindingDocs(CheckFinding{Source: "cross_file", Message: got[i]}); at != want {
				t.Errorf("docs %q, want %q", at, want)
			}
		}
	}
	if got := CrossFileWarnings(dir, worker); strings.Contains(strings.Join(got, " "), caller) {
		t.Fatalf("unrelated write: %v", got)
	}
}

// A flow may read the search index of a @@fulltext model; the same name on a
// model without one is still a table nothing creates.
func TestFlowReferenceAcceptsASearchIndex(t *testing.T) {
	flow := "on:\n  request: {method: GET, path: /api/suggest, auth: required}\njobs:\n  s:\n    steps:\n      - query: SELECT rowid FROM products_fts\n      - query: SELECT rowid FROM makers_fts\n"
	schema := "model Product {\n  id Int @id\n  name String\n  @@fulltext([name])\n}\nmodel Maker {\n  id Int @id\n  name String\n}\n"
	got := CrossFileWarnings(writeApp(t, map[string]string{"flows/suggest.yaml": flow, "schema.prisma": schema}), "")
	if joined := strings.Join(got, "\n"); strings.Contains(joined, "products_fts") || !strings.Contains(joined, "makers_fts") {
		t.Fatalf("warnings: %s", joined)
	}
}

func TestFlowReferenceQueueWithoutSchema(t *testing.T) {
	for _, target := range []string{"worker", "Worker", "'${{ steps.read.outputs.label }}'"} {
		dir := writeApp(t, map[string]string{"flows/send.yaml": strings.Replace(ghaEnqueueFixture, "flow: worker", "flow: "+target, 1)})
		got := CrossFileWarnings(dir, "")
		if strings.Contains(target, "{{") {
			if len(got) != 0 {
				t.Fatalf("dynamic target: %v", got)
			}
		} else if len(got) != 1 || !strings.Contains(got[0], target) {
			t.Fatalf("missing target %s: %v", target, got)
		}
	}
}

func TestExtractTableRefsConflictAndTableFunctions(t *testing.T) {
	for _, sql := range []string{
		"WITH x AS (SELECT * FROM messages) SELECT * FROM x JOIN json_each(x.body) AS e",
		"INSERT INTO messages (id) VALUES (1) ON CONFLICT(id) DO UPDATE SET id = 1",
		"UPDATE OR IGNORE main.messages SET id = 2",
	} {
		if got := extractAndSort(sql); len(got) != 1 || got[0] != "messages" {
			t.Errorf("%s: %v", sql, got)
		}
	}
}
