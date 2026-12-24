//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// flowAdviceApp writes an app with the files given and returns its directory.
func flowAdviceApp(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// flowWithSteps is a request flow with steps indented by six spaces.
func flowWithSteps(on, steps string) string {
	return "on:\n  request:\n    method: POST\n    path: /api/run/:id\n" + on + "jobs:\n  go:\n    steps:\n" + strings.Trim(steps, "\n") + "\n"
}

// Each rule of the shared walk has the shape it names and correct look-alikes
// that stay silent. A file with a warning still passes the write gate.
func TestFlowStepAdvice(t *testing.T) {
	t.Parallel()
	const sel = "      - id: q\n        run: sql\n        with: { query: \"SELECT id, name FROM notes\" }\n"
	const respond = "      - run: respond\n        with: { body: { ok: true } }\n"
	const tx = "    transaction: true\n"
	modules := map[string]string{
		"static/lib/shape.ts": "export function run(a) { return { rows: a.list, first: 1, nested: { total: 2 } }; }\n",
		"static/lib/list.ts":  "// returns { rows } per page\nexport function run(a) { return a.list.map((x) => x.rows); }\n",
		"static/lib/parse.ts": "export function run(a) { return JSON.parse(a.items || '[]').length; }\n",
	}
	cases := []struct {
		name, on, steps, want string // want "" = silent
	}{
		{"template from a value", "", "      - run: email\n        with: { to: a@example.com, subject: Hi, template: \"${{ steps.q.outputs.name }}\" }\n", "is a file name read as written"},
		{"template from env", "", "      - run: email\n        with: { to: a@example.com, subject: Hi, template: \"${{ env.TPL }}\" }\n", "is a file name read as written"},
		{"template name", "", "      - run: email\n        with: { to: a@example.com, subject: Hi, template: welcome, data: { n: \"${{ params.n }}\" } }\n", ""},

		{"default pipe on rows for compute", "", sel + "      - run: compute\n        with: { module: lib/list, function: run, args: { list: \"${{ steps.q.outputs.rows | default:'[]' }}\" } }\n", "reaches the function as JSON text"},
		{"rows for compute", "", sel + "      - run: compute\n        with: { module: lib/list, function: run, args: { list: \"${{ steps.q.outputs.rows }}\", n: \"${{ params.n | default:'1' }}\" } }\n", ""},
		{"fallback keeps the value", "", sel + "      - run: compute\n        with: { module: lib/list, function: run, args: { list: \"${{ steps.q.outputs.rows || '' }}\" } }\n", ""},
		{"module parses the text", "", sel + "      - run: compute\n        with: { module: lib/parse, function: run, args: { items: \"${{ steps.q.outputs.rows | default:'[]' }}\" } }\n", ""},

		{"compute field named rows", "", "      - id: c\n        run: compute\n        with: { module: lib/shape, function: run }\n      - run: respond\n        with: { body: { r: \"${{ steps.c.outputs.rows }}\" } }\n", "not the field `rows`"},
		{"compute field named first", "", "      - id: c\n        run: compute\n        with: { module: lib/shape, function: run }\n      - run: respond\n        with: { body: { r: \"${{ steps.c.outputs.first.id }}\" } }\n", "not the field `first`"},
		{"compute field by its short path", "", "      - id: c\n        run: compute\n        with: { module: lib/shape, function: run }\n      - run: respond\n        with: { body: { r: \"${{ c.rows }}\", t: \"${{ steps.c.outputs.nested.total }}\" } }\n", ""},
		{"compute returning a list", "", "      - id: c\n        run: compute\n        with: { module: lib/list, function: run }\n      - run: respond\n        with: { body: { r: \"${{ steps.c.outputs.rows }}\" } }\n", ""},
		{"rows of a query", "", sel + "      - run: respond\n        with: { body: { r: \"${{ steps.q.outputs.rows }}\", f: \"${{ steps.q.outputs.first.id }}\" } }\n", ""},

		{"rows compared with false", "", sel + "      - if: ${{ steps.q.outputs.rows == false }}\n        run: respond\n        with: { status: 404 }\n" + respond, "a list never equals it"},
		{"rows compared with null", "", sel + "      - if: ${{ steps.q.outputs == null }}\n        run: respond\n        with: { status: 404 }\n" + respond, "a list never equals it"},
		{"rows tested", "", sel + "      - if: ${{ !steps.q.outputs.rows }}\n        run: respond\n        with: { status: 404 }\n" + respond, ""},
		{"a column compared with a word", "", sel + "      - if: ${{ steps.q.outputs.name == 'false' || steps.q.outputs.id == null }}\n        run: respond\n        with: { status: 404 }\n" + respond, ""},

		{"required identity input", "    inputs:\n      user_id: { type: integer, required: true }\n", respond, "refuses every request with 422"},
		{"optional identity input", "    inputs:\n      user_id: { type: integer }\n", respond, "is ignored"},
		{"input with a name of its own", "    inputs:\n      target_user_id: { type: integer, required: true }\n", respond, ""},

		{"webhook without a body", "", "      - run: webhook\n        with: { url: https://hooks.example.com/x }\n", "sends every request field"},
		{"webhook with a payload", "", "      - run: webhook\n        with: { url: https://hooks.example.com/x, payload: { id: \"${{ params.id }}\" } }\n", ""},

		{"file deleted before other writes", tx, "      - run: delete_upload\n        with: { path: \"uploads/private/${{ params.id }}\" }\n      - run: sql\n        with: { query: \"UPDATE notes SET name = 'x'\" }\n" + respond, "removes the file at once"},
		{"file deleted with its row", tx, "      - run: delete_upload\n        with: { path: \"uploads/private/${{ params.id }}\" }\n      - run: sql\n        with: { query: \"DELETE FROM notes WHERE id = :id\" }\n        expect_rows: \"=1\"\n" + respond, ""},
		{"file deleted with no transaction", "", "      - run: delete_upload\n        with: { path: \"uploads/private/${{ params.id }}\" }\n      - run: sql\n        with: { query: \"UPDATE notes SET name = 'x'\" }\n" + respond, ""},

		{"double question mark", "", "      - run: respond\n        with: { body: { a: \"${{ params.a ?? 'x' }}\" } }\n", "`??`"},
		{"function call", "", "      - run: respond\n        with: { body: { a: \"${{ trim(params.a) }}\" } }\n", "calls trim()"},
		{"question marks in text", "", "      - run: respond\n        with: { body: { a: \"${{ params.a || 'why ?? (ask us)' }}\", b: \"what ?? now()\" } }\n", ""},
		{"unknown pipe", "", "      - run: respond\n        with: { body: { a: \"${{ params.a | split:',' }}\" } }\n", "`| split`"},
		{"known pipes", "", "      - run: respond\n        with: { body: { a: \"${{ params.a | trim | upper | default:'a|b' }}\", c: \"${{ params.a | base64url }}\" } }\n", ""},
		{"unknown signing pipe", "", "      - run: api\n        with:\n          url: https://api.example.com/x\n          sign:\n            compute: { sig: \"${{ params.a | md99 }}\" }\n            headers: { X-Sig: \"{{sig}}\" }\n", "is not a pipe of a signing recipe"},
		{"signing pipes", "", "      - run: api\n        with:\n          url: https://api.example.com/x\n          sign:\n            compute: { sig: \"${{ params.a | hmac_sha256:'${{ env.K }}' | base64url }}\" }\n            headers: { X-Sig: \"{{sig}}\" }\n", ""},
		{"env picked by a value", "", sel + "      - run: respond\n        with: { body: { a: \"${{ env[steps.q.outputs.name] }}\" } }\n", "an env name is written out"},
		{"env by name", "", "      - run: api\n        with: { url: https://api.example.com/x, headers: { A: \"${{ env.KEY_A }}\" } }\n", ""},

		{"headers root", "", "      - run: respond\n        with: { body: { a: \"${{ headers.X-Tag }}\" } }\n", "source: headers"},
		{"request headers root", "", "      - run: respond\n        with: { body: { a: \"${{ request.headers.X-Tag }}\" } }\n", "source: headers"},
		{"body root", "", "      - run: respond\n        with: { body: { a: \"${{ body.title }}\" } }\n", "${{ params.title }}"},
		{"a step named body", "", "      - id: body\n        run: sql\n        with: { query: \"SELECT 'x' AS title\" }\n      - run: respond\n        with: { body: { a: \"${{ body.title }}\" } }\n", ""},
		{"an input named body", "    inputs:\n      body: { type: json }\n", "      - run: respond\n        with: { body: { a: \"${{ body.title }}\" } }\n", ""},
		{"headers read by a step", "", "      - id: headers\n        run: parse\n        with: { source: headers }\n      - run: respond\n        with: { body: { a: \"${{ headers.X-Tag }}\", b: \"${{ steps.headers.outputs.X-Tag }}\" } }\n", ""},

		{"JSON column as the body", "", "      - id: j\n        run: sql\n        with: { query: \"SELECT json_group_array(name) AS items FROM notes\" }\n      - run: respond\n        with: { body: \"${{ steps.j.outputs.items }}\" }\n", "the caller gets a JSON string"},
		{"JSON column with its type", "", "      - id: j\n        run: sql\n        with: { query: \"SELECT json_group_array(name) AS items FROM notes\" }\n      - run: respond\n        with: { content_type: application/json, body: \"${{ steps.j.outputs.items }}\" }\n", ""},
		{"JSON column in a map", "", "      - id: j\n        run: sql\n        with: { query: \"SELECT json_group_array(name) AS items FROM notes\" }\n      - run: respond\n        with: { body: { items: \"${{ steps.j.outputs.items }}\" } }\n", ""},
		{"text column as the body", "", sel + "      - run: respond\n        with: { body: \"${{ steps.q.outputs.name }}\" }\n", ""},

		{"templated method", "", "      - run: api\n        with: { url: https://api.example.com/x, method: \"${{ params.m }}\" }\n", "read as written"},
		{"fixed methods", "", "      - run: api\n        with: { url: https://api.example.com/x, method: patch }\n      - run: api\n        with: { url: https://api.example.com/x, method: PROPFIND }\n", ""},

		{"bind compared with a quoted number", "", "      - run: sql\n        with: { query: \"SELECT CASE :kind WHEN '1' THEN 'a' ELSE 'b' END AS k\" }\n", "never equal"},
		{"bind in a list of quoted numbers", "", "      - run: sql\n        with: { query: \"SELECT 1 WHERE :kind IN ('1','2')\" }\n", "never equal"},
		{"column compared with a quoted number", "", "      - run: sql\n        with: { query: \"SELECT id FROM notes WHERE name = '1' AND name = :kind AND CAST(:kind AS TEXT) = '1' AND :kind = 'a' AND :kind = 1\" }\n", ""},
		{"concatenated bind", "", "      - run: sql\n        with: { query: \"SELECT 1 WHERE :kind || '' = '1' AND '0' || :kind = '01'\" }\n", ""},

		{"step timeout over the flow's", "", "      - run: api\n        timeout: 60s\n        with: { url: https://api.example.com/x }\n", "longer than the flow's own time limit"},
		{"step timeout within the flow's", "    timeout: 70s\n", "      - run: api\n        timeout: 60s\n        with: { url: https://api.example.com/x }\n", ""},
		{"step timeout of an async flow", "    mode: async\n", "      - run: api\n        timeout: 300s\n        with: { url: https://api.example.com/x }\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			content := flowWithSteps(c.on, c.steps)
			files := map[string]string{"flows/run.yaml": content}
			for name, source := range modules {
				files[name] = source
			}
			var file FlowFileGHA
			if err := decodeConfigYAML([]byte(content), &file); err != nil {
				t.Fatal(err)
			}
			dir := flowAdviceApp(t, files)
			problems, _ := flowStepValueFindings(file, dir)
			if len(problems) > 0 {
				t.Fatalf("refused, want a warning at most: %q", problems)
			}
			var got []string
			for _, f := range flowStepValueWarnings(dir, "flows/run.yaml") {
				if f.Severity != "warning" || f.File != "flows/run.yaml" {
					t.Errorf("finding %+v is not a warning on the flow file", f)
				}
				flowAdviceIsKnown(t, f)
				got = append(got, f.Message)
			}
			if c.want == "" && len(got) > 0 {
				t.Errorf("a correct flow warns: %q", got)
			}
			if c.want != "" && !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, c.want) }) {
				t.Errorf("want a warning with %q, got %q", c.want, got)
			}
		})
	}
}

// A webhook sender may name its fields body or headers.
func TestFlowStepAdviceLeavesSignedWebhooksAlone(t *testing.T) {
	t.Parallel()
	var file FlowFileGHA
	content := flowWithSteps("    verify: { recipe: hmac_sha256_body, header: X-Sig, secret: \"${{ env.S }}\" }\n", "      - run: respond\n        with: { body: { a: \"${{ body.title }}\" } }\n")
	if err := decodeConfigYAML([]byte(content), &file); err != nil {
		t.Fatal(err)
	}
	if _, warnings := flowStepValueFindings(file, ""); len(warnings) > 0 {
		t.Errorf("a signed webhook's own field warns: %q", warnings)
	}
}

// The pipe names a flow check knows are the ones ApplyPipe handles.
func TestValuePipeNamesMatchApplyPipe(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("pipes.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(source), "func ApplyPipe(")
	if !ok {
		t.Fatal("pipes.go has no ApplyPipe")
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	var handled []string
	for _, line := range strings.Split(body, "\n") {
		// The switch over the name sits one level in; nested switches are
		// about an argument.
		if !strings.HasPrefix(line, "\tcase ") {
			continue
		}
		for _, m := range regexp.MustCompile(`"(\w+)"`).FindAllStringSubmatch(line, -1) {
			handled = append(handled, m[1])
		}
	}
	slices.Sort(handled)
	listed := slices.Sorted(slices.Values(valuePipeNames))
	if !slices.Equal(handled, listed) {
		t.Errorf("ApplyPipe handles %q\nvaluePipeNames lists %q", handled, listed)
	}
	if got := ApplyPipe("a?b>", "base64url"); got != "YT9iPg" {
		t.Errorf("base64url = %q", got)
	}
}

// The warnings that need the app around a flow: each names its shape and is
// silent on the correct ones beside it.
func TestFlowAppAdvice(t *testing.T) {
	t.Parallel()
	const schema = "model Note {\n  id Int @id @default(autoincrement())\n  title String\n  status String @default(\"open\")\n  user_id Int?\n}\n\nmodel Event {\n  id Int @id @default(autoincrement())\n  kind String\n}\n"
	const respond = "      - run: respond\n        with: { body: { ok: true } }\n"
	sqlStep := func(query string) string {
		return "      - id: s\n        run: sql\n        with:\n          query: |\n            " + strings.ReplaceAll(query, "\n", "\n            ") + "\n"
	}
	compute := func(module, function string) string {
		return flowWithSteps("", "      - run: compute\n        with: { module: "+module+", function: "+function+" }\n"+respond)
	}
	cases := []struct {
		name  string
		files map[string]string // beside schema.prisma
		file  string
		want  string // "" = silent
	}{
		// SQL the schema cannot run.
		{"missing column", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id, headline FROM notes WHERE id = :id")+respond)}, "flows/a.yaml", "no such column: headline"},
		{"missing insert column", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (titel) VALUES (${{ params.t }})")+respond)}, "flows/a.yaml", "has no column named titel"},
		{"syntax error", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes WHERE ORDER BY id")+respond)}, "flows/a.yaml", "syntax error"},
		{"values of another length", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (title, status) VALUES (:t)")+respond)}, "flows/a.yaml", "1 values for 2 columns"},
		{"queries that run", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT n.id, n.title, u.email FROM notes n LEFT JOIN _benmore_users u ON u.id = n.user_id WHERE n.title LIKE '%${{ params.q }}%' AND n.id = ${{ params.id }}")+sqlStep("WITH t AS (SELECT id AS k FROM notes) SELECT k FROM t LIMIT ${{ params.n || 10 }}")+sqlStep("INSERT INTO notes (title) VALUES (:t) RETURNING id; UPDATE notes SET status = 'x' WHERE id = :id")+respond)}, "flows/a.yaml", ""},
		{"table the schema does not declare", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT anything FROM notes_fts WHERE notes_fts MATCH :q")+respond)}, "flows/a.yaml", ""},
		{"function of the app", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT my_score(title) AS s FROM notes")+respond)}, "flows/a.yaml", ""},
		{"temporary table", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("CREATE TEMP TABLE t AS SELECT id AS note_no FROM notes; SELECT note_no FROM t")+respond)}, "flows/a.yaml", ""},
		{"column a migration adds", map[string]string{"migrations/001_rank.sql": "ALTER TABLE notes ADD COLUMN rank_no INTEGER;\n", "flows/a.yaml": flowWithSteps("", sqlStep("SELECT rank_no FROM notes")+respond)}, "flows/a.yaml", ""},
		{"blind index column", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes WHERE title_blind = :t")+respond)}, "flows/a.yaml", ""},
		{"text built when it runs", map[string]string{"flows/a.yaml": flowWithSteps("", "      - run: sql_dynamic\n        with: { query: \"SELECT ${{ steps.s.outputs.cols }} FROM notes\" }\n"+respond)}, "flows/a.yaml", ""},
		{"cron job with a missing column", map[string]string{"cron.yaml": "purge:\n  schedule: every 1h\n  sql: DELETE FROM notes WHERE expired_at < datetime('now')\n"}, "cron.yaml", "no such column: expired_at"},
		{"cron step with a missing column", map[string]string{"cron.yaml": "jobs:\n  - id: tidy\n    schedule: every 1h\n    steps:\n      - sql: UPDATE notes SET stat = 'x'\n"}, "cron.yaml", "no such column: stat"},
		{"cron job that runs", map[string]string{"cron.yaml": "purge:\n  schedule: every 1h\n  sql: DELETE FROM notes WHERE status = 'done'\n"}, "cron.yaml", ""},

		// Writes that start no hook.
		{"write past a hook", map[string]string{"hooks.yaml": "on_insert:\n  notes:\n    - notify: \"{{user_id}}\"\n      notify_title: New\n", "flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (title) VALUES (:t)")+respond)}, "flows/a.yaml", "`on_insert` hook"},
		{"write past a check", map[string]string{"hooks.yaml": "before_delete:\n  notes:\n    - sql: SELECT RAISE(ABORT, 'kept') WHERE '{{status}}' = 'kept'\n", "flows/a.yaml": flowWithSteps("", sqlStep("DELETE FROM notes WHERE id = :id")+respond)}, "flows/a.yaml", "are not applied to these rows"},
		{"write past an event flow", map[string]string{"flows/b.yaml": "on:\n  event: { table: notes, op: insert }\njobs:\n  go:\n    steps:\n      - run: email\n        with: { to: a@example.com, subject: Hi, text: new }\n", "flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (title) VALUES (:t)")+respond)}, "flows/a.yaml", "flow \"b\""},
		{"the flow does what the hook does", map[string]string{"hooks.yaml": "on_insert:\n  notes:\n    - sql: INSERT INTO events (kind) VALUES ('new')\n", "flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (title) VALUES (:t)")+sqlStep("INSERT INTO events (kind) VALUES ('new')")+respond)}, "flows/a.yaml", ""},
		{"the flow queues the event flow", map[string]string{"flows/b.yaml": "on:\n  event: { table: notes, op: insert }\njobs:\n  go:\n    steps:\n      - run: email\n        with: { to: a@example.com, subject: Hi, text: new }\n", "flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (title) VALUES (:t)")+"      - run: enqueue\n        with: { flow: b }\n"+respond)}, "flows/a.yaml", ""},
		{"a hook for another write", map[string]string{"hooks.yaml": "on_delete:\n  notes:\n    - notify: \"1\"\n      notify_title: Gone\non_insert:\n  events:\n    - notify: \"1\"\n      notify_title: New\n", "flows/a.yaml": flowWithSteps("", sqlStep("INSERT INTO notes (title) VALUES (:t)")+respond)}, "flows/a.yaml", ""},
		{"an event flow about the value written", map[string]string{"flows/b.yaml": "on:\n  event: { table: notes, op: update }\njobs:\n  go:\n    steps:\n      - if: ${{ status }} == 'done' && ${{ old_status }} != 'done'\n        steps:\n          - run: email\n            with: { to: a@example.com, subject: Hi, text: done }\n", "flows/a.yaml": flowWithSteps("", sqlStep("UPDATE notes SET status = 'done' WHERE id = :id")+respond)}, "flows/a.yaml", "flow \"b\""},
		{"an event flow about another value", map[string]string{"flows/b.yaml": "on:\n  event: { table: notes, op: update }\njobs:\n  go:\n    steps:\n      - if: ${{ status }} == 'done' && ${{ old_status }} != 'done'\n        steps:\n          - run: email\n            with: { to: a@example.com, subject: Hi, text: done }\n", "flows/a.yaml": flowWithSteps("", sqlStep("UPDATE notes SET status = 'closed' WHERE id = :id")+respond)}, "flows/a.yaml", ""},
		{"a hook about a column the flow leaves", map[string]string{"hooks.yaml": "on_update:\n  notes:\n    - notify: \"1\"\n      notify_title: Closed\n      when: \"status = 'closed' AND old_status != 'closed'\"\n", "flows/a.yaml": flowWithSteps("", sqlStep("UPDATE notes SET title = :t WHERE id = :id")+respond)}, "flows/a.yaml", ""},

		// Runs with nobody to answer.
		{"cron job runs a request flow", map[string]string{"cron.yaml": "nightly:\n  schedule: every 1h\n  flow: a\n", "flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - if: ${{ !steps.s.outputs.rows }}\n        run: respond\n        with: { status: 404 }\n"+sqlStep("UPDATE notes SET status = 'x'")+respond)}, "flows/a.yaml", "cron.yaml job \"nightly\""},
		{"queued request flow", map[string]string{"flows/b.yaml": flowWithSteps("", "      - run: enqueue\n        with: { flow: a }\n"+respond), "flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - if: ${{ !steps.s.outputs.rows }}\n        run: respond\n        with: { status: 404 }\n"+sqlStep("UPDATE notes SET status = 'x'")+respond)}, "flows/a.yaml", "is also queued by flow \"b\""},
		{"cron job runs a flow that ends with its answer", map[string]string{"cron.yaml": "nightly:\n  schedule: every 1h\n  flow: a\n", "flows/a.yaml": flowWithSteps("", sqlStep("UPDATE notes SET status = 'x'")+respond)}, "flows/a.yaml", ""},

		// A path with no answer.
		{"only answer is conditional", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - if: ${{ steps.s.outputs.rows }}\n        run: respond\n        with: { body: { ok: true } }\n")}, "flows/a.yaml", "answers only when"},
		{"only the else answers", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - run: if\n        if: ${{ steps.s.outputs.rows }}\n        steps:\n"+"          - run: sql\n            with: { query: \"UPDATE notes SET status = 'x'\" }\n        else:\n          - run: respond\n            with: { status: 404 }\n")}, "flows/a.yaml", "answers only when"},
		{"last answer has no condition", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - if: ${{ !steps.s.outputs.rows }}\n        run: respond\n        with: { status: 404 }\n"+respond)}, "flows/a.yaml", ""},
		{"both branches answer", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - run: if\n        if: ${{ steps.s.outputs.rows }}\n        steps:\n          - run: respond\n            with: { body: { ok: true } }\n        else:\n          - run: respond\n            with: { status: 404 }\n")}, "flows/a.yaml", ""},
		{"opposite conditions", map[string]string{"flows/a.yaml": flowWithSteps("", sqlStep("SELECT id FROM notes")+"      - if: ${{ !steps.s.outputs.rows }}\n        run: respond\n        with: { status: 404 }\n      - if: ${{ steps.s.outputs.rows }}\n        run: respond\n        with: { body: { ok: true } }\n")}, "flows/a.yaml", ""},

		// Compute modules.
		{"module that is not there", map[string]string{"flows/a.yaml": compute("lib/none", "run")}, "flows/a.yaml", "is not in static/"},
		{"function the module does not export", map[string]string{"static/lib/m.ts": "export function sum(a) { return 1; }\n", "flows/a.yaml": compute("lib/m", "run")}, "flows/a.yaml", "exports no `run`"},
		{"module that needs a page", map[string]string{"static/lib/m.ts": "import bm from 'bm';\nexport function run(a) { return bm.user; }\n", "flows/a.yaml": compute("lib/m", "run")}, "flows/a.yaml", "does not build on the server"},
		{"module push that needs a page", map[string]string{"static/lib/m.ts": "import { x } from './dep';\nexport function run(a) { return x; }\n", "static/lib/dep.ts": "import bm from 'bm';\nexport const x = bm;\n", "flows/a.yaml": compute("lib/m", "run")}, "static/lib/dep.ts", "does not build on the server"},
		{"module with imports", map[string]string{"static/lib/m.ts": "import { x } from './dep';\nexport function run(a) { return x; }\n", "static/lib/dep.ts": "export const x = 1;\n", "flows/a.yaml": compute("lib/m", "run")}, "static/lib/dep.ts", ""},
		{"function passed on from another file", map[string]string{"static/lib/m.ts": "export * from './dep';\nexport { y as other } from './dep';\n", "static/lib/dep.ts": "export const run = () => 1;\nexport const y = () => 2;\n", "flows/a.yaml": flowWithSteps("", "      - run: compute\n        with: { module: lib/m, function: run }\n      - run: compute\n        with: { module: lib/m.ts, function: other }\n"+respond)}, "flows/a.yaml", ""},
		{"CommonJS module", map[string]string{"static/lib/m.js": "module.exports.run = function (a) { return 1; };\n", "flows/a.yaml": compute("lib/m", "run")}, "flows/a.yaml", ""},
		{"CommonJS module through another", map[string]string{"static/lib/m.ts": "export * from './dep.js';\n", "static/lib/dep.js": "exports.run = () => 1;\n", "flows/a.yaml": compute("lib/m", "run")}, "flows/a.yaml", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{"schema.prisma": schema}
			for name, content := range c.files {
				files[name] = content
			}
			dir := flowAdviceApp(t, files)
			var got, full []string
			for _, f := range flowAppWarnings(dir, "") {
				if f.Severity != "warning" {
					t.Errorf("finding %+v is not a warning", f)
				}
				flowAdviceIsKnown(t, f)
				full = append(full, f.File+" | "+f.Message)
			}
			for _, f := range flowAppWarnings(dir, c.file) {
				if f.File != c.file {
					t.Errorf("a push of %s shows a finding on %s: %s", c.file, f.File, f.Message)
				}
				got = append(got, f.Message)
			}
			if c.want == "" && len(full)+len(got) > 0 {
				t.Errorf("a correct app warns: %q", full)
			}
			if c.want != "" {
				for where, list := range map[string][]string{"check": full, "push": got} {
					if !slices.ContainsFunc(list, func(m string) bool { return strings.Contains(m, c.want) }) {
						t.Errorf("%s: want a warning with %q, got %q", where, c.want, list)
					}
				}
			}
		})
	}
}

// flowAdviceMarks are words of the warnings above, one per rule: the examples
// test looks for them.
var flowAdviceMarks = []string{
	"is a file name read as written", "reaches the function as JSON text", "not the field `", "a list never equals it", "is never taken from the request",
	"sends every request field", "removes the file at once", "which is not an operator here", "has no functions", "is not a pipe", "an env name is written out",
	"request headers are read by a step", "request fields are read as", "the caller gets a JSON string", "`with.method", "is never equal", "longer than the flow's own time limit",
	"the query cannot run on the app's schema", "start only for writes through the generated API", "a respond or redirect step does nothing and does not stop later steps", "answers only when",
	"so the compute step fails every time",
}

func flowAdviceMark(message string) string {
	for _, mark := range flowAdviceMarks {
		if strings.Contains(message, mark) {
			return mark
		}
	}
	return ""
}

func flowAdviceIsKnown(t *testing.T, f CheckFinding) {
	t.Helper()
	if flowAdviceMark(f.Message) == "" && !strings.Contains(f.Message, "sends at once and is not undone") {
		t.Errorf("flowAdviceMarks has no words of this warning: %s", f.Message)
	}
}
