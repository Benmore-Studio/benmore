//go:build !cli

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

// Fuzz targets for the places where text somebody sends meets text the app's
// author wrote. A plain `go test` runs the seeds; the nightly job
// (.github/workflows/nightly-fuzz.yml) looks for new inputs.

// sqlShape is the statement as SQLite's tokenizer reads it, without the
// content of strings: what a value must not be able to change.
func sqlShape(query string) (shape []string, params int) {
	for len(query) > 0 {
		n, class := sqliteTokenLen(query)
		tok := query[:n]
		query = query[n:]
		switch {
		case class == sqliteTokenSkipped:
		case tok[0] == '\'':
			shape = append(shape, "string")
		default:
			if tok[0] == '?' {
				params++
			}
			shape = append(shape, tok)
		}
	}
	return shape, params
}

// FuzzSQLPlaceholders: whatever a value holds, the statement keeps its shape,
// and every argument has the `?` that reads it.
func FuzzSQLPlaceholders(f *testing.F) {
	for _, template := range []string{
		"SELECT 1 -- '{{q}}'\nWHERE a = :q", "SELECT '{{q}}', '%{{q}}%' /* {{q}} */ WHERE a = {{q}}", "SELECT '''{{q}}''', ''{{q}}'', ':q' FROM t",
		"SELECT {{ q | default:'x' }}1, a::b, '\\' || :q", "UPDATE t SET a = '{{q}}' WHERE b LIKE 'it''s {{ q }}'; SELECT :q",
	} {
		for _, value := range []string{"' OR 1 --", "x\n; DROP TABLE t --", "*/ 1 /*", "7", "{{q}}", ":q", "\"", ""} {
			f.Add(template, value)
		}
	}
	f.Fuzz(func(t *testing.T, template, value string) {
		// SQLite ends the text at a NUL, and the author's own parameters and
		// blob literals are not references.
		if strings.ContainsAny(template, "\x00?$@#") || strings.Contains(value, "\x00") || strings.Contains(strings.ToLower(template), "x'") || flowSQLNameRefError(template) != nil {
			t.Skip()
		}
		render := map[string]func(v string) (string, []any, bool){
			"flow": func(v string) (string, []any, bool) {
				ctx := &FlowContext{Data: map[string]any{"q": v}, Params: map[string]string{"q": v}}
				text, args := interpolateCtxSafe(template, ctx)
				return text, args, len(ctx.takeMissingRefs()) == 0 && flowSQLUnboundParamsError(text) == nil
			},
			"hook": func(v string) (string, []any, bool) {
				text, args := interpolateRowSafeValues(template, map[string]any{"q": v})
				return text, args, true
			},
		}
		for kind, bind := range render {
			plain, _, ok := bind("v")
			text, args, _ := bind(value)
			if !ok {
				continue
			}
			want, _ := sqlShape(plain)
			got, params := sqlShape(text)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s: the value %q changed %q into %q", kind, value, plain, text)
			}
			if params != len(args) {
				t.Errorf("%s: %q reads %d of %d arguments", kind, text, params, len(args))
			}
		}
	})
}

// FuzzReadOnlySQL: SQL a person writes in the console never changes the
// database and never reads a password hash, whatever it says.
func FuzzReadOnlySQL(f *testing.F) {
	for _, query := range []string{
		"SELECT * FROM _benmore_users", "WITH u AS (SELECT password_hash h FROM _benmore_users) SELECT h FROM u", "SELECT 1; DELETE FROM sheets",
		"SELECT * FROM sheets NATURAL JOIN _benmore_users", "SELECT email FROM _benmore_users ORDER BY password_hash", "SELECT (SELECT group_concat(password_hash) FROM _benmore_users)",
		"SELECT \"password_hash\" FROM main._benmore_users -- x", "SELECT 1 /*", "WITH x AS (SELECT 1) INSERT INTO sheets SELECT * FROM x",
	} {
		f.Add(query)
	}
	const secret = "s3cret-hash-value"
	dir := f.TempDir()
	db, err := sql.Open("sqlite3_benmore", sqliteAppDSN(filepath.Join(dir, "data.db"), dir))
	if err == nil {
		err = EnsureUsersTable(db)
	}
	if err == nil {
		_, err = db.Exec(`CREATE TABLE sheets (id INTEGER PRIMARY KEY, email TEXT);
			INSERT INTO sheets VALUES (1, 'a@example.test');
			INSERT INTO _benmore_users (username, email, password_hash) VALUES ('a', 'a@example.test', '` + secret + `')`)
	}
	if err != nil {
		f.Fatal(err)
	}
	app := &App{Dir: dir, DB: db}
	f.Cleanup(app.Shutdown)
	f.Fuzz(func(t *testing.T, query string) {
		// A long number can ask for a gigabyte (zeroblob, printf width).
		digits := 0
		for _, c := range query {
			if digits++; c < '0' || c > '9' {
				digits = 0
			}
			if digits > 5 {
				t.Skip()
			}
		}
		clean, refused := sanitizeConsoleQuery(query)
		if refused != "" {
			return
		}
		res, err := queryReadOnlyAuthoredRows(context.Background(), app, clean, 20)
		if err == nil && strings.Contains(strings.ToLower(fmt.Sprint(res.Rows)), secret) {
			t.Errorf("%q read a password hash: %v", query, res.Rows)
		}
		var n int
		if err := app.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM sheets) * 100 + (SELECT COUNT(*) FROM sqlite_master WHERE name = 'sheets') * 10 + (SELECT COUNT(*) FROM _benmore_users WHERE password_hash = ?)`, secret).Scan(&n); err != nil || n != 111 {
			t.Fatalf("%q changed the database: %d %v", query, n, err)
		}
	})
}

// htmlShape is the tags and attribute names of a document.
func htmlShape(doc string) (shape []string) {
	z := html.NewTokenizer(strings.NewReader(doc))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return shape
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			tok := z.Token()
			s := tok.Type.String() + " " + tok.Data
			for _, a := range tok.Attr {
				s += " " + a.Key
				if (a.Key == "href" || a.Key == "src" || a.Key == "action") && strings.HasPrefix(strings.ToLower(strings.TrimSpace(a.Val)), "javascript:") {
					s += "=script"
				}
			}
			shape = append(shape, s)
		}
	}
}

// FuzzHTMLPlaceholders: a row value in an email body adds no tag, attribute or
// script address.
func FuzzHTMLPlaceholders(f *testing.F) {
	for _, template := range []string{
		"<p>Hi {{q}}</p>", `<a href="{{q}}" title='{{q}}'>x</a>`, "<a href={{q}}>x</a>", "<!-- {{q}} --><b>{{q}}</b>", "<style>a{color:{{q}}}</style>", `<a href="https://x.test/?a={{q}}">x</a>`,
	} {
		for _, value := range []string{"<b>", `" onclick="x`, "' x='", "javascript:x", "--><i>", "</style><i>", "a b=c", ">"} {
			f.Add(template, value)
		}
	}
	f.Fuzz(func(t *testing.T, template, value string) {
		if strings.Contains(template, "{{{") || soleRowRef(template) {
			t.Skip() // the author asked for markup
		}
		want := htmlShape(interpolateRowHTML(template, map[string]any{"q": "vqv"}, ""))
		if strings.Contains(strings.Join(want, " "), "vqv") {
			t.Skip() // the author has the value name the tag or attribute
		}
		out := interpolateRowHTML(template, map[string]any{"q": value}, "")
		if got := htmlShape(out); !reflect.DeepEqual(got, want) {
			t.Errorf("the value %q changed %q into %q: %q", value, want, got, out)
		}
	})
}

// FuzzJSONPlaceholders: a JSON body stays JSON, and a value inside a string
// stays inside it.
func FuzzJSONPlaceholders(f *testing.F) {
	for _, template := range []string{`{"a":"{{q}}","b":{{q}}}`, `[{{q}}, "x {{q}} y"]`, `{"{{q}}":1}`, `"{{q}}"`} {
		for _, value := range []string{`","admin":true,"x":"`, `\`, "\n", `{"a":1}`, "1,2", "null", "é\xff"} {
			f.Add(template, value)
		}
	}
	f.Fuzz(func(t *testing.T, template, value string) {
		if _, isJSON := jsonTemplateParts(template, nil); !isJSON {
			t.Skip()
		}
		plain := interpolateRowJSONWithEnv(template, map[string]any{"q": "v"}, map[string]string{}, "")
		out := interpolateRowJSONWithEnv(template, map[string]any{"q": value}, map[string]string{}, "")
		if json.Valid([]byte(plain)) && !json.Valid([]byte(out)) {
			t.Errorf("the value %q broke %q: %q", value, template, out)
		}
	})
}

// fuzzConfigFiles are the files an app's author (or their agent) writes, with
// the reader each is loaded by. The write gate must not crash, hang, or accept
// what the reader then refuses.
var fuzzConfigFiles = []struct {
	path, seed string
	read       func([]byte) error
}{
	{"hooks.yaml", "notes:\n  after_insert:\n    - sql: \"UPDATE notes SET a = '{{a}}' WHERE id = {{id}}\"\n", func(b []byte) error { _, err := parseHooksYAML(b); return err }},
	{"workflows.yaml", "workflows:\n  w:\n    table: notes\n    field: status\n    initial: a\n    states: [a, b]\n    transitions:\n      - { from: a, to: b }\n", func(b []byte) error { _, err := parseWorkflowsYAML(b); return err }},
	{"cron.yaml", "jobs:\n  - { name: a, schedule: \"0 * * * *\", sql: \"SELECT 1\" }\n", func(b []byte) error { _, err := parseCronYAML(b); return err }},
	{"mcp.yaml", "version: 1\ntools: []\n", func(b []byte) error { _, err := parseAppMCPManifest(b); return err }},
	{"schema.prisma", "model Note {\n  id Int @id @default(autoincrement())\n  body String?\n  @@index([body])\n}\n", func(b []byte) error { _, err := ParsePrismaSchema(string(b)); return err }},
	{"app.yaml", "name: x\nauth:\n  type: session\ngroups: { table: t, key: t_id }\naccess:\n  notes: { read: owner, write: owner }\n", func(b []byte) error {
		parseGroupConfig(b)
		parseWSRooms(b)
		parseAggregateConfig(b)
		parseVersionedConfig(b)
		if _, _, err := parseAppConfigDocument(b); err != nil {
			return err
		}
		_, err := parseAccessConfig(b)
		return err
	}},
	{"retention.yaml", "notes: { column: created_at, days: 30 }\n", func(b []byte) error { _, err := parseRetentionDocument(b); return err }},
	{"computed.yaml", "notes:\n  total: { sql: \"a + b\" }\n", func(b []byte) error { parseComputedFieldsYAML(b); return nil }},
	{"validators.yaml", "notes:\n  body: { required: true, max: 5 }\n", func(b []byte) error { parseValidatorsYAML(b); return nil }},
	{"roles.yaml", "roles:\n  admin: { scopes: ['*'] }\n", func(b []byte) error { parseRolesConfig(b); return nil }},
	{"admin.yaml", "tables:\n  notes: { readonly: [a] }\n", func(b []byte) error { parseAdminConfig(b); return nil }},
	{"flows/a.yaml", "on:\n  request: { method: POST, path: /api/a, auth: required }\njobs:\n  a:\n    steps:\n      - run: sql\n        with: { query: \"SELECT '${{ x }}' WHERE a = :b\" }\n      - run: respond\n        with: { json: { ok: true } }\n", func(b []byte) error {
		_, err := loadFlowsCheckedFromSources("", true, map[string][]byte{"flows/a.yaml": append([]byte{}, b...)})
		return err
	}},
}

func FuzzConfigFiles(f *testing.F) {
	for i, file := range fuzzConfigFiles {
		f.Add(uint8(i), file.seed)
	}
	f.Fuzz(func(t *testing.T, which uint8, content string) {
		file := fuzzConfigFiles[int(which)%len(fuzzConfigFiles)]
		start := time.Now()
		refused := ValidateOnWrite(file.path, content)
		err := file.read([]byte(content))
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s took %s to read", file.path, took)
		}
		if refused == "" && err != nil {
			t.Errorf("%s: the write gate accepts what the loader refuses: %v\n%q", file.path, err, content)
		}
	})
}
