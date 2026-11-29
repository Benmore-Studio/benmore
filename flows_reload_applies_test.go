//go:build !cli && !windows

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// reloadFlowKnobs is one flow file: every field is something a reload must
// apply when it changes.
type reloadFlowKnobs struct {
	method, path, auth, role, rate, verify, sql, marker string
}

func (k reloadFlowKnobs) yaml() string {
	var b strings.Builder
	b.WriteString("on:\n  request:\n")
	fmt.Fprintf(&b, "    method: %s\n    path: %s\n    auth: %s\n", k.method, k.path, k.auth)
	if k.role != "" {
		fmt.Fprintf(&b, "    role: %s\n", k.role)
	}
	if k.rate != "" {
		fmt.Fprintf(&b, "    rate_limit: %q\n", k.rate)
	}
	if k.verify != "" {
		fmt.Fprintf(&b, "    verify: { recipe: hmac_sha256_body, header: %s, secret: \"${{ env.HOOK_SECRET }}\" }\n", k.verify)
	}
	b.WriteString("jobs:\n  run:\n    steps:\n")
	if k.sql != "" {
		fmt.Fprintf(&b, "      - id: w\n        run: sql\n        with: { query: %q }\n", k.sql)
	}
	fmt.Fprintf(&b, "      - run: respond\n        with: { status: 200, json: { v: %q } }\n", k.marker)
	return b.String()
}

type flowReloadFixture struct {
	t       *testing.T
	app     *App
	handler *hotHandler
	user    string
	admin   string
	ip      int
}

func newFlowReloadFixture(t *testing.T, files map[string]string) *flowReloadFixture {
	t.Helper()
	t.Setenv("BENMORE_TEST_BOOT", "0")
	if files == nil {
		files = map[string]string{}
	}
	if _, ok := files["env.yaml"]; !ok {
		files["env.yaml"] = "HOOK_SECRET: first-secret-value\n"
	}
	app, handler := rootPageReloadFixture(t, files)
	f := &flowReloadFixture{t: t, app: app, handler: handler}
	f.user = createCrudScopeSession(t, app, "reload-user@example.com", "user", "", "")
	f.admin = createCrudScopeSession(t, app, "reload-admin@example.com", "admin", "", "")
	return f
}

func (f *flowReloadFixture) reload() {
	f.t.Helper()
	if err := hotReloadApp(f.app, false); err != nil {
		f.t.Fatalf("reload: %v", err)
	}
}

// do sends one request from a client address of its own, so the global and
// per-flow limiters never join two probes.
func (f *flowReloadFixture) do(method, path, token, body string, headers map[string]string) (int, string) {
	f.ip++
	return f.doFrom(fmt.Sprintf("198.51.100.%d:4000", f.ip%250+1), method, path, token, body, headers)
}

func (f *flowReloadFixture) doFrom(remote, method, path, token, body string, headers map[string]string) (int, string) {
	req := httptest.NewRequest(method, "https://fixture.example.com"+path, strings.NewReader(body))
	req.RemoteAddr = remote
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func signReloadBody(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

// One thing changes in a flow file, the app reloads, and the served
// routes reflect it. Every change is then reverted to the first content, so
// the second half of each case is served from kept parses.
func TestFlowReloadAppliesEveryChange(t *testing.T) {
	base := reloadFlowKnobs{method: "GET", path: "/api/probe", auth: "none", marker: "base"}
	f := newFlowReloadFixture(t, map[string]string{"flows/probe.yaml": base.yaml()})
	write := func(k reloadFlowKnobs) {
		t.Helper()
		writeTestFile(t, f.app.Dir, "flows/probe.yaml", k.yaml())
		f.reload()
	}
	expectBase := func(when string) {
		t.Helper()
		if code, body := f.do("GET", "/api/probe", "", "", nil); code != 200 || !strings.Contains(body, `"base"`) {
			t.Fatalf("%s: baseline flow answers %d %s", when, code, body)
		}
	}
	expectBase("start")

	t.Run("auth none to required and back", func(t *testing.T) {
		k := base
		k.auth = "required"
		write(k)
		if code, body := f.do("GET", "/api/probe", "", "", nil); code == 200 {
			t.Errorf("anonymous caller still served after auth: required: %d %s", code, body)
		} else {
			t.Logf("anonymous after auth: required -> %d", code)
		}
		if code, body := f.do("GET", "/api/probe", f.user, "", nil); code != 200 {
			t.Errorf("signed-in caller refused: %d %s", code, body)
		}
		write(base)
		expectBase("auth back to none")
	})

	t.Run("role", func(t *testing.T) {
		k := base
		k.auth, k.role = "required", "admin"
		write(k)
		if code, _ := f.do("GET", "/api/probe", f.user, "", nil); code == 200 {
			t.Errorf("a plain user passes role: admin")
		} else {
			t.Logf("user under role: admin -> %d", code)
		}
		if code, body := f.do("GET", "/api/probe", f.admin, "", nil); code != 200 {
			t.Errorf("admin refused by role: admin: %d %s", code, body)
		}
		k.role = ""
		write(k)
		if code, body := f.do("GET", "/api/probe", f.user, "", nil); code != 200 {
			t.Errorf("role gate survived its removal: %d %s", code, body)
		}
		k.role = "admin"
		write(k) // kept parse
		if code, _ := f.do("GET", "/api/probe", f.user, "", nil); code == 200 {
			t.Errorf("a plain user passes role: admin after the gate came back")
		}
		write(base)
		expectBase("role removed")
	})

	t.Run("rate_limit", func(t *testing.T) {
		k := base
		k.rate = "2/hour per ip"
		write(k)
		var codes []int
		for i := 0; i < 3; i++ {
			code, _ := f.doFrom("203.0.113.9:1", "GET", "/api/probe", "", "", nil)
			codes = append(codes, code)
		}
		if !reflect.DeepEqual(codes, []int{200, 200, 429}) {
			t.Errorf("2/hour per ip answered %v, want [200 200 429]", codes)
		}
		k.rate = "1/hour per ip"
		write(k)
		codes = nil
		for i := 0; i < 2; i++ {
			code, _ := f.doFrom("203.0.113.10:1", "GET", "/api/probe", "", "", nil)
			codes = append(codes, code)
		}
		if !reflect.DeepEqual(codes, []int{200, 429}) {
			t.Errorf("1/hour per ip answered %v, want [200 429]", codes)
		}
		write(base)
		for i := 0; i < 4; i++ {
			if code, _ := f.doFrom("203.0.113.11:1", "GET", "/api/probe", "", "", nil); code != 200 {
				t.Errorf("request %d after the limit was removed: %d", i, code)
			}
		}
	})

	t.Run("verify recipe", func(t *testing.T) {
		k := base
		k.method, k.verify = "POST", "X-Sig"
		write(k)
		const body = `{"n":1}`
		good := map[string]string{"X-Sig": signReloadBody("first-secret-value", body)}
		if code, out := f.do("POST", "/api/probe", "", body, good); code != 200 {
			t.Fatalf("signed request refused: %d %s", code, out)
		}
		if code, _ := f.do("POST", "/api/probe", "", body, nil); code == 200 {
			t.Errorf("unsigned request accepted under verify")
		} else {
			t.Logf("unsigned under verify -> %d", code)
		}
		// The header the recipe reads changes.
		k.verify = "X-Other-Sig"
		write(k)
		if code, _ := f.do("POST", "/api/probe", "", body, good); code == 200 {
			t.Errorf("signature in the old header still accepted")
		}
		if code, out := f.do("POST", "/api/probe", "", body, map[string]string{"X-Other-Sig": good["X-Sig"]}); code != 200 {
			t.Errorf("signature in the new header refused: %d %s", code, out)
		}
		// A dependency outside the flow file: the secret in env.yaml.
		k.verify = "X-Sig"
		write(k) // kept parse
		writeTestFile(t, f.app.Dir, "env.yaml", "HOOK_SECRET: second-secret-value\n")
		f.reload()
		if code, _ := f.do("POST", "/api/probe", "", body, good); code == 200 {
			t.Errorf("signature under the replaced secret still accepted (flow file unchanged, env.yaml changed)")
		}
		if code, out := f.do("POST", "/api/probe", "", body, map[string]string{"X-Sig": signReloadBody("second-secret-value", body)}); code != 200 {
			t.Errorf("signature under the new secret refused: %d %s", code, out)
		}
		// verify removed: the same POST needs no signature.
		k.verify = ""
		write(k)
		if code, out := f.do("POST", "/api/probe", f.user, body, nil); code != 200 {
			t.Errorf("verify survived its removal: %d %s", code, out)
		}
		write(base)
		expectBase("verify removed")
	})

	t.Run("path", func(t *testing.T) {
		k := base
		k.path = "/api/probe-moved"
		write(k)
		if code, _ := f.do("GET", "/api/probe", "", "", nil); code == 200 {
			t.Errorf("old path still answers")
		}
		if code, body := f.do("GET", "/api/probe-moved", "", "", nil); code != 200 {
			t.Errorf("new path: %d %s", code, body)
		}
		write(base)
		if code, _ := f.do("GET", "/api/probe-moved", "", "", nil); code == 200 {
			t.Errorf("moved path still answers after the move was undone")
		}
		expectBase("path back")
	})

	t.Run("method", func(t *testing.T) {
		k := base
		k.method = "POST"
		write(k)
		if code, _ := f.do("GET", "/api/probe", "", "", nil); code == 200 {
			t.Errorf("GET still answers a POST flow")
		}
		if code, body := f.do("POST", "/api/probe", f.user, `{}`, nil); code != 200 {
			t.Errorf("POST: %d %s", code, body)
		}
		write(base)
		expectBase("method back")
	})

	t.Run("step SQL", func(t *testing.T) {
		titles := func() string {
			rows, err := f.app.DB.Query("SELECT title FROM notes ORDER BY id")
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var all []string
			for rows.Next() {
				var s string
				rows.Scan(&s)
				all = append(all, s)
			}
			return strings.Join(all, ",")
		}
		k := base
		k.method, k.auth = "POST", "required"
		for _, title := range []string{"one", "two", "one"} {
			k.sql = "INSERT INTO notes (title) VALUES ('" + title + "')"
			write(k)
			if code, body := f.do("POST", "/api/probe", f.user, `{}`, nil); code != 200 {
				t.Fatalf("sql %s: %d %s", title, code, body)
			}
		}
		if got := titles(); got != "one,two,one" {
			t.Errorf("rows written = %q, want one,two,one", got)
		}
		k.marker = "changed-answer"
		write(k)
		if code, body := f.do("POST", "/api/probe", f.user, `{}`, nil); code != 200 || !strings.Contains(body, "changed-answer") {
			t.Errorf("respond body after edit: %d %s", code, body)
		}
		write(base)
		expectBase("sql back")
	})

	t.Run("file added, renamed, deleted", func(t *testing.T) {
		extra := reloadFlowKnobs{method: "GET", path: "/api/extra", auth: "none", marker: "extra"}
		writeTestFile(t, f.app.Dir, "flows/extra.yaml", extra.yaml())
		f.reload()
		if code, body := f.do("GET", "/api/extra", "", "", nil); code != 200 || !strings.Contains(body, "extra") {
			t.Fatalf("added flow: %d %s", code, body)
		}
		names := func() string {
			f.app.mu.RLock()
			defer f.app.mu.RUnlock()
			var n []string
			for _, fl := range f.app.Flows {
				n = append(n, fl.Name+"@"+fl.Source)
			}
			return strings.Join(n, " ")
		}
		if got := names(); !strings.Contains(got, "extra@flows/extra.yaml") {
			t.Errorf("flows = %s", got)
		}
		// Renamed: same bytes under another path. The flow's name is the
		// file's, so a parse kept for the old path must not be served.
		if err := os.Rename(filepath.Join(f.app.Dir, "flows", "extra.yaml"), filepath.Join(f.app.Dir, "flows", "renamed.yaml")); err != nil {
			t.Fatal(err)
		}
		f.reload()
		if got := names(); strings.Contains(got, "extra@") || !strings.Contains(got, "renamed@flows/renamed.yaml") {
			t.Errorf("after rename flows = %s", got)
		}
		if code, _ := f.do("GET", "/api/extra", "", "", nil); code != 200 {
			t.Errorf("renamed file's route: %d", code)
		}
		if err := os.Remove(filepath.Join(f.app.Dir, "flows", "renamed.yaml")); err != nil {
			t.Fatal(err)
		}
		f.reload()
		if code, body := f.do("GET", "/api/extra", "", "", nil); code == 200 && strings.Contains(body, "extra") {
			t.Errorf("deleted flow still answers: %d %s", code, body)
		} else {
			t.Logf("deleted flow's route -> %d", code)
		}
		if got := names(); strings.Contains(got, "renamed@") || strings.Contains(got, "extra@") {
			t.Errorf("after delete flows = %s", got)
		}
		expectBase("after add/rename/delete")
	})
}

// The cache key is the file's path and content, never its size or time. Two files swap
// contents; a file is rewritten with the same size and modification time; a
// link is replaced.
func TestFlowReloadCacheKeyIsPathAndBytes(t *testing.T) {
	a := reloadFlowKnobs{method: "GET", path: "/api/aaa", auth: "none", marker: "from-a"}
	b := reloadFlowKnobs{method: "GET", path: "/api/bbb", auth: "required", marker: "from-b"}
	f := newFlowReloadFixture(t, map[string]string{"flows/a.yaml": a.yaml(), "flows/b.yaml": b.yaml()})
	flow := func(name string) Flow {
		f.app.mu.RLock()
		defer f.app.mu.RUnlock()
		for _, fl := range f.app.Flows {
			if fl.Name == name {
				return fl
			}
		}
		t.Fatalf("no flow %s", name)
		return Flow{}
	}
	if flow("a").Trigger.Path != "/api/aaa" || flow("b").Auth != "required" {
		t.Fatal("fixture")
	}
	// Swap, then swap back (the second swap is all kept parses).
	for round, want := range []struct{ aPath, bPath, aAuth, bAuth string }{
		{"/api/bbb", "/api/aaa", "required", "none"},
		{"/api/aaa", "/api/bbb", "none", "required"},
		{"/api/bbb", "/api/aaa", "required", "none"},
	} {
		pa, pb := filepath.Join(f.app.Dir, "flows", "a.yaml"), filepath.Join(f.app.Dir, "flows", "b.yaml")
		da, _ := os.ReadFile(pa)
		db, _ := os.ReadFile(pb)
		os.WriteFile(pa, db, 0o644)
		os.WriteFile(pb, da, 0o644)
		f.reload()
		ga, gb := flow("a"), flow("b")
		if ga.Trigger.Path != want.aPath || gb.Trigger.Path != want.bPath || ga.Auth != want.aAuth || gb.Auth != want.bAuth {
			t.Errorf("swap %d: a=%s auth=%q b=%s auth=%q", round, ga.Trigger.Path, ga.Auth, gb.Trigger.Path, gb.Auth)
		}
		if ga.Source != "flows/a.yaml" || gb.Source != "flows/b.yaml" || ga.sourceHash == gb.sourceHash {
			t.Errorf("swap %d: sources %s %s", round, ga.Source, gb.Source)
		}
		// The gate follows the bytes: /api/aaa is the public one.
		codeAnon, _ := f.do("GET", "/api/bbb", "", "", nil)
		codePub, _ := f.do("GET", "/api/aaa", "", "", nil)
		if codeAnon == 200 || codePub != 200 {
			t.Errorf("swap %d: anonymous /api/bbb=%d (want refused) /api/aaa=%d (want 200)", round, codeAnon, codePub)
		}
	}

	// Same size, same modification time, different bytes.
	pa := filepath.Join(f.app.Dir, "flows", "a.yaml")
	info, err := os.Stat(pa)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(pa)
	after := []byte(strings.Replace(string(before), "auth: required", "auth: none    ", 1))
	if len(after) != len(before) || string(after) == string(before) {
		t.Fatalf("fixture: same-size edit did not apply")
	}
	if err := os.WriteFile(pa, after, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(pa, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.Stat(pa); !now.ModTime().Equal(info.ModTime()) || now.Size() != info.Size() {
		t.Fatal("fixture: size or time moved")
	}
	f.reload()
	if got := flow("a").Auth; got == "required" {
		t.Errorf("a same-size, same-mtime rewrite was not applied: auth=%q", got)
	}
	if code, _ := f.do("GET", "/api/bbb", "", "", nil); code != 200 {
		t.Errorf("anonymous caller after the same-size edit opened the flow: %d", code)
	}

	// A flow file that is a link to another file of the app: the bytes read
	// through it are what is parsed, at every load.
	linked := reloadFlowKnobs{method: "GET", path: "/api/linked", auth: "none", marker: "link-1"}
	writeTestFile(t, f.app.Dir, "shared/linked.yaml", linked.yaml())
	if err := os.Symlink(filepath.Join("..", "shared", "linked.yaml"), filepath.Join(f.app.Dir, "flows", "linked.yaml")); err != nil {
		t.Fatal(err)
	}
	f.reload()
	if code, body := f.do("GET", "/api/linked", "", "", nil); code != 200 || !strings.Contains(body, "link-1") {
		t.Fatalf("a flow file linked from inside the app: %d %s", code, body)
	}
	linked.marker = "link-2"
	writeTestFile(t, f.app.Dir, "shared/linked.yaml", linked.yaml())
	f.reload()
	if code, body := f.do("GET", "/api/linked", "", "", nil); code != 200 || !strings.Contains(body, "link-2") {
		t.Errorf("the link's target changed and the reload served %d %s", code, body)
	}
}

// A reload that fails partway: the previous routes keep serving, and
// the next reload serves exactly the files on disk.
func TestFlowReloadFailurePartwayKeepsRoutes(t *testing.T) {
	a := reloadFlowKnobs{method: "GET", path: "/api/aaa", auth: "none", marker: "a-v1"}
	z := reloadFlowKnobs{method: "GET", path: "/api/zzz", auth: "none", marker: "z-v1"}
	f := newFlowReloadFixture(t, map[string]string{"flows/a.yaml": a.yaml(), "flows/z.yaml": z.yaml()})
	generation := f.app.reloadGeneration.Load()

	// a.yaml (read first) changes validly and becomes auth: required;
	// z.yaml (read last) no longer parses. The load fails after a.yaml's new
	// parse was kept.
	a2 := a
	a2.auth, a2.marker = "required", "a-v2"
	writeTestFile(t, f.app.Dir, "flows/a.yaml", a2.yaml())
	writeTestFile(t, f.app.Dir, "flows/z.yaml", "on: {}\njobs:\n  z:\n    steps:\n      - run: respond\n        with: { status: 200 }\n")
	for i := 0; i < 2; i++ {
		err := hotReloadApp(f.app, false)
		if err == nil || !strings.Contains(err.Error(), "flows/z.yaml") {
			t.Fatalf("reload %d of a broken file: %v", i, err)
		}
	}
	if f.app.reloadGeneration.Load() != generation {
		t.Error("a failed reload advanced the generation")
	}
	if code, body := f.do("GET", "/api/aaa", "", "", nil); code != 200 || !strings.Contains(body, "a-v1") {
		t.Errorf("previous a route after a failed reload: %d %s", code, body)
	}
	if code, body := f.do("GET", "/api/zzz", "", "", nil); code != 200 || !strings.Contains(body, "z-v1") {
		t.Errorf("previous z route after a failed reload: %d %s", code, body)
	}
	// The author gives up on the a.yaml change and repairs z.yaml: the next
	// reload must serve a-v1 (on disk), not the a-v2 parse the failed load kept.
	writeTestFile(t, f.app.Dir, "flows/a.yaml", a.yaml())
	z2 := z
	z2.marker = "z-v2"
	writeTestFile(t, f.app.Dir, "flows/z.yaml", z2.yaml())
	f.reload()
	if code, body := f.do("GET", "/api/aaa", "", "", nil); code != 200 || !strings.Contains(body, "a-v1") {
		t.Errorf("a route after the repair: %d %s (the failed load's a-v2 parse must not be served)", code, body)
	}
	if code, body := f.do("GET", "/api/zzz", "", "", nil); code != 200 || !strings.Contains(body, "z-v2") {
		t.Errorf("z route after the repair: %d %s", code, body)
	}
	// And the other way: the failed load's content, now on disk and valid.
	writeTestFile(t, f.app.Dir, "flows/a.yaml", a2.yaml())
	f.reload()
	if code, _ := f.do("GET", "/api/aaa", "", "", nil); code == 200 {
		t.Errorf("a-v2 (auth: required) on disk, anonymous caller served")
	}
	if code, body := f.do("GET", "/api/aaa", f.user, "", nil); code != 200 || !strings.Contains(body, "a-v2") {
		t.Errorf("a-v2 signed in: %d %s", code, body)
	}
}

// What a kept parse may depend on. The parse of a flow file reads its
// path and bytes only; what the loader adds from other files is worked out at
// every load. app.yaml's roles change, the flow file does not: the role-gate
// warning follows app.yaml.
func TestFlowReloadRoleGateWarningFollowsAppYAML(t *testing.T) {
	k := reloadFlowKnobs{method: "GET", path: "/api/gate", auth: "required", role: "warehouse", marker: "gate"}
	dir := t.TempDir()
	writeTestFile(t, dir, "schema.sql", "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT);\n")
	writeTestFile(t, dir, "flows/gate.yaml", k.yaml())
	warnings := func() []string {
		t.Helper()
		c, err := loadServedRuntimeConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, w := range c.flowWarnings {
			if strings.Contains(w, "flows/gate.yaml") {
				out = append(out, w)
			}
		}
		return out
	}
	writeTestFile(t, dir, "app.yaml", "frontend:\n  stack: html\nroles:\n  manager:\n    scopes: \"notes:read\"\n")
	first := warnings()
	if len(first) != 1 || !strings.Contains(first[0], "warehouse") {
		t.Fatalf("roles declared without warehouse: warnings = %q", first)
	}
	writeTestFile(t, dir, "app.yaml", "frontend:\n  stack: html\nroles:\n  manager:\n    scopes: \"notes:read\"\n  warehouse:\n    scopes: \"notes:read\"\n")
	if second := warnings(); len(second) != 0 {
		t.Errorf("app.yaml now declares the role, the flow file is unchanged, and the load still warns: %q", second)
	}
	writeTestFile(t, dir, "app.yaml", "frontend:\n  stack: html\nroles:\n  manager:\n    scopes: \"notes:read\"\n")
	if third := warnings(); len(third) != 1 {
		t.Errorf("role removed from app.yaml again: warnings = %q", third)
	}
}

// What is kept is what a fresh parse of the same path and bytes
// gives, also after the app that loaded it has served requests and reloaded
// (nothing changes a loaded flow in place), and whatever warn function or
// loader variant first parsed it.
func TestFlowReloadKeptParseEqualsFreshParse(t *testing.T) {
	files := map[string]string{}
	bodies := map[string]string{}
	add := func(name, body string) {
		files["flows/"+name+".yaml"] = body
		bodies["flows/"+name+".yaml"] = body
	}
	add("plain", reloadFlowKnobs{method: "GET", path: "/api/plain", auth: "none", marker: "p"}.yaml())
	add("gated", reloadFlowKnobs{method: "POST", path: "/api/gated", auth: "required", role: "admin", rate: "50/hour per user", sql: "INSERT INTO notes (title) VALUES (:title)", marker: "g"}.yaml())
	add("signed", reloadFlowKnobs{method: "POST", path: "/api/signed", auth: "none", verify: "X-Sig", marker: "s"}.yaml())
	add("nested", `on:
  request:
    method: POST
    path: /api/nested/:id
    auth: required
    inputs:
      title: { type: string }
jobs:
  nested:
    steps:
      - id: rows
        run: sql
        with: { query: "SELECT id, title FROM notes WHERE id >= :id", params: { id: "${{ params.id }}" } }
      - if: ${{ steps.rows.outputs.count > 0 }}
        steps:
          - for_each: ${{ steps.rows.outputs.rows }}
            as: row
            steps:
              - run: set
                with: { last: "${{ row.title }}" }
        else:
          - run: set
            with: { last: "none" }
      - run: respond
        with:
          status: 200
          headers: { Cache-Control: "public, max-age=60" }
          json: { last: "${{ last | default:'' }}" }
`)
	add("cron", "on:\n  schedule:\n    cron: \"0 3 * * *\"\njobs:\n  cron:\n    steps:\n      - run: sql\n        with: { query: \"DELETE FROM notes WHERE title = 'never'\" }\n")
	add("event", "on:\n  event:\n    table: notes\n    op: insert\njobs:\n  event:\n    steps:\n      - run: sql\n        with: { query: \"UPDATE notes SET title = title WHERE id = :id\" }\n")

	flowParseCacheReset()

	f := newFlowReloadFixture(t, files)
	// Serve every HTTP flow, signed in, as admin and anonymously, then reload
	// twice and serve again.
	exercise := func() {
		for _, token := range []string{"", f.user, f.admin} {
			f.do("GET", "/api/plain", token, "", nil)
			f.do("POST", "/api/gated", token, `{"title":"t"}`, nil)
			f.do("POST", "/api/nested/1", token, `{"title":"t"}`, nil)
			f.do("POST", "/api/signed", token, `{"n":1}`, map[string]string{"X-Sig": signReloadBody("first-secret-value", `{"n":1}`)})
		}
		f.app.DB.Exec("INSERT INTO notes (title) VALUES ('direct')")
		// A moment for the event flow the insert may start. Nothing below
		// depends on whether it ran: the kept parses must equal fresh ones
		// either way.
		time.Sleep(50 * time.Millisecond)
	}
	exercise()
	f.reload()
	exercise()
	f.reload()
	exercise()
	// The check and discovery loaders read the same files too.
	_ = RunCompleteCheck(f.app.Dir, "")

	for path, body := range bodies {
		entry, ok := flowParseCachePeek(path, []byte(body))
		if !ok {
			t.Errorf("%s: nothing kept", path)
			continue
		}
		var freshWarnings []string
		fresh, err := parseGHAFlowFileWarn(path, []byte(body), func(format string, args ...any) {
			freshWarnings = append(freshWarnings, fmt.Sprintf(format, args...))
		})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !reflect.DeepEqual(entry.flows, fresh) {
			t.Errorf("%s: the kept parse is no longer what parsing the file gives:\nkept  %+v\nfresh %+v", path, entry.flows, fresh)
		}
		if !reflect.DeepEqual(entry.warnings, freshWarnings) {
			t.Errorf("%s: kept warnings %q, fresh %q", path, entry.warnings, freshWarnings)
		}
	}
	// What the app serves is that parse, with its source and hash.
	f.app.mu.RLock()
	served := append([]Flow(nil), f.app.Flows...)
	f.app.mu.RUnlock()
	if len(served) != len(bodies) {
		t.Errorf("app serves %d flows, want %d", len(served), len(bodies))
	}
	for _, fl := range served {
		body, ok := bodies[fl.Source]
		if !ok {
			t.Errorf("served flow %s from unknown source %q", fl.Name, fl.Source)
			continue
		}
		if fl.sourceHash != hashBytesSHA256([]byte(body)) {
			t.Errorf("%s: served hash is not the file's", fl.Source)
		}
		fresh, _ := parseGHAFlowFileWarn(fl.Source, []byte(body), nil)
		want := fresh[0]
		want.Source, want.sourceHash = fl.Source, fl.sourceHash
		if !reflect.DeepEqual(fl, want) {
			t.Errorf("%s: served flow differs from a fresh parse", fl.Source)
		}
	}
}

// The cache is one per process, keyed by the path inside the app and the
// bytes: two apps with the same path and different bytes never share. (Two
// with the same path and bytes do: TestFlowParseCacheSharedParseStaysWhileHeld.)
func TestFlowReloadCacheDoesNotCrossApps(t *testing.T) {
	one := reloadFlowKnobs{method: "GET", path: "/api/shared", auth: "required", marker: "one"}
	two := reloadFlowKnobs{method: "GET", path: "/api/shared", auth: "none", marker: "two"}
	dirA, dirB := t.TempDir(), t.TempDir()
	writeTestFile(t, dirA, "flows/shared.yaml", one.yaml())
	writeTestFile(t, dirB, "flows/shared.yaml", two.yaml())
	for i := 0; i < 3; i++ {
		a, err := loadFlowsChecked(dirA, true)
		if err != nil || len(a) != 1 {
			t.Fatal(err)
		}
		b, err := loadFlowsChecked(dirB, true)
		if err != nil || len(b) != 1 {
			t.Fatal(err)
		}
		if a[0].Auth != "required" || b[0].Auth == "required" {
			t.Fatalf("round %d: app A auth=%q app B auth=%q", i, a[0].Auth, b[0].Auth)
		}
	}
}
