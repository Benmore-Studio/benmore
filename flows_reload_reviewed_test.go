//go:build !cli && !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func servedFlowNamed(t *testing.T, app *App, name string) Flow {
	t.Helper()
	app.mu.RLock()
	defer app.mu.RUnlock()
	for _, fl := range app.Flows {
		if fl.Name == name {
			return fl
		}
	}
	t.Fatalf("app serves no flow %q", name)
	return Flow{}
}

// Item 2: an app with a reviewed mcp.yaml serves the flows parsed from the
// bytes its review captured, whatever other bytes were parsed for the same
// path before (by this app from disk, by a check, by another app).
func TestFlowReloadReviewedAppServesReviewedBytes(t *testing.T) {
	f := newOwnedFieldFixture(t, ownedTaskDecl)
	dir := f.app.Dir
	reviewed := reloadFlowKnobs{method: "GET", path: "/api/extra", auth: "required", role: "admin", marker: "reviewed"}
	other := reloadFlowKnobs{method: "GET", path: "/api/extra", auth: "none", marker: "not-reviewed"}

	writeTestFile(t, dir, "flows/extra.yaml", reviewed.yaml())
	reviewAppMCPFixture(t, dir)
	if err := reloadAppConfig(f.app); err != nil {
		t.Fatalf("reload with a reviewed extra flow: %v", err)
	}
	if f.app.MCP == nil {
		t.Fatal("fixture: connector not loaded")
	}
	got := servedFlowNamed(t, f.app, "extra")
	if got.Auth != "required" || got.Role != "admin" || got.sourceHash != hashBytesSHA256([]byte(reviewed.yaml())) {
		t.Fatalf("served extra flow: auth=%q role=%q", got.Auth, got.Role)
	}
	if f.app.MCP.sourceHashes["flows/extra.yaml"] != got.sourceHash {
		t.Fatalf("the reviewed generation does not cover flows/extra.yaml: %v", f.app.MCP.sourceHashes)
	}

	// Other bytes for the same path are parsed and kept: by a loader handed
	// them as captured source, and by a second app directory read from disk.
	if flows, err := loadFlowsCheckedFromSources(dir, true, map[string][]byte{"flows/extra.yaml": []byte(other.yaml())}); err != nil || len(flows) != 1 || flows[0].Auth == "required" {
		t.Fatalf("priming load: %v %+v", err, flows)
	}
	second := t.TempDir()
	writeTestFile(t, second, "flows/extra.yaml", other.yaml())
	if flows, err := loadFlowsChecked(second, true); err != nil || len(flows) != 1 || flows[0].Auth == "required" {
		t.Fatalf("second app load: %v", err)
	}
	if _, ok := flowParseCachePeek("flows/extra.yaml", []byte(other.yaml())); !ok {
		t.Fatal("fixture: the other bytes were not kept")
	}
	if err := reloadAppConfig(f.app); err != nil {
		t.Fatalf("reload: %v", err)
	}
	got = servedFlowNamed(t, f.app, "extra")
	if got.Auth != "required" || got.Role != "admin" || got.sourceHash != f.app.MCP.sourceHashes["flows/extra.yaml"] {
		t.Errorf("reviewed app serves a parse of other bytes: auth=%q role=%q", got.Auth, got.Role)
	}

	// The loader given captured source reads only it: disk holds other bytes
	// (already kept), the captured map holds the reviewed ones.
	captured := map[string][]byte{}
	for _, name := range []string{"schema.sql", "app.yaml"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		captured[name] = data
	}
	command, err := os.ReadFile(filepath.Join(dir, "flows", "complete_item.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	captured["flows/complete_item.yaml"] = command
	captured["flows/extra.yaml"] = []byte(reviewed.yaml())
	writeTestFile(t, dir, "flows/extra.yaml", other.yaml())
	if _, err := loadFlowsChecked(dir, true); err != nil { // a disk reader (check, discovery) sees and keeps the disk bytes
		t.Fatalf("disk load: %v", err)
	}
	flows, err := loadFlowsCheckedFromSources(dir, true, captured)
	if err != nil {
		t.Fatalf("captured load: %v", err)
	}
	for _, fl := range flows {
		if fl.Name == "extra" && (fl.Auth != "required" || fl.Role != "admin" || fl.sourceHash != hashBytesSHA256(captured["flows/extra.yaml"])) {
			t.Errorf("a load from captured source returned the disk file's parse: auth=%q role=%q", fl.Auth, fl.Role)
		}
	}

	// Disk now differs from the review. The reload does not serve the
	// connector with it: the connector is withheld and the app serves disk.
	if err := reloadAppConfig(f.app); err != nil {
		t.Fatalf("reload with unreviewed source: %v", err)
	}
	f.app.mu.RLock()
	mcp, withheld := f.app.MCP, f.app.mcpWithheld
	f.app.mu.RUnlock()
	if mcp != nil || withheld == "" {
		t.Errorf("connector still loaded over unreviewed flow bytes: mcp=%v withheld=%q", mcp != nil, withheld)
	}
	t.Logf("unreviewed change: connector withheld (%s); served extra auth=%q", strings.SplitN(withheld, "(", 2)[0], servedFlowNamed(t, f.app, "extra").Auth)

	// Reviewed again: the connector is back and serves exactly those bytes.
	reviewAppMCPFixture(t, dir)
	if err := reloadAppConfig(f.app); err != nil {
		t.Fatalf("reload after re-review: %v", err)
	}
	if f.app.MCP == nil {
		t.Fatal("connector not restored by a new review")
	}
	got = servedFlowNamed(t, f.app, "extra")
	if got.Auth == "required" || got.sourceHash != f.app.MCP.sourceHashes["flows/extra.yaml"] || got.sourceHash != hashBytesSHA256([]byte(other.yaml())) {
		t.Errorf("after re-review the served flow is not the reviewed bytes: auth=%q", got.Auth)
	}
}

// Item 1, a file a flow depends on changes and the flow file does not: a
// command flow is compiled against the schema, so it is compiled at every
// load, never kept. Removing the column it owns from the schema refuses the
// load although flows/complete_item.yaml is byte-identical.
func TestFlowReloadCommandFlowFollowsSchema(t *testing.T) {
	dir := t.TempDir()
	const schema = `CREATE TABLE members (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL, email TEXT NOT NULL, user_id INTEGER NOT NULL);
CREATE TABLE projects (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL);
CREATE TABLE tasks (id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, org_id TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, completed_by INTEGER, completed_at TEXT);
CREATE TABLE activities (id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, actor_user_id INTEGER NOT NULL, actor_email TEXT NOT NULL, event TEXT NOT NULL);
`
	writeTestFile(t, dir, "schema.sql", schema)
	writeTestFile(t, dir, "app.yaml", "groups: {table: members, key: org_id, user_field: email}\n")
	writeTestFile(t, dir, "flows/complete_item.yaml", ownedTaskFlow(ownedTaskDecl))
	load := func() ([]Flow, error) { return loadFlowsChecked(dir, true) }
	flows, err := load()
	if err != nil || len(flows) != 1 || flows[0].Command == nil {
		t.Fatalf("fixture: %v", err)
	}
	if _, err := load(); err != nil {
		t.Fatalf("second load: %v", err)
	}
	// The owned column leaves the schema.
	writeTestFile(t, dir, "schema.sql", strings.Replace(schema, " completed_by INTEGER,", "", 1))
	if flows, err := load(); err == nil {
		t.Errorf("the schema lost tasks.completed_by, the command flow file is unchanged, and the load still compiled it: owns=%v", flows[0].Command)
	} else {
		t.Logf("schema changed under an unchanged command flow: %v", err)
	}
	writeTestFile(t, dir, "schema.sql", schema)
	if _, err := load(); err != nil {
		t.Errorf("schema restored: %v", err)
	}
}
