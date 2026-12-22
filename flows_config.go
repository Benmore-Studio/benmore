//go:build !cli

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func loadFlowsChecked(dir string, allowLegacy bool) ([]Flow, error) {
	return loadFlowsCheckedFromSources(dir, allowLegacy, nil)
}

// appMCPCommandCompileError is a command flow file the current runtime cannot
// compile. Strict loaders (check, review, the write gate) refuse it; a served
// app loads with its connector withheld instead (loadServedRuntimeConfig), so
// a framework upgrade that tightens command rules never takes an app down.
type appMCPCommandCompileError struct{ err error }

func (e *appMCPCommandCompileError) Error() string { return e.err.Error() }
func (e *appMCPCommandCompileError) Unwrap() error { return e.err }

func loadFlowsCheckedFromSources(dir string, allowLegacy bool, captured map[string][]byte) ([]Flow, error) {
	return loadFlowsCheckedFromSourcesSkipping(dir, allowLegacy, captured, false, nil)
}

// loadFlowsCheckedFromSourcesSkipping with skipInvalidCommands leaves out (and
// logs) command flow files that do not compile, for a connector-withheld load.
// warn receives what the files load with (flowLoadWarn); nil for a reader
// that is not the load that serves the app.
func loadFlowsCheckedFromSourcesSkipping(dir string, allowLegacy bool, captured map[string][]byte, skipInvalidCommands bool, warn flowLoadWarn) ([]Flow, error) {
	paths := []string{"flows.yaml"}
	if captured == nil {
		entries, err := os.ReadDir(filepath.Join(dir, "flows"))
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read flows: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
				paths = append(paths, filepath.Join("flows", entry.Name()))
			}
		}
	} else {
		var flowPaths []string
		for path := range captured {
			if strings.HasPrefix(path, "flows/") && strings.Count(path, "/") == 1 && strings.HasSuffix(path, ".yaml") {
				flowPaths = append(flowPaths, path)
			}
		}
		sort.Strings(flowPaths)
		paths = append(paths, flowPaths...)
	}
	var out []Flow
	names := map[string]bool{}
	// What app.yaml, schema.prisma and workflows.yaml say about roles, read
	// once and only when a flow has a role gate to judge.
	var roleGates *flowRoleGateContext
	roleGateContext := func() *flowRoleGateContext {
		if roleGates == nil {
			read := func(name string) []byte {
				if captured != nil {
					return captured[name]
				}
				data, _ := readOptionalConfig(dir, name)
				return data
			}
			roleGates = newFlowRoleGateContext(read("app.yaml"), read("schema.prisma"), read("workflows.yaml"))
		}
		return roleGates
	}
	var commandTables map[string]bool
	var commandColumns map[string]map[string]string
	commandTablesLoaded := false
	// In a process that serves many apps, a load by a caller that holds no
	// room for this directory takes it here, for the files the parse cache
	// does not hold (shared_parse_gate.go).
	releaseParse, err := sharedParseForLoad(dir, paths, func(path string) []byte {
		if captured != nil {
			return captured[path]
		}
		data, _ := readOptionalConfig(dir, path)
		return data
	})
	if err != nil {
		return nil, fmt.Errorf("flows: %w", err)
	}
	defer releaseParse()
	// A file whose bytes were parsed before is not parsed again
	// (flows_parse_cache.go). The directory holds one parse per file listed
	// here and lets go of the rest.
	cache := flowParseCacheBegin(dir, paths)
	for _, path := range paths {
		var data []byte
		var err error
		if captured == nil {
			data, err = readOptionalConfig(dir, path)
			if err != nil {
				return nil, err
			}
			if data == nil {
				// No such file (the root flows.yaml is optional): nothing
				// to parse and nothing to keep.
				cache.absent(path)
				continue
			}
		} else {
			data = captured[path]
			if data == nil {
				if path != "flows.yaml" {
					return nil, fmt.Errorf("%s: missing captured flow bytes", path)
				}
				cache.absent(path)
				continue
			}
		}
		key := flowParseCacheKey(path, data)
		kept, hit := cache.get(path, key)
		commandPresent := hit && kept.command
		var shape map[string]any
		if !hit {
			if err := decodeConfigYAML(data, &shape); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			_, commandPresent = shape["command"]
		}
		if commandPresent {
			if !hit {
				cache.put(path, key, &flowParseEntry{command: true})
			}
			if path == "flows.yaml" {
				return nil, fmt.Errorf("%s: command declarations are only allowed in flows/<name>.yaml", path)
			}
			if !commandTablesLoaded {
				var definitions []crudTableDefinition
				var tableErr error
				if captured == nil {
					definitions, tableErr = appMCPSchemaTableDefinitions(dir)
				} else {
					definitions, tableErr = appMCPSchemaTableDefinitionsWithReader(func(name string) ([]byte, error) {
						if b, ok := captured[name]; ok {
							return b, nil
						}
						return nil, os.ErrNotExist
					})
				}
				if tableErr != nil {
					return nil, fmt.Errorf("command table inventory: %w", tableErr)
				}
				commandTables = eligibleCRUDTables(definitions)
				commandColumns = commandColumnInventory(definitions)
				commandTablesLoaded = true
			}
			flow, err := parseFlowCommandFileColumns(filepath.ToSlash(path), data, commandTables, commandColumns)
			if err != nil {
				if skipInvalidCommands {
					log.Printf("  MCP command flow %s left out (connector withheld): %v", path, err)
					continue
				}
				return nil, &appMCPCommandCompileError{fmt.Errorf("%s: %w", path, err)}
			}
			flow.Source = filepath.ToSlash(path)
			flow.sourceHash = hashBytesSHA256(data)
			if names[flow.Name] {
				return nil, fmt.Errorf("%s: duplicate flow name %q", path, flow.Name)
			}
			names[flow.Name] = true
			out = append(out, flow)
			continue
		}
		var flows []Flow
		if hit {
			kept.replay(warn)
			flows = kept.flows
		} else {
			if len(shape) == 0 {
				cache.put(path, key, &flowParseEntry{})
				continue
			}
			_, on := shape["on"]
			_, jobs := shape["jobs"]
			if on || jobs {
				var warnings []string
				flows, warnings, err = parseGHAFlowFileKept(path, data, warn)
				if err == nil {
					cache.put(path, key, &flowParseEntry{flows: flows, warnings: warnings})
				}
			} else if path == "flows.yaml" {
				if !allowLegacy {
					continue
				}
				flows, err = parseLegacyFlowsYAMLWarn(data, warn)
			} else {
				err = fmt.Errorf("expected file-level on and jobs")
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		// A role gate that admits nobody but a global admin, or not the
		// tenant admins its name suggests: a warning when the file is
		// written, and this line for a deployed file
		// (validators_flow_role_gate.go). The jobs of one file share a gate.
		roleProblems := map[string]bool{}
		for _, flow := range flows {
			if flow.Trigger.Type == "http" && strings.TrimSpace(flow.Role) != "" {
				if problem := flowRoleGateProblem(flow.Role, roleGateContext()); problem != "" && !roleProblems[problem] {
					roleProblems[problem] = true
					warn.printf("WARNING: %s: %s", filepath.ToSlash(path), problem)
				}
			}
		}
		for _, flow := range flows {
			if names[flow.Name] {
				return nil, fmt.Errorf("%s: duplicate flow name %q", path, flow.Name)
			}
			names[flow.Name] = true
			flow.Source = filepath.ToSlash(path)
			flow.sourceHash = hashBytesSHA256(data)
			out = append(out, flow)
		}
	}
	return out, nil
}

// Legacy root maps remain a runtime compatibility format, not an error fallback.
func parseLegacyFlowsYAML(data []byte) ([]Flow, error) {
	return parseLegacyFlowsYAMLWarn(data, log.Printf)
}

func parseLegacyFlowsYAMLWarn(data []byte, warn flowLoadWarn) ([]Flow, error) {
	if err := rejectLegacyHandledStatuses(data); err != nil {
		return nil, err
	}
	var raw map[string]FlowYAML
	if err := decodeConfigYAML(data, &raw); err != nil {
		return nil, err
	}
	var names []string
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	var flows []Flow
	for _, name := range names {
		f := raw[name]
		if strings.TrimSpace(f.Trigger) == "" || len(f.Steps) == 0 {
			return nil, fmt.Errorf("legacy flow %q requires trigger and steps", name)
		}
		if err := validateFlowPermissions(f.Permissions); err != nil {
			return nil, fmt.Errorf("flow %s: %w", name, err)
		}
		steps := convertSteps(f.Steps)
		if err := checkConvertedSteps(steps); err != nil {
			return nil, fmt.Errorf("flow %s: %w", name, err)
		}
		flows = append(flows, Flow{Name: name, Trigger: parseTrigger(f.Trigger), Verify: f.Verify, Secret: f.Secret, Transaction: f.Transaction, Auth: normalizeFlowAuth(f.Auth, name, warn), Role: canonicalFlowRole(f.Role), Permissions: f.Permissions, Steps: steps})
	}
	return flows, nil
}

// rejectLegacyHandledStatuses prevents the GHA-only API option from being
// silently discarded by the legacy line-shaped parser.
func rejectLegacyHandledStatuses(data []byte) error {
	var root any
	if err := decodeConfigYAML(data, &root); err != nil {
		return nil
	}
	var hasHandledStatus func(any) bool
	hasHandledStatus = func(steps any) bool {
		items, ok := steps.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			step, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if api, ok := step["api"].(map[string]any); ok {
				if _, declared := api["handled_statuses"]; declared {
					return true
				}
			}
			for _, branch := range []string{"steps", "else", "on_error"} {
				if hasHandledStatus(step[branch]) {
					return true
				}
			}
		}
		return false
	}
	rootFlows, ok := root.(map[string]any)
	if ok {
		for _, flow := range rootFlows {
			if flowMap, ok := flow.(map[string]any); ok && hasHandledStatus(flowMap["steps"]) {
				return fmt.Errorf("legacy `api:` steps do not support handled_statuses; use GHA `run: api` with `with.handled_statuses`")
			}
		}
	}
	return nil
}

func checkConvertedSteps(steps []FlowStep) error {
	for i, step := range steps {
		if step.Type == "" {
			return fmt.Errorf("step %d has no recognized action", i+1)
		}
		if err := checkConvertedSteps(step.Steps); err != nil {
			return err
		}
		if err := checkConvertedSteps(step.ElseSteps); err != nil {
			return err
		}
	}
	return nil
}

// parseTrigger reads the `trigger:` line of a flow in the older flows.yaml shape.
func parseTrigger(val string) FlowTrigger {
	val = strings.TrimSpace(val)

	if strings.HasPrefix(val, "POST ") || strings.HasPrefix(val, "GET ") {
		parts := strings.SplitN(val, " ", 2)
		return FlowTrigger{Type: "http", Method: parts[0], Path: parts[1]}
	}
	if strings.HasPrefix(val, "cron ") {
		return FlowTrigger{Type: "cron", Cron: strings.TrimPrefix(val, "cron ")}
	}
	if strings.HasPrefix(val, "on_insert ") {
		return FlowTrigger{Type: "on_insert", Table: strings.TrimPrefix(val, "on_insert ")}
	}
	if strings.HasPrefix(val, "on_update ") {
		return FlowTrigger{Type: "on_update", Table: strings.TrimPrefix(val, "on_update ")}
	}
	if strings.HasPrefix(val, "on_delete ") {
		return FlowTrigger{Type: "on_delete", Table: strings.TrimPrefix(val, "on_delete ")}
	}

	return FlowTrigger{}
}
