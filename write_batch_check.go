//go:build !cli

package main

import "slices"

// A push checks every file before it sends the first one: write_file with
// dry_run judges a file against the app as it is now, while the real write
// judges it with the files sent before it already saved. So a refused dry run
// can be a refusal the batch itself lifts (a flow on a table the batch's
// schema adds), and only a refusal no other file can lift may stop a push.

// batchRefusalFinal closes a refused dry run that names the batch's unwritten
// files (unwritten_paths) when none of them can lift the refusal. The CLI
// looks for it (benmore push).
const batchRefusalFinal = "Refused whatever the rest of the batch writes."

// fileAloneGateRules are the write-gate rules whose verdict rests on the
// file's own path and content when the gate runs without an app directory. A
// rule left out only costs an early answer: its refusal then comes when the
// file is written.
var fileAloneGateRules = []gateRule{
	gateForbiddenPath, gateYAMLLimit, gateSecret,
	gateBrowserSource, gateScriptSyntax, gatePage, gatePageEngine, gateVideoAutoplay, gateTSConfig,
	gateSchemaPrisma, gateFlows, gateHooks,
	gateAppYAML, gateFrameworkTable, gateAuthz, gateSignupFields, gateAggregates,
	gateEncryptedYAML, gateEnvYAML, gateAdminYAML, gateYAMLSyntax, gateTestYAMLSyntax,
}

// refusedAlone reports whether the write gate refuses the file whatever else
// the app holds.
func refusedAlone(path, content string) bool {
	verdict, _ := writeGateVerdict("", path, content, false, false, nil)
	return slices.ContainsFunc(verdict.Rules, func(rule gateRule) bool {
		return slices.Contains(fileAloneGateRules, rule)
	})
}
