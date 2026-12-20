//go:build !cli

package main

// LoadAppConfig is an alias of LoadAppConfigYAML: app.yaml is read by the one
// YAML loader, and malformed YAML selects no other parser.
func LoadAppConfig(dir string) *DesignConfig { return LoadAppConfigYAML(dir) }
