//go:build !cli

package main

// LoadAppConfig is the historical entry point. Its key/value YAML syntax is
// still supported, but malformed YAML no longer selects a weaker parser.
func LoadAppConfig(dir string) *DesignConfig { return LoadAppConfigYAML(dir) }
