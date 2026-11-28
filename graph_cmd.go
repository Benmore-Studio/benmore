//go:build !cli

package main

import (
	"path/filepath"
	"regexp"
	"strings"
)

// AppGraph is a dependency graph for multi-agent development.
// It maps every file to its dependencies and what it provides,
// so agents can work on independent parts simultaneously.
type AppGraph struct {
	Nodes          []GraphNode         `json:"nodes"`
	Edges          []GraphEdge         `json:"edges"`
	Parallelism    [][]string          `json:"parallel_groups"`
	Conflicts      []ConflictZone      `json:"conflict_zones"`
	AgentPlan      []AgentTask         `json:"agent_plan,omitempty"`
	TokenBudget    map[string]int      `json:"token_budget,omitempty"`
	ChangeImpact   map[string][]string `json:"change_impact,omitempty"`
	SuggestedTests []string            `json:"suggested_tests,omitempty"`
}

// GraphNode represents a file in the app with its dependencies and outputs.
type GraphNode struct {
	File          string   `json:"file"`
	Type          string   `json:"type"` // page, schema, hooks, flows, design, partial, layout, env
	DependsOn     []string `json:"depends_on"`
	Provides      []string `json:"provides"`
	TablesRead    []string `json:"tables_read,omitempty"`
	TablesWrite   []string `json:"tables_write,omitempty"`
	Partials      []string `json:"includes,omitempty"`
	Layout        string   `json:"layout,omitempty"`
	SafeWith      []string `json:"safe_to_edit_with"`
	ConflictsWith []string `json:"conflicts_with,omitempty"`
	TokenEstimate int      `json:"token_estimate"`
	Complexity    string   `json:"complexity"` // low, medium, high
	ChangeImpact  []string `json:"change_impact,omitempty"`
}

// GraphEdge represents a dependency between two files.
type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"` // reads_table, writes_table, includes, uses_layout, triggers_hook, triggers_flow
}

// ConflictZone is a set of files that share a dependency and must be edited sequentially.
type ConflictZone struct {
	Resource string   `json:"resource"` // e.g. "table:contacts", "partial:nav.html"
	Files    []string `json:"files"`
	Reason   string   `json:"reason"`
}

// AgentTask is a suggested work unit for a single agent.
type AgentTask struct {
	ID             string   `json:"id"`
	Files          []string `json:"files"`
	Description    string   `json:"description"`
	CanRunWith     []string `json:"can_run_with"` // other task IDs
	MustWaitFor    []string `json:"must_wait_for,omitempty"`
	TokenEstimate  int      `json:"token_estimate"`
	SuggestedTests []string `json:"suggested_tests,omitempty"`
}

var (
	modelRefRe   = regexp.MustCompile(`:model="([^"]+)"`)
	queryFromRe  = regexp.MustCompile(`from="([^"]+)"`)
	querySQLRe   = regexp.MustCompile(`(?i)(?:FROM|INTO|UPDATE|JOIN)\s+(\w+)`)
	includeRefRe = regexp.MustCompile(`<include\s+src="([^"]+)"`)
	createRefRe  = regexp.MustCompile(`:create="([^"]+)"`)
	deleteRefRe  = regexp.MustCompile(`:delete="([^"]+)"`)
	patchRefRe   = regexp.MustCompile(`:patch="/api/([^/"]+)`)
	fetchRefRe   = regexp.MustCompile(`<fetch\s+url="([^"]+)"`)
	layoutRefRe  = regexp.MustCompile(`layout="([^"]+)"`)

	// Component detection patterns for complexity analysis
	componentPatterns = []string{
		`<table\s`, `<board\s`, `<stat\s`, `<chart\s`, `<card[\s>]`, `<modal\s`,
		`<tabs[\s>]`, `<grid[\s>]`, `<badge\s`, `<nav\s`, `<detail\s`, `<list\s`,
		`<avatar\s`, `<empty\s`, `<skeleton\s`, `<dropdown[\s>]`, `<alert\s`,
		`<progress\s`, `<breadcrumb\s`, `<pagination\s`, `<separator\s*/>`,
		`<timeline\s`, `<toggle\s`, `<copy\s`, `<search[\s>]`, `<accordion[\s>]`,
		`<sheet[\s>]`, `<tooltip[\s>]`, `<hover-card[\s>]`, `<switch\s`, `<kbd\s`, `<meter\s`,
	}
	queryTagPattern  = regexp.MustCompile(`<query\s`)
	directivePattern = regexp.MustCompile(`:(create|delete|patch|validate)=`)
)

// countComponents counts how many distinct component types appear in HTML content.
func countComponents(html string) int {
	count := 0
	for _, pat := range componentPatterns {
		re := regexp.MustCompile(pat)
		if re.MatchString(html) {
			count++
		}
	}
	return count
}

// countQueries counts <query> tags in HTML content.
func countQueries(html string) int {
	return len(queryTagPattern.FindAllString(html, -1))
}

// countDirectives counts :create, :delete, :patch, :validate in HTML content.
func countDirectives(html string) int {
	return len(directivePattern.FindAllString(html, -1))
}

// estimateFileTokens estimates LLM tokens needed to generate a file.
// Multiplier varies by file type: HTML ~3 tokens/line, YAML ~2, SQL ~1.
func estimateFileTokens(filePath string, content string) int {
	lines := strings.Count(content, "\n") + 1
	ext := strings.ToLower(filepath.Ext(filePath))

	multiplier := 3 // default: HTML
	switch ext {
	case ".html":
		multiplier = 3
		// Add bonus for component density
		components := countComponents(content)
		queries := countQueries(content)
		directives := countDirectives(content)
		bonus := (components * 50) + (queries * 30) + (directives * 20)
		return (lines * multiplier) + bonus
	case ".yaml", ".yml":
		multiplier = 2
	case ".sql":
		multiplier = 1
	case ".css":
		multiplier = 2
	}
	return lines * multiplier
}

// classifyComplexity returns "low", "medium", or "high" based on component/query/directive counts.
func classifyComplexity(html string) string {
	components := countComponents(html)
	queries := countQueries(html)
	directives := countDirectives(html)
	total := components + queries + directives

	if total <= 2 {
		return "low"
	}
	if total <= 5 {
		return "medium"
	}
	return "high"
}

// extractTablesReferenced finds all tables a page reads from.
func extractTablesReferenced(html string, tables []string) []string {
	found := make(map[string]bool)

	// :model="table"
	for _, m := range modelRefRe.FindAllStringSubmatch(html, -1) {
		found[m[1]] = true
	}
	// <query from="table">
	for _, m := range queryFromRe.FindAllStringSubmatch(html, -1) {
		found[m[1]] = true
	}
	// Raw SQL references
	for _, m := range querySQLRe.FindAllStringSubmatch(html, -1) {
		t := strings.ToLower(m[1])
		for _, table := range tables {
			if strings.ToLower(table) == t {
				found[table] = true
			}
		}
	}

	var result []string
	for t := range found {
		result = append(result, t)
	}
	return result
}

// extractTablesWritten finds all tables a page writes to.
func extractTablesWritten(html string) []string {
	found := make(map[string]bool)
	for _, m := range createRefRe.FindAllStringSubmatch(html, -1) {
		found[m[1]] = true
	}
	for _, m := range deleteRefRe.FindAllStringSubmatch(html, -1) {
		found[m[1]] = true
	}
	for _, m := range patchRefRe.FindAllStringSubmatch(html, -1) {
		found[m[1]] = true
	}
	var result []string
	for t := range found {
		result = append(result, t)
	}
	return result
}
