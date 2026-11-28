//go:build !cli

package main

// Built-in operations available as flow steps.
// These are the "top 20 operations" that cover 95% of agency app needs.

// ===== CSV Export =====

// ===== AI/LLM Call =====

// ===== CSV Export as HTTP download =====

// RegisterExportRoutes adds CSV/JSON export endpoints for all tables.
// Export and import are CLI-only operations. Not HTTP endpoints.
// ExportCSV writes table rows to CSV/JSON/XLSX. Bulk import is import.go.
// See main.go for CLI command registration.

// csvSafeCell guards against CSV formula injection. Cells starting with
// =, +, -, @, or a tab/CR are interpreted by Excel / Google Sheets as
// formulas, which can exfiltrate data via HYPERLINK / WEBSERVICE or
// trigger DDE. Prefix with a single tick so the cell renders as text.
// Recipients who actually want the leading character can strip it.
func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
