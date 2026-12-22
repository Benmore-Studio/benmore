//go:build !cli

package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

// maxCustomFieldsPerTable prevents abuse by capping the number of custom fields per table.
const maxCustomFieldsPerTable = 50

// allowedColumnTypes is the whitelist of types that can be used for custom fields.
var allowedColumnTypes = map[string]bool{
	"TEXT":     true,
	"INTEGER":  true,
	"REAL":     true,
	"DATETIME": true,
}

// reservedColumnNames are columns that cannot be created as custom fields.
var reservedColumnNames = map[string]bool{
	"id":            true,
	"user_id":       true,
	"created_at":    true,
	"updated_at":    true,
	"deleted_at":    true,
	"password_hash": true,
	"role":          true,
}

// EnsureCustomFieldsTable creates the _benmore_custom_fields tracking table.
func EnsureCustomFieldsTable(db *sql.DB) {
	EnsureAuditLogTable(db) // a field change is refused without its audit row
	db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_custom_fields (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		table_name TEXT NOT NULL,
		column_name TEXT NOT NULL,
		column_type TEXT NOT NULL,
		description TEXT DEFAULT '',
		added_by INTEGER,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(table_name, column_name)
	)`)
}

// customFieldAppTable resolves table to its canonical name among the app's own
// model tables: the set auto-CRUD serves (GetTableNames), which leaves out
// framework tables, version history, full-text indexes with their shadow
// tables, and SQLite's own tables. Names compare like SQLite identifiers.
func customFieldAppTable(app *App, table string) (string, bool, error) {
	names, err := GetTableNames(app.DB)
	if err != nil {
		return "", false, err
	}
	for _, name := range names {
		if strings.EqualFold(name, table) {
			return name, true, nil
		}
	}
	return "", false, nil
}

// RegisterCustomFieldRoutes adds the dynamic schema API endpoints.
// All endpoints are admin-only.
func RegisterCustomFieldRoutes(mux appRouteRegistrar, app *App) {
	EnsureCustomFieldsTable(app.DB)
	registerCustomFieldRoutes(mux, app)
}

func registerCustomFieldRoutes(mux appRouteRegistrar, app *App) {
	// List custom fields for a table
	mux.HandleFunc("GET /api/_schema/{table}/fields", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}

		table := r.PathValue("table")
		if !validColumnNameRe.MatchString(table) {
			httpError(w, "invalid table name", http.StatusBadRequest)
			return
		}

		// Block access to framework tables
		if strings.HasPrefix(table, "_benmore_") {
			httpError(w, "cannot modify framework tables", http.StatusForbidden)
			return
		}

		// Verify table exists
		exists, err := tableExists(app.DB, table)
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read table schema")
			return
		}
		if !exists {
			httpError(w, "table not found", http.StatusNotFound)
			return
		}

		// Get all live columns
		liveCols, err := GetTableColumns(app.DB, table)
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read table schema")
			return
		}

		// Get custom fields from tracking table (case-insensitive table match
		// so both canonical and mixed-case lookups stay consistent).
		customMap := make(map[string]map[string]any)
		rows, err := queryMetadataRows(app.DB, "SELECT column_name, column_type, description, added_by, created_at FROM _benmore_custom_fields WHERE table_name = ? COLLATE NOCASE", table)
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read custom fields")
			return
		}
		for _, row := range rows {
			if name, ok := row["column_name"].(string); ok {
				customMap[strings.ToLower(name)] = row
			}
		}

		// Build response: all columns with a "custom" flag on dynamic ones
		type fieldInfo struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			Custom      bool   `json:"custom"`
			Description string `json:"description,omitempty"`
			AddedBy     any    `json:"added_by,omitempty"`
			CreatedAt   any    `json:"created_at,omitempty"`
		}

		fields := make([]fieldInfo, 0, len(liveCols))
		for _, col := range liveCols {
			f := fieldInfo{
				Name: col.Name,
				Type: col.Type,
			}
			if custom, ok := customMap[strings.ToLower(col.Name)]; ok {
				f.Custom = true
				if desc, ok := custom["description"].(string); ok {
					f.Description = desc
				}
				f.AddedBy = custom["added_by"]
				f.CreatedAt = custom["created_at"]
			}
			fields = append(fields, f)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(fields)
	})

	// Add a custom field to a table
	mux.HandleFunc("POST /api/_schema/{table}/fields", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}

		// CSRF check (skip for Bearer auth)
		if !isBearerAuth(r) && !validateCSRF(r) {
			httpError(w, "invalid CSRF token", http.StatusForbidden)
			return
		}

		table := r.PathValue("table")
		if !validColumnNameRe.MatchString(table) {
			httpError(w, "invalid table name", http.StatusBadRequest)
			return
		}

		// Block framework tables
		if strings.HasPrefix(table, "_benmore_") {
			httpError(w, "cannot modify framework tables", http.StatusForbidden)
			return
		}

		// Verify table exists
		exists, err := tableExists(app.DB, table)
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read table schema")
			return
		}
		if !exists {
			httpError(w, "table not found", http.StatusNotFound)
			return
		}
		// Only the app's own model tables (the ones auto-CRUD serves) take a
		// custom field. A <table>_history table would take the column behind
		// the versioning triggers; a full-text index, its shadow tables and
		// sqlite_sequence would fail inside ALTER TABLE or be altered.
		canonicalTable, appTable, err := customFieldAppTable(app, table)
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read table list")
			return
		}
		if !appTable {
			httpJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("%s is not an app table: custom fields can be added only to the app's own model tables, not to version history (<table>_history), full-text index or SQLite tables", table),
			})
			return
		}
		table = canonicalTable

		// Parse request body
		var body struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			httpError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		body.Name = strings.TrimSpace(body.Name)
		body.Type = strings.ToUpper(strings.TrimSpace(body.Type))

		// Validate column name
		if !validColumnNameRe.MatchString(body.Name) {
			httpError(w, "invalid column name (must match [a-zA-Z_][a-zA-Z0-9_]*)", http.StatusBadRequest)
			return
		}

		// Block reserved column names
		if reservedColumnNames[strings.ToLower(body.Name)] {
			httpError(w, fmt.Sprintf("column name '%s' is reserved", body.Name), http.StatusBadRequest)
			return
		}

		// Validate column type
		if !allowedColumnTypes[body.Type] {
			httpError(w, "invalid column type (allowed: TEXT, INTEGER, REAL, DATETIME)", http.StatusBadRequest)
			return
		}

		// The source column, history schema/triggers, tracking row and audit row
		// commit together. A failed history repair must not leave a half-added
		// field. The checks below hold the write lock, so requests that arrive
		// together share one limit.
		key := cryptoKeyForQuerier(app.DB)
		tx, err := app.DB.Begin()
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to begin schema change")
			return
		}
		defer tx.Rollback()
		if refuseLapsedAdmin(w, r, app, tx, session) {
			return
		}

		// Check max custom fields per table (case-insensitive so varying table
		// casing in the URL cannot bypass maxCustomFieldsPerTable).
		var count int
		if err := tx.QueryRow("SELECT COUNT(*) FROM _benmore_custom_fields WHERE table_name = ? COLLATE NOCASE", table).Scan(&count); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to count custom fields")
			return
		}
		if count >= maxCustomFieldsPerTable {
			httpError(w, fmt.Sprintf("maximum %d custom fields per table reached", maxCustomFieldsPerTable), http.StatusBadRequest)
			return
		}

		// Check if column already exists
		liveCols, err := tableColumnsWith(tx, table)
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read table schema")
			return
		}
		for _, col := range liveCols {
			if strings.EqualFold(col.Name, body.Name) {
				httpError(w, fmt.Sprintf("column '%s' already exists", body.Name), http.StatusConflict)
				return
			}
		}

		alterSQL := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", quoteIdent(table), quoteIdent(body.Name), body.Type)
		if _, err := tx.Exec(alterSQL); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to add column")
			return
		}
		historyExists, err := versionHistoryExists(tx, table+"_history")
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to validate history")
			return
		}
		var activeHistory int
		if historyExists {
			// Retained snapshots alone do not enable capture. Removing a table
			// from versioned: removes its triggers while keeping its old history.
			if err := tx.QueryRow(`SELECT count(*) FROM main.sqlite_schema WHERE type='trigger' AND tbl_name=? COLLATE NOCASE AND (name=? COLLATE NOCASE OR name=? COLLATE NOCASE)`, table, "_benmore_ver_"+table+"_update", "_benmore_ver_"+table+"_delete").Scan(&activeHistory); err != nil {
				serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read history policy")
				return
			}
		}
		if activeHistory > 0 {
			if err := installVersioningForTableTx(tx, table, app.Encrypted, app.computedConfig(), key); err != nil {
				serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to update history")
				return
			}
		}
		if _, err := tx.Exec(
			"INSERT INTO _benmore_custom_fields (table_name, column_name, column_type, description, added_by) VALUES (?, ?, ?, ?, ?)",
			table, body.Name, body.Type, body.Description, session.UserID,
		); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to record custom field")
			return
		}
		if err := LogAuditTx(tx, app, "add_field", table, body.Name, session, nil, map[string]any{
			"column_name": body.Name,
			"column_type": body.Type,
			"description": body.Description,
		}); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to record custom field")
			return
		}
		if err := tx.Commit(); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to commit custom field")
			return
		}

		log.Printf("  custom_fields: added %s.%s %s (by user %d)", table, body.Name, body.Type, session.UserID)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{
			"status": "created",
			"column": body.Name,
			"type":   body.Type,
		})
	})

	// Remove a custom field from a table
	mux.HandleFunc("DELETE /api/_schema/{table}/fields/{name}", func(w http.ResponseWriter, r *http.Request) {
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}

		// CSRF check (skip for Bearer auth)
		if !isBearerAuth(r) && !validateCSRF(r) {
			httpError(w, "invalid CSRF token", http.StatusForbidden)
			return
		}

		table := r.PathValue("table")
		name := r.PathValue("name")

		if !validColumnNameRe.MatchString(table) || !validColumnNameRe.MatchString(name) {
			httpError(w, "invalid table or column name", http.StatusBadRequest)
			return
		}

		// Block framework tables
		if strings.HasPrefix(table, "_benmore_") {
			httpError(w, "cannot modify framework tables", http.StatusForbidden)
			return
		}

		// Drop the column, rebuild active versioning triggers (which reference
		// OLD.<col> and would otherwise cause ALTER TABLE DROP COLUMN to fail),
		// remove the tracking row and write the audit row atomically in one transaction.
		key := cryptoKeyForQuerier(app.DB)
		tx, err := app.DB.Begin()
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to begin schema change")
			return
		}
		defer tx.Rollback()
		if refuseLapsedAdmin(w, r, app, tx, session) {
			return
		}

		// Verify this is a tracked custom field (not a schema-defined column)
		var trackCount int
		if err := tx.QueryRow("SELECT COUNT(*) FROM _benmore_custom_fields WHERE table_name = ? COLLATE NOCASE AND column_name = ? COLLATE NOCASE", table, name).Scan(&trackCount); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read custom fields")
			return
		}
		if trackCount == 0 {
			httpError(w, "field is not a custom field or does not exist", http.StatusNotFound)
			return
		}
		if canonicalTable, ok, err := customFieldAppTable(app, table); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read table list")
			return
		} else if ok {
			table = canonicalTable
		}

		historyExists, err := versionHistoryExists(tx, table+"_history")
		if err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to validate history")
			return
		}
		var activeHistory int
		if historyExists {
			if err := tx.QueryRow(`SELECT count(*) FROM main.sqlite_schema WHERE type='trigger' AND tbl_name=? COLLATE NOCASE AND (name=? COLLATE NOCASE OR name=? COLLATE NOCASE)`, table, "_benmore_ver_"+table+"_update", "_benmore_ver_"+table+"_delete").Scan(&activeHistory); err != nil {
				serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to read history policy")
				return
			}
		}
		if activeHistory > 0 {
			for _, trig := range []string{"_benmore_ver_" + table + "_update", "_benmore_ver_" + table + "_delete"} {
				if _, err := tx.Exec("DROP TRIGGER IF EXISTS " + quoteIdent(trig)); err != nil {
					serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to prepare history triggers")
					return
				}
			}
		}
		if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s", quoteIdent(table), quoteIdent(name))); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to remove column")
			return
		}
		if activeHistory > 0 {
			if err := installVersioningForTableTx(tx, table, app.Encrypted, app.computedConfig(), key); err != nil {
				serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to update history")
				return
			}
		}
		if _, err := tx.Exec("DELETE FROM _benmore_custom_fields WHERE table_name = ? COLLATE NOCASE AND column_name = ? COLLATE NOCASE", table, name); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to remove custom field metadata")
			return
		}
		if err := LogAuditTx(tx, app, "remove_field", table, name, session, map[string]any{
			"column_name": name,
		}, nil); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to record custom field removal")
			return
		}
		if err := tx.Commit(); err != nil {
			serverErrorJSON(w, r, app, "custom fields "+table, err, "failed to commit custom field removal")
			return
		}

		log.Printf("  custom_fields: removed %s.%s (by user %d)", table, name, session.UserID)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"status": "removed",
			"column": name,
		})
	})
}
