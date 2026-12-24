//go:build !cli

package main

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// GET /api/_admin/export: the app's own tables as a zip with one CSV each,
// for an admin who wants the data out without a table-by-table export.
//
// It shows no more than the admin reads through /api/<table>: the same access
// gate, row scope and hidden columns, and every column of encrypted.yaml is
// masked whatever the admin's unmask roles are. The zip is built in a bounded
// temporary file first, so that a failure is an answer and not a cut-off
// download, and the audit row is stored before the first byte is sent.

const (
	adminExportMaxBytes = 256 << 20 // of the finished zip
	adminExportTimeout  = 4 * time.Minute
)

var errAdminExportTooLarge = errors.New("the export is larger than an export may be")

// adminExports admits one export per app at a time.
var adminExports sync.Map // *App -> struct{}

// RegisterAdminExportRoute mounts the export.
func RegisterAdminExportRoute(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("GET /api/_admin/export", func(w http.ResponseWriter, r *http.Request) {
		if !app.FeatureEnabled("exports") {
			http.NotFound(w, r)
			return
		}
		session := adminConsoleSession(w, r, app, "")
		if session == nil {
			return
		}
		// As for /api/_my-data: no API token, act-as or support session.
		if !credentialManagementSession(app, session) {
			httpError(w, "data export requires an ordinary login session", http.StatusForbidden)
			return
		}
		if app.hipaa() {
			httpError(w, "the export of all tables is off under compliance: hipaa", http.StatusForbidden)
			return
		}
		if _, running := adminExports.LoadOrStore(app, struct{}{}); running {
			w.Header().Set("Retry-After", "30")
			httpError(w, "an export of this app is already running", http.StatusTooManyRequests)
			return
		}
		defer adminExports.Delete(app)
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(adminExportTimeout + time.Minute))
		ctx, cancel := context.WithTimeout(r.Context(), adminExportTimeout)
		defer cancel()

		file, err := os.CreateTemp("", "benmore-export-*.zip")
		if err != nil {
			serverError(w, r, app, "admin export", err, "data export failed")
			return
		}
		defer os.Remove(file.Name())
		defer file.Close()
		counts, err := writeAdminExport(ctx, &cappedWriter{w: file, left: adminExportMaxBytes}, app, session)
		switch {
		case errors.Is(err, errAdminExportTooLarge) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			httpError(w, "the data is too large for this export; export single tables, or download a backup of the database", http.StatusRequestEntityTooLarge)
			return
		case err != nil:
			serverError(w, r, app, "admin export", err, "data export failed")
			return
		}
		for table := range counts {
			if !IsReadAudited(app, table) {
				continue
			}
			if err := LogReadAccess(app, r, table, "", "admin_export", session); err != nil {
				readAuditRefused(w, r, app, table, err)
				return
			}
		}
		if err := auditAdminExport(app, session, counts); err != nil {
			serverError(w, r, app, "admin export audit", err, "data export failed")
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="data-%s.zip"`, time.Now().UTC().Format("20060102-150405")))
		w.Header().Set("Cache-Control", "private, no-store")
		if _, err := file.Seek(0, io.SeekStart); err == nil {
			_, _ = io.Copy(w, file)
		}
	})
}

// auditAdminExport records who exported which tables and how many rows of
// each, never a value.
func auditAdminExport(app *App, session *Session, counts map[string]int) error {
	rows, err := json.Marshal(map[string]any{"rows": counts})
	if err != nil {
		return err
	}
	return insertAuditRowChecked(app.DB, "data_export", "", "", session, "", string(rows))
}

// writeAdminExport writes the zip and returns the rows written per table.
func writeAdminExport(ctx context.Context, w io.Writer, app *App, session *Session) (map[string]int, error) {
	archive := zip.NewWriter(w)
	counts := map[string]int{}
	for _, t := range app.tableList() {
		table := t.Name
		if frameworkOwnedTableName(table) || !SessionCanAccessTable(app, table, OpRead, session) || checkScope(session, table, "read") != nil {
			continue
		}
		entry, err := archive.Create(table + ".csv")
		if err != nil {
			return nil, err
		}
		rows, err := writeAdminExportTable(ctx, entry, app, session, table)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", table, err)
		}
		counts[table] = rows
	}
	return counts, archive.Close()
}

func writeAdminExportTable(ctx context.Context, w io.Writer, app *App, session *Session, table string) (int, error) {
	query, args := "SELECT * FROM "+quoteIdent(table)+" WHERE 1=1", []any(nil)
	if hasColumn(app, table, "deleted_at") {
		query += " AND deleted_at IS NULL"
	}
	if pred, scopeArgs, bypass := rowScopeClause(app, table, session, "view"); !bypass && pred != "" {
		query, args = query+" AND ("+pred+")", scopeArgs
	}
	rows, err := app.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	out := csv.NewWriter(w)
	var shown []int
	var header []string
	masked := make([]bool, len(columns))
	for i, column := range columns {
		if apiHiddenColumn(app, table, column) {
			continue
		}
		shown, header = append(shown, i), append(header, column)
		masked[i] = encryptedColumn(app, table, column)
	}
	if err := out.Write(header); err != nil {
		return 0, err
	}
	values, targets := make([]any, len(columns)), make([]any, len(columns))
	for i := range values {
		targets[i] = &values[i]
	}
	record, count := make([]string, len(shown)), 0
	for rows.Next() {
		if err := rows.Scan(targets...); err != nil {
			return 0, err
		}
		for n, i := range shown {
			if masked[i] && values[i] != nil {
				values[i] = maskValue(values[i])
			}
			record[n] = exportCell(values[i])
		}
		if err := out.Write(record); err != nil {
			return 0, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	out.Flush()
	return count, out.Error()
}

// encryptedColumn reports whether encrypted.yaml lists the column.
func encryptedColumn(app *App, table, column string) bool {
	config := app.encryptedConfig()
	return config != nil && slices.ContainsFunc(config.Fields[table], func(def EncryptedFieldDef) bool {
		return strings.EqualFold(def.Column, column)
	})
}

// exportCell is one value as CSV text: NULL is empty, bytes that are not text
// are base64, and text a spreadsheet would run as a formula is quoted.
func exportCell(v any) string {
	switch value := v.(type) {
	case nil:
		return ""
	case string:
		return csvSafeCell(value)
	case []byte:
		if text := string(value); utf8.ValidString(text) {
			return csvSafeCell(text)
		}
		return base64.StdEncoding.EncodeToString(value)
	case time.Time:
		return value.UTC().Format(time.RFC3339Nano)
	default:
		return fmt.Sprint(value)
	}
}

// cappedWriter fails once more than left bytes are written.
type cappedWriter struct {
	w    io.Writer
	left int64
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		return 0, errAdminExportTooLarge
	}
	n, err := c.w.Write(p)
	c.left -= int64(n)
	return n, err
}
