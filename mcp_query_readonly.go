//go:build !cli

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"
)

const (
	readOnlyQueryMaxRows = 1000
	readOnlyQueryTimeout = 8 * time.Second
	// SQLITE_RECURSIVE from sqlite3.h; go-sqlite3 does not export this action.
	sqliteRecursiveSelect = 33
)

// queryReadOnlyRows enforces read-only execution independently of the text
// validator. A pinned connection belongs exclusively to this call until all
// rows are closed and its previous query_only state is restored. SQLite's
// query_only flag blocks writes, including virtual-table writes; the authorizer
// prevents SQL from disabling it or changing connection state. Other pool
// connections retain their normal write behavior.
func queryReadOnlyRows(ctx context.Context, db *sql.DB, query string, limit int) ([]map[string]any, bool, error) {
	rows, _, truncated, err := queryReadOnlyRowsCols(ctx, db, query, limit)
	return rows, truncated, err
}

// queryReadOnlyRowsCols is queryReadOnlyRows that also returns the result's
// column names in order (for table UIs such as a SQL console).
func queryReadOnlyRowsCols(ctx context.Context, db *sql.DB, query string, limit int, args ...any) ([]map[string]any, []string, bool, error) {
	return queryReadOnlyRowsColsDecrypt(ctx, db, query, limit, nil, args...)
}

func queryReadOnlyRowsColsDecrypt(ctx context.Context, db *sql.DB, query string, limit int, decrypt rowDecryptFunc, args ...any) ([]map[string]any, []string, bool, error) {
	res, err := queryReadOnlyRowsSealed(ctx, db, query, limit, decrypt, nil, args...)
	return res.Rows, res.Columns, res.Truncated, err
}

// readOnlyResult is what a read-only statement answered. Masked names what the
// reader is not shown: a result column computed from an encrypted one (its own
// name), and a framework credential column the statement read as NULL
// (`table.column`).
type readOnlyResult struct {
	Rows      []map[string]any
	Columns   []string
	Truncated bool
	Masked    []string
}

// queryReadOnlyAuthoredRows runs a statement a person wrote (query_db,
// `benmore sql`, the SQL console): values computed from the app's
// encrypted columns come back masked (mcp_query_readonly_sealed.go).
func queryReadOnlyAuthoredRows(ctx context.Context, app *App, query string, limit int) (readOnlyResult, error) {
	sealed := readOnlySealedColumns(app)
	if _, plan := explainQueryPlanBody(query); plan {
		// A query plan is text about the statement and holds no column value.
		sealed = nil
	}
	return queryReadOnlyRowsSealed(ctx, app.DB, query, limit, nil, sealed)
}

func queryReadOnlyRowsSealed(ctx context.Context, db *sql.DB, query string, limit int, decrypt rowDecryptFunc, sealed map[string]bool, args ...any) (readOnlyResult, error) {
	var none readOnlyResult
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, readOnlyQueryTimeout)
	defer cancel()
	if limit <= 0 || limit > readOnlyQueryMaxRows {
		limit = readOnlyQueryMaxRows
	}
	// The callers' gates read the text with comments stripped, so a statement
	// followed by a comment or a second `;` passes them; the driver gets the
	// text it can run.
	query, ok := sqlRunnableText(query)
	if !ok {
		return none, errNoSQLStatement
	}
	reads := &readOnlySealedReads{sealed: sealed}
	conn, key, closeConn, err := openReadOnlyQueryConnWith(ctx, db, reads.authorize)
	if err != nil {
		return none, err
	}
	defer closeConn()
	// A view the statement reads is compiled with it, on this connection.
	texts, err := readOnlyViewTexts(ctx, conn, query)
	if err != nil {
		return none, err
	}
	// The schema read above was compiled under the recording authorizer.
	reads.selects, reads.hidden, reads.unrecorded = 0, nil, sqlNamedFullJoinIn(texts)

	start := time.Now()
	rows, err := conn.QueryContext(ctx, query, args...)
	incDBQuery()
	metricDBLatency.Observe(time.Since(start).Seconds())
	if err != nil {
		return none, err
	}
	cols, _ := rows.Columns()
	var declared []bool
	compiled := false
	if len(sealed) > 0 {
		// The declared types describe the statement as it was compiled. One the
		// authorizer has not seen compiled by now was compiled earlier (a
		// statement cache), perhaps against another schema: not trusted.
		compiled = reads.selects > 0
		declared = readOnlyDeclaredColumns(rows, len(cols))
	}
	// Read one extra row to distinguish exactly-at-limit from truncated.
	result, err := scanRowsLimitHookDecrypt(rows, key, limit+1, nil, decrypt)
	if err != nil {
		return none, err
	}
	masked := reads.hidden
	if len(sealed) > 0 && reads.derived(query) {
		// Read before the next statement on this connection is recorded.
		selects := reads.selects
		oneOrigin := compiled && (selects == 1 || !readOnlyMayCombine(ctx, conn, query))
		masked = append(masked, readOnlyMaskDerived(result, cols, declared, oneOrigin)...)
	}
	truncated := len(result) > limit
	if truncated {
		result = result[:limit]
	}
	return readOnlyResult{Rows: result, Columns: cols, Truncated: truncated, Masked: masked}, nil
}

func openReadOnlyQueryConn(ctx context.Context, db *sql.DB) (conn *sql.Conn, key []byte, closeConn func(), err error) {
	return openReadOnlyQueryConnWith(ctx, db, authorizeReadOnlyQuery)
}

// openReadOnlyQueryConnWith pins a read-only connection under authorize, which
// must answer as authorizeReadOnlyQuery does (it may record what it is asked).
func openReadOnlyQueryConnWith(ctx context.Context, db *sql.DB, authorize func(action int, arg1, arg2, database string) int) (conn *sql.Conn, key []byte, closeConn func(), err error) {
	conn, err = db.Conn(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if err = conn.Raw(func(raw any) error {
		sqlite, ok := sqliteConnOf(raw)
		if !ok {
			return fmt.Errorf("read-only query requires the SQLite authorizer")
		}
		// A pooled connection must not lend an earlier caller's uncommitted
		// data or transaction authority to this read. Discard dirty state.
		if !sqlite.AutoCommit() {
			return driver.ErrBadConn
		}
		if keys := cryptoKeysForDBPath(sqlite.GetFilename("main")); keys != nil {
			key = keys.aes
		} else if !isolateAppEnvironment.Load() {
			key = appEncryptionKey
		}
		return nil
	}); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	var wasReadOnly bool
	if err = conn.QueryRowContext(ctx, "PRAGMA query_only").Scan(&wasReadOnly); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	var closeOnce sync.Once
	closeConn = func() {
		closeOnce.Do(func() {
			_ = conn.Raw(func(raw any) error {
				sqlite, ok := sqliteConnOf(raw)
				if !ok {
					return driver.ErrBadConn
				}
				// Canonical flow cleanup rolls back its own transaction first.
				// Unexpected transaction state must never reenter the pool.
				if !sqlite.AutoCommit() {
					return driver.ErrBadConn
				}
				// Back to the connection's default authorizer (the storage ceiling
				// guard), never none: this pooled connection runs app SQL next.
				restoreConnAuthorizer(sqlite)
				restore := "PRAGMA query_only=OFF"
				if wasReadOnly {
					restore = "PRAGMA query_only=ON"
				}
				// Raw cleanup outlives request cancellation. ErrBadConn discards
				// the connection rather than returning unsafe state to the pool.
				if _, err := sqlite.Exec(restore, nil); err != nil {
					return driver.ErrBadConn
				}
				return nil
			})
			_ = conn.Close()
		})
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA query_only=ON"); err != nil {
		closeConn()
		return nil, nil, nil, err
	}
	if err = conn.Raw(func(raw any) error {
		mustSQLiteConn(raw).RegisterAuthorizer(authorize)
		return nil
	}); err != nil {
		closeConn()
		return nil, nil, nil, err
	}
	return conn, key, closeConn, nil
}

func authorizeReadOnlyQuery(action int, arg1, arg2, database string) int {
	switch action {
	case sqlite3.SQLITE_READ:
		if readOnlyQueryMaskedColumn(arg1, arg2) {
			// SQLITE_IGNORE makes the column read as NULL, so ordinary
			// queries over framework tables keep working.
			return sqlite3.SQLITE_IGNORE
		}
		return sqlite3.SQLITE_OK
	case sqlite3.SQLITE_SELECT, sqliteRecursiveSelect:
		return sqlite3.SQLITE_OK
	case sqlite3.SQLITE_FUNCTION:
		if !strings.EqualFold(arg2, "load_extension") {
			return sqlite3.SQLITE_OK
		}
	case sqlite3.SQLITE_UPDATE:
		// Connecting an existing virtual table authorizes synthetic schema
		// updates. query_only still forbids an actual write to these tables.
		if arg1 == "sqlite_master" || arg1 == "sqlite_temp_master" {
			return sqlite3.SQLITE_OK
		}
	case sqlite3.SQLITE_PRAGMA:
		// FTS checks the read-only data_version pragma when opening its index.
		if strings.EqualFold(arg1, "data_version") && arg2 == "" {
			return sqlite3.SQLITE_OK
		}
	}
	// Includes DML/DDL, PRAGMA, ATTACH/DETACH and transaction control.
	return sqlite3.SQLITE_DENY
}

// readOnlyMaskedColumnRe matches credential-bearing column names in the
// framework's own tables.
var readOnlyMaskedColumnRe = regexp.MustCompile(`(?i)(^|_)(password|passwd|secret|secrets|token|tokens|hash|otp|totp|backup|codes?|nonce|private|refresh|access|key|keys|salt|verifier|challenge)(_|$)`)

// readOnlyQueryMaskedColumn reports whether a read-only query (query_db,
// sql without write) must not see a column's value. query_db is a VIEWER
// tool: without this a viewer could read live session ids (a working login
// as any app user, including admins), password/reset/OTP hashes and TOTP
// secrets straight out of the framework tables. App tables are untouched.
func readOnlyQueryMaskedColumn(table, column string) bool {
	t := strings.ToLower(table)
	if !strings.HasPrefix(t, "_benmore_") {
		return false
	}
	c := strings.ToLower(column)
	if t == "_benmore_sessions" && (c == "id" || c == "" || c == "impersonator_session_id" || c == "started_by_session_id") {
		// Stored ids are hashes; a row that is not rekeyed yet holds the
		// raw credential (auth_session_keys.go).
		// An impersonation row names the admin's own session the same way,
		// as the one to hand back and as the one it was started from.
		return true
	}
	if t == "_benmore_broadcasts" && c == "publisher_session_id" {
		// The publisher's SFU session: what subscribers pull tracks from,
		// handed out only through the membership-checked subscribe route.
		return true
	}
	if t == "_benmore_idempotency" && c == "response" {
		// A stored create response is the row as its creator was shown it.
		// It is sealed when the table has encrypted fields; an entry stored
		// unsealed holds those fields decrypted for that caller.
		return true
	}
	if strings.HasSuffix(c, "_ciphertext") {
		// Sealed framework records (connector operations, approvals,
		// attempts, connection credentials). DecryptRowFields would open an
		// enc: value in a read-only result and put generated tokens,
		// prepared intents and receipts in front of a viewer.
		return true
	}
	if t == "_benmore_jobs" && c == "payload" {
		// A job payload copies the written row (hidden columns, decrypted
		// encrypted fields) and env-derived enqueue values; json_extract
		// would reach any of them, so the whole column reads as NULL.
		// describe_jobs shows it redacted (redactJobPayloadForRead).
		return true
	}
	return readOnlyMaskedColumnRe.MatchString(c)
}

// readOnlyRefusedWords are the statement words no read-only statement may hold
// as code. REPLACE is refused as a statement only: replace(...) is a function.
var readOnlyRefusedWords = map[string]bool{
	"DROP": true, "DELETE": true, "UPDATE": true, "INSERT": true,
	"ALTER": true, "CREATE": true, "TRUNCATE": true, "REPLACE": true,
	"ATTACH": true, "DETACH": true, "PRAGMA": true, "VACUUM": true,
	"REINDEX": true, "LOAD_EXTENSION": true,
}

// readOnlyQueryProblem says why a text is not exactly one SELECT / WITH
// statement that only reads, or "" when it is.
//
// The text is read with SQLite's own token boundaries (sqliteTokenLen), so
// what is taken for a comment or a quoted value here is one for SQLite too:
// `$a(')` is a parameter there, not the start of a string. Comments and
// single-quoted values hold no code and are skipped. Every other token is
// scanned word by word, quoted names included when quotedNames is set, which
// refuses more than SQLite needs (a column called "update"). load_extension is
// refused wherever it stands, in a value too.
//
// This is the first of two guards: the read-only executor's authorizer and
// query_only connection refuse a write whatever this answers, and
// SQLITE_LIMIT_ATTACHED=0 on the driver refuses ATTACH.
func readOnlyQueryProblem(text string, quotedNames bool) string {
	if strings.IndexByte(text, 0) >= 0 {
		return "it holds a NUL byte"
	}
	if strings.Contains(strings.ToLower(text), "load_extension") {
		return "load_extension is not permitted"
	}
	first, ended, replaced := true, false, false
	for len(text) > 0 {
		n, class := sqliteTokenLen(text)
		token := text[:n]
		text = text[n:]
		if class == sqliteTokenSkipped {
			continue
		}
		if ended {
			return "it holds more than one statement"
		}
		if first {
			if verb := strings.ToUpper(token); verb != "SELECT" && verb != "WITH" {
				if !membershipIdentRe.MatchString(verb) {
					return "it does not start with SELECT or WITH"
				}
				return "it starts with " + truncate(verb, 40)
			}
			first = false
			continue
		}
		if replaced && token != "(" {
			return readOnlyRefusedWord("REPLACE")
		}
		replaced = false
		if class == sqliteTokenSemi {
			ended = true
			continue
		}
		switch token[0] {
		case '\'':
			continue
		case '"', '`', '[':
			if !quotedNames {
				continue
			}
		}
		if strings.EqualFold(token, "REPLACE") {
			replaced = true
			continue
		}
		for _, word := range strings.FieldsFunc(strings.ToUpper(token), func(r rune) bool {
			return !(r == '_' || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
		}) {
			if readOnlyRefusedWords[word] {
				return readOnlyRefusedWord(word)
			}
		}
	}
	switch {
	case first:
		return "it holds no statement"
	case replaced:
		return readOnlyRefusedWord("REPLACE")
	}
	return ""
}

func readOnlyRefusedWord(word string) string {
	return "the word " + word + " is refused outside a single-quoted value"
}

// isReadOnlyQuery reports whether a text is exactly one SELECT / WITH
// statement that only reads. query_db, connector read flows, command SQL and
// approved-command hooks share it.
func isReadOnlyQuery(sql string) bool {
	return readOnlyQueryProblem(sql, true) == ""
}

// explainQueryPlanBody returns the statement behind a leading EXPLAIN QUERY
// PLAN: what a person's read-only tools judge in its place. The plan names
// tables and indexes and never holds a row. Bare EXPLAIN is not recognized.
func explainQueryPlanBody(text string) (string, bool) {
	rest := text
	for _, word := range []string{"EXPLAIN", "QUERY", "PLAN"} {
		for {
			if rest == "" || rest[0] == 0 {
				return text, false
			}
			n, class := sqliteTokenLen(rest)
			token := rest[:n]
			rest = rest[n:]
			if class == sqliteTokenSkipped {
				continue
			}
			if !strings.EqualFold(token, word) {
				return text, false
			}
			break
		}
	}
	return rest, true
}

// queryDBRefusal is query_db's text gate, applied by the tool and again by the
// app: "" when the statement may run, else the whole refusal.
func queryDBRefusal(text string) string {
	body, _ := explainQueryPlanBody(text)
	problem := readOnlyQueryProblem(body, true)
	if problem == "" {
		return ""
	}
	hint := " For mutations, use the auto-generated CRUD endpoints (POST/PATCH/DELETE /api/<table>), or sql with write:true (CLI: `benmore sql <app> \"SQL\" --write --confirm`)"
	if strings.Contains(problem, "PRAGMA") {
		hint = " For a table's columns and indexes, use `benmore describe <app> table <name>` (CLI) or describe_table (MCP)"
	}
	return "only single-statement SELECT/WITH queries are allowed, with EXPLAIN QUERY PLAN in front to see the plan: " + problem + "." + hint
}

// sanitizeConsoleQuery gates the read-only Query console. Returns the cleaned
// single statement, or a non-empty error message to reject with. It is
// query_db's gate, except that a quoted name may hold any word: the console
// needs editor access and reads through the same read-only connection, and a
// quoted name is never code.
func sanitizeConsoleQuery(sqlText string) (string, string) {
	clean := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sqlText), ";"))
	if clean == "" {
		return "", "sql required"
	}
	body, _ := explainQueryPlanBody(clean)
	if problem := readOnlyQueryProblem(body, false); problem != "" {
		return "", "the console is read-only and runs one SELECT / WITH query, with EXPLAIN QUERY PLAN in front to see the plan: " + problem
	}
	return clean, ""
}
