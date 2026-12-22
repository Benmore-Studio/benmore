//go:build !cli

package main

import (
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// breakReads makes every read of a table fail the way a locked or damaged
// database does: the query starts, and the error comes with the first row.
func breakReads(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	mustExec(t, db, `ALTER TABLE `+quoteIdent(table)+` RENAME TO `+quoteIdent(table+"_whole"))
	mustExec(t, db, `CREATE VIEW `+quoteIdent(table)+` AS SELECT * FROM `+quoteIdent(table+"_whole")+` WHERE abs(-9223372036854775808) IS NOT NULL`)
}

// A copy of somebody's data that leaves out what could not be read looks
// complete to the person who asked for it.
func TestDataExportFailsRatherThanLeaveOut(t *testing.T) {
	app := newCrudScopeApp(t)
	EnsureAuditLogTable(app.DB)
	app.Paths = DiscoverAuthPaths(nil)
	mux := buildAppMux(app, true, "http://localhost")
	owner := createCrudScopeSession(t, app, "exporter@example.com", "user", "", "")
	if w := crudScopeRequest(t, mux, http.MethodGet, "/api/_my-data", owner, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"audit_log":[`) {
		t.Fatalf("export = %d %s", w.Code, w.Body.String())
	}
	breakReads(t, app.DB, "_benmore_audit_log")
	if w := crudScopeRequest(t, mux, http.MethodGet, "/api/_my-data", owner, nil); w.Code < 500 || strings.Contains(w.Body.String(), "overflow") {
		t.Fatalf("export without its audit log = %d %s", w.Code, w.Body.String())
	}
}

// Rows.Close answers nil after a read that broke off, so checking it proves
// nothing. A function that reads rows in a loop and looks at what Close
// answers uses finishRows, or asks Err as well.
func TestClosingRowsIsNotTakenAsProofTheyWereRead(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("%d files: %v", len(files), err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			read, asked, dropped, closed := map[string]bool{}, map[string]bool{}, map[ast.Expr]bool{}, map[string]token.Pos{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch s := n.(type) {
				case *ast.ExprStmt:
					dropped[s.X] = true
				case *ast.DeferStmt:
					dropped[s.Call] = true
				case *ast.AssignStmt:
					if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name == "_" {
						dropped[s.Rhs[0]] = true
					}
				case *ast.CallExpr:
					sel, ok := s.Fun.(*ast.SelectorExpr)
					if !ok || len(s.Args) != 0 {
						return true
					}
					rows, ok := sel.X.(*ast.Ident)
					if !ok {
						return true
					}
					switch sel.Sel.Name {
					case "Next":
						read[rows.Name] = true
					case "Err":
						asked[rows.Name] = true
					case "Close":
						if !dropped[s] {
							closed[rows.Name] = s.Pos()
						}
					}
				}
				return true
			})
			for rows, pos := range closed {
				if read[rows] && !asked[rows] {
					t.Errorf("%s: %s takes %s.Close() as proof that every row was read: use finishRows(%s)", fset.Position(pos), fn.Name.Name, rows, rows)
				}
			}
		}
	}
}
