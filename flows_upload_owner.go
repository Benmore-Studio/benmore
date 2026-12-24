//go:build !cli

package main

// Private-upload ownership for `run: serve_file` and `run: delete_upload`,
// and for the two PDF steps that read a private upload with an optional
// `record:` (`run: inspect_private_upload`, `run: render_pdf_signatures`:
// pdfStepSourceRefusal).
//
// These steps act on a reference the flow read from a row, and the flow's SQL
// decides which row a caller reaches. A reference is only a column value,
// though: a row that holds it (found by an owner-scoped lookup such as
// `SELECT file_url FROM documents WHERE id = :id AND user_id = :user_id`)
// does not show that the row's owner uploaded the file. /api/_signed_url
// checks a reference against the uploader records (upload_owners.go); these
// steps apply the same rule, privateUploadVouched, when the step names the
// row:
//
//   - with `record: {table, id}`, that row must reference the file and its
//     owner (user_id) or tenant must be the uploader's: a teammate's file in
//     a shared tenant, an anonymous share link, a cron or event flow.
//     Anything else is refused before any byte is read, redirected or
//     deleted.
//   - a PUBLIC file (delete_upload only) is deleted on the same proof and
//     never without it: `record:` is required (flowPublicUploadOwnerRefusal).
//   - without `record:`, a private file's step acts on the flow's SQL as its
//     gate, and a file the caller did not upload is logged
//     (logUnvouchedPrivateUpload).

import (
	"fmt"
	"log"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// ghaUploadRecord reads a serve_file or delete_upload step's `with.record`.
// Any value makes the step name a record, so one without a table and an id
// refuses the file at run time instead of falling back to the caller check.
func ghaUploadRecord(v any) *FlowUploadRecord {
	rec := &FlowUploadRecord{}
	m, ok := v.(map[string]any)
	if !ok {
		return rec
	}
	if t, ok := m["table"].(string); ok {
		rec.Table = strings.TrimSpace(t)
	}
	switch id := m["id"].(type) {
	case string:
		rec.ID = normalizeGHARefs(id)
	case int, int64, uint64, float64:
		rec.ID = fmt.Sprint(id)
	}
	return rec
}

// flowPrivateUploadOwnerRefusal applies the signed-URL ownership rule to the
// private upload at logical (uploads/private/...), which the step resolved
// through backend from the reference stored. recordID is the step's
// interpolated `record.id`. It returns "" when the file may be served or
// deleted, else why not.
func flowPrivateUploadOwnerRefusal(ctx *FlowContext, record *FlowUploadRecord, recordID string, backend StorageBackend, stored, logical string) string {
	return flowStepUploadOwnerRefusal(ctx, "serve_file/delete_upload", record, recordID, backend, stored, logical)
}

// flowStepUploadOwnerRefusal is flowPrivateUploadOwnerRefusal for the step
// named step, which the log line of a read without `record:` names.
func flowStepUploadOwnerRefusal(ctx *FlowContext, step string, record *FlowUploadRecord, recordID string, backend StorageBackend, stored, logical string) string {
	app := ctx.App
	if app == nil || app.DB == nil {
		if record == nil {
			return "" // no record and no database: nothing to look up
		}
		return "upload ownership records are unavailable"
	}
	key := uploadRelPath(logical)
	if record == nil {
		// No row: privateUploadVouched checks the uploader alone (an empty
		// table has neither a user_id nor a tenant column). A mismatch is
		// logged and the step goes on: the flow's own SQL is the gate (see
		// the file comment).
		if !privateUploadVouched(app, ctx.Session, "", "", key) {
			logUnvouchedPrivateUpload(app, step, logical)
		}
		return ""
	}
	return uploadRecordRefusal(ctx, record, recordID, backend, stored, logical, privateUploadOwnersTable)
}

// flowPublicUploadOwnerRefusal is the proof `run: delete_upload` needs before
// it deletes the public upload at logical (uploads/...): the same `record:`
// rule a private file gets, with `record:` required. A public URL is no
// secret, so the flow's own SQL cannot be the only gate: the step must name
// the row,
// the row must reference the file, and it must belong to the uploader or the
// uploader's tenant (an admin upload or a file with no uploader record still
// passes). It returns "" when the file may be deleted, else why not.
func flowPublicUploadOwnerRefusal(ctx *FlowContext, record *FlowUploadRecord, recordID string, backend StorageBackend, stored, logical string) string {
	if record == nil {
		return "a public upload is deleted only with `record:` naming the row that owns it: add `with: { record: { table: <table>, id: <row id> } }` (api(at:\"uploads\") public_deletion)"
	}
	if ctx.App == nil || ctx.App.DB == nil {
		return "upload ownership records are unavailable"
	}
	return uploadRecordRefusal(ctx, record, recordID, backend, stored, logical, publicUploadOwnersTable)
}

// uploadRecordRefusal checks a step's `record:` against the upload at
// logical: a table of this app and a row, the row references the file, and
// the row vouches for the uploader recorded in owners.
func uploadRecordRefusal(ctx *FlowContext, record *FlowUploadRecord, recordID string, backend StorageBackend, stored, logical, owners string) string {
	app := ctx.App
	if !safeIdent(record.Table) || !appHasTable(app, record.Table) || recordID == "" {
		return "`record:` must name a table of this app (`table:`) and a row (`id:`)"
	}
	if !recordReferencesUpload(app, backend, record.Table, recordID, stored, logical) {
		return "the `record:` row does not reference this file"
	}
	if !uploadVouchedIn(app, ctx.Session, owners, record.Table, recordID, uploadRelPath(logical)) {
		return "this record does not own the file: it was uploaded by someone the record doesn't belong to"
	}
	return ""
}

// flowCallerCanReadRecord reports whether the run's signed-in caller could
// read the `record:` row through auto-CRUD, by the three checks the
// connector's file tools make (appMCPAuthorizeFileRecord): the table's read
// mode, the credential's `<table>:read` scope, and the per-row scope. The row
// scope alone is not the rule: it is empty on a table with no owner or tenant
// column, where the mode (`admin`, `role:`, `perm:`, `off`) decides
// everything, and it never looks at a credential's scopes. A run with no
// caller is refused.
//
// extract_text asks this when a request chose its reference. serve_file and
// delete_upload do not ask it: their flow's own gates and SQL authorize the
// caller (an anonymous share link, staff opening a member's file, cron
// cleanup), and `record:` there only vouches for the uploader.
func flowCallerCanReadRecord(ctx *FlowContext, table, id string) bool {
	session := ctx.Session
	if session == nil {
		return false
	}
	return SessionCanAccessTable(ctx.App, table, OpRead, session) &&
		checkScope(session, table, "read") == nil &&
		canAccessRowScoped(ctx.App, table, id, session, "view")
}

// unvouchedUploadLogged throttles logUnvouchedPrivateUpload per app.
var unvouchedUploadLogged sync.Map // app dir -> time.Time

// logUnvouchedPrivateUpload notes a step without `record:` (serve_file,
// delete_upload, inspect_private_upload, render_pdf_signatures) that acted on
// a private file the caller did not upload, at most once per app every ten
// minutes. The line names the step and the file, so the owner can give the
// step a `record:`.
func logUnvouchedPrivateUpload(app *App, step, logical string) {
	now := time.Now()
	if last, ok := unvouchedUploadLogged.Load(app.Dir); ok && now.Sub(last.(time.Time)) < 10*time.Minute {
		return
	}
	unvouchedUploadLogged.Store(app.Dir, now)
	log.Printf("%s [%s]: acted on %s, a private file the caller did not upload, with no `record:` naming the row that owns it. Add `with: { record: { table: <table>, id: <row id> } }` so the step checks the file against that row (api(at:\"uploads\") private_ownership)", step, filepath.Base(app.Dir), logical)
}

// pdfStepSourceRefusal applies the uploader rule to the private upload raw
// that `run: inspect_private_upload` or `run: render_pdf_signatures` is about
// to read, before any byte of it is: enforced when the step names the row
// with `with.record`, logged (one line) when it does not, exactly as
// for serve_file. A reference the reader itself refuses (not this app's
// private upload in its stored form) is left to the reader and its error. It
// returns "" when the file may be read, else why not.
func pdfStepSourceRefusal(ctx *FlowContext, step *FlowStep, raw string) string {
	return pdfStepUploadRefusal(ctx, step.Type, step.UploadRecord, raw)
}

func pdfStepUploadRefusal(ctx *FlowContext, stepType string, record *FlowUploadRecord, raw string) string {
	if ctx == nil || ctx.App == nil || raw == "" || appMCPArtifactStorageReference(raw) {
		return ""
	}
	backend := storageBackendForApp(ctx.App)
	if backend == nil {
		return ""
	}
	logical, err := privateUploadPath(ctx.App, backend, raw)
	if err != nil {
		return ""
	}
	recordID := ""
	if record != nil {
		recordID = strings.TrimSpace(interpolateCtx(record.ID, ctx))
	}
	return flowStepUploadOwnerRefusal(ctx, stepType, record, recordID, backend, raw, logical)
}

// recordReferencesUpload reports whether table/id stores the upload at
// logical (private, or public for delete_upload) in some column, in any
// spelling the signed-URL checks accept (recordReferencesLocalFile,
// recordReferencesFile) or as the object URL of the app's own bucket.
//
// stored is the reference the step was given. logical has no media prefix, so
// it names the object under this instance's own prefix; a media URL under
// another prefix the instance may read (a dev instance reads production's,
// appMediaReadPrefixes) is a different object, and only a row that holds that
// URL references it.
func recordReferencesUpload(app *App, backend StorageBackend, table, id, stored, logical string) bool {
	if cfg := getPlatformMedia(); cfg != nil {
		if url, _, ok := cdnURLForServe(app, stored, cfg); ok {
			if own, _, ok := cdnURLForServe(app, "/"+strings.TrimPrefix(logical, "/"), cfg); !ok || url != own {
				return recordReferencesFile(app, table, id, stored, cfg)
			}
		}
		if recordReferencesFile(app, table, id, logical, cfg) {
			return true
		}
	}
	if recordReferencesLocalFile(app, table, id, logical) {
		return true
	}
	// A configured bucket stores its object URL, which neither form above
	// normalizes; recordReferencesLocalFile leaves a URL as is, so this is
	// an exact comparison.
	if s3, ok := backend.(*S3Storage); ok {
		return recordReferencesLocalFile(app, table, id, s3.objectURL(logical))
	}
	return false
}

// serveFileNamesPrivateUpload reports a serve_file path that names a private
// upload in any spelling: a media-CDN URL in the private tier, or an uploads
// path through a folder named private in any letter case (a case-insensitive
// disk opens uploads/PRIVATE/x as uploads/private/x). Such a path must be
// the stored reference itself (privateUploadPath, the delete_upload rule).
func serveFileNamesPrivateUpload(app *App, raw string, cfg *PlatformMediaConfig) bool {
	if cfg != nil && strings.HasPrefix(raw, "https://"+cfg.CDNDomain+"/") {
		_, isPrivate, ok := cdnURLForServe(app, raw, cfg)
		return ok && isPrivate
	}
	return isPrivateUploadPath(strings.ToLower(raw))
}

// serveFileStorage is the backend serve_file reads from: the media CDN
// when one is configured, else the app's uploads/ directory.
func serveFileStorage(app *App, cfg *PlatformMediaConfig) StorageBackend {
	if cfg != nil {
		if c := newCDNStorage(app); c != nil {
			return c
		}
	}
	return &LocalStorage{Dir: app.Dir}
}

// uploadRecordValueProblems checks a serve_file or delete_upload step's
// `with.record`. The table is literal: request input must not pick which
// table vouches for a file.
func uploadRecordValueProblems(with map[string]any) []string {
	v, ok := with["record"]
	if !ok {
		return nil
	}
	shape := "`with.record` names the row that owns the private file, as `record: { table: documents, id: \"${{ steps.doc.outputs.id }}\" }`"
	m, ok := v.(map[string]any)
	if !ok {
		return []string{shape + "; the file is refused at run time until it does."}
	}
	var problems []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if k != "table" && k != "id" {
			problems = append(problems, fmt.Sprintf("`with.record.%s` is not read: %s.", k, shape))
		}
	}
	switch table, _ := m["table"].(string); {
	case strings.TrimSpace(table) == "":
		problems = append(problems, "`with.record` has no `table:`: "+shape+".")
	case strings.Contains(table, "{{") || !safeIdent(strings.TrimSpace(table)):
		problems = append(problems, fmt.Sprintf("`with.record.table` %q must be a literal table name (letters, digits, underscore), not a template: request input must not choose which table vouches for a file.", table))
	}
	switch id := m["id"].(type) {
	case string:
		if strings.TrimSpace(id) == "" {
			problems = append(problems, "`with.record.id` is empty: "+shape+".")
		}
	case int, int64, uint64, float64:
	default:
		problems = append(problems, "`with.record` has no `id:` (text or a number): "+shape+".")
	}
	return problems
}

// ghaPrivateUploadRecordWarnings flags serve_file and delete_upload steps
// with no `record:` in a flow that has no signed-in caller (a public
// request, a schedule or a data event). Such a run has no caller to compare
// with a file's uploader, so only `record:` ties a private file a user
// uploaded to the row it belongs to. Advisory: the step may serve public
// files only.
func ghaPrivateUploadRecordWarnings(content string) []string {
	var file FlowFileGHA
	if err := yamlUnmarshal([]byte(content), &file); err != nil || file.Jobs == nil {
		return nil
	}
	if flowRequestSignedIn(file.On.Request) {
		return nil
	}
	onDelete := file.On.Event != nil && strings.EqualFold(strings.TrimSpace(file.On.Event.Op), "delete")
	var out []string
	var walk func(job string, steps []FlowStepGHA)
	walk = func(job string, steps []FlowStepGHA) {
		for _, s := range steps {
			run := ghaStepRunType(s)
			if run == "serve_file" || run == "delete_upload" {
				if _, named := s.With["record"]; !named {
					label := s.ID
					if label == "" {
						label = run
					}
					if onDelete && run == "delete_upload" {
						out = append(out, fmt.Sprintf(
							"job %q step %q deletes a file when a row is deleted. The row is gone by then, so nothing shows whose file it is: a user who copied another user's reference into a row of their own deletes that person's file by deleting the row. Remove the file in a flow that reads the row, runs delete_upload with `record:` and then deletes the row, and set `delete: off` on the table (api(at:\"uploads.private_deletion\")).",
							job, label))
						continue
					}
					out = append(out, fmt.Sprintf(
						"job %q step %q (`run: %s`) has no `record:` and the flow has no signed-in caller, so nothing ties a private file a user uploaded to the row it belongs to. Add `record: { table: <table>, id: \"${{ steps.<lookup>.outputs.id }}\" }` naming the row the file belongs to; ignore this if the step only serves public files.",
						job, label, run))
				}
			}
			walk(job, s.Steps)
			walk(job, s.Else)
			walk(job, s.OnError)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(file.Jobs)) {
		walk(name, file.Jobs[name].Steps)
	}
	return out
}

// ghaPublicDeleteRecordWarnings flags `run: delete_upload` steps with no
// `record:` that a public upload would stop: the step deletes a public file
// only on the proof `record:` gives (flowPublicUploadOwnerRefusal) and fails
// the flow otherwise, so the warning says it before the flow runs. A path
// that names a public upload in its own text is certain to be refused. A path
// that is only a template may resolve to either tier, so a signed-in flow
// gets the conditional form; a flow with no signed-in caller already gets
// ghaPrivateUploadRecordWarnings for the same step. Advisory.
func ghaPublicDeleteRecordWarnings(content string) []string {
	var file FlowFileGHA
	if err := yamlUnmarshal([]byte(content), &file); err != nil || file.Jobs == nil {
		return nil
	}
	signedIn := flowRequestSignedIn(file.On.Request)
	// Two ways to clear the warning: say who owns the file, or say in the path
	// that it is private.
	const fix = "Add `record: { table: <table>, id: \"${{ steps.<lookup>.outputs.id }}\" }` naming the row the file belongs to (api(at:\"uploads\") -> public_deletion)."
	var out []string
	var walk func(job, at string, steps []FlowStepGHA)
	walk = func(job, at string, steps []FlowStepGHA) {
		for i, s := range steps {
			here := fmt.Sprintf("%s[%d]", at, i)
			if _, named := s.With["record"]; ghaStepRunType(s) == "delete_upload" && !named {
				path, _ := s.With["path"].(string)
				label := here
				if s.ID != "" {
					label += fmt.Sprintf(" (%q)", s.ID)
				}
				switch {
				case strings.HasPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(path)), "/"), "uploads/private/"):
					// Names the private tier: the public rule never applies.
				case deleteUploadPathNamesPublic(path):
					out = append(out, fmt.Sprintf(
						"job %q step %s: `run: delete_upload` names a public upload (%q) and has no `record:`. A public upload is deleted only with `record:` naming the row that owns it, so this step is refused when it runs and the flow fails. %s",
						job, label, strings.TrimSpace(path), fix))
				case signedIn:
					out = append(out, fmt.Sprintf(
						"job %q step %s: `run: delete_upload` of %q has no `record:`. If that is a public upload (any folder but `private`), the step is refused when it runs and the flow fails: a public upload is deleted only with `record:` naming the row that owns it. %s If the step deletes only private files, start the path with the text `uploads/private/` instead: then the public rule never applies.",
						job, label, strings.TrimSpace(path), fix))
				}
			}
			walk(job, here+".steps", s.Steps)
			walk(job, here+".else", s.Else)
			walk(job, here+".on_error", s.OnError)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(file.Jobs)) {
		walk(name, "steps", file.Jobs[name].Steps)
	}
	return out
}

// deleteUploadPathNamesPublic reports a delete_upload `path:` whose own text
// starts in a public uploads folder: `uploads/<folder>/...` with any folder
// but `private` (a folder spelled Private is refused by both rules).
func deleteUploadPathNamesPublic(path string) bool {
	p := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(path)), "/")
	rest, ok := strings.CutPrefix(p, "uploads/")
	if !ok || rest == "" || strings.HasPrefix(rest, "{{") || strings.HasPrefix(rest, "${{") {
		return false
	}
	return !isPrivateUploadPath(p)
}
