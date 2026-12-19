//go:build !cli

package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// derivedTestApp is an app where the customer (user 1) uploaded
// uploads/private/report.docx (docs row 1) and another user (2) uploaded
// uploads/private/other.docx (docs row 2), with a renderer and a PDF worker
// that answer fixed bytes.
func derivedTestApp(t *testing.T) *App {
	t.Helper()
	app := convertTestApp(t, "report.docx", docxTestPackage(t))
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "other.docx"), docxTestPackage(t), 0o600); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (2, 2, '/uploads/private/other.docx')`)
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id) VALUES ('private/report.docx', 1), ('private/other.docx', 2)`)
	convertTestWorker(t, []byte("%PDF-1.7 printed"), true, func(context.Context, []byte) (privateUploadInspection, error) {
		return privateUploadInspection{Kind: "pdf", PageCount: 1, Pages: make([]pdfPageGeometry, 1)}, nil
	})
	return app
}

func derivedTestConvert(t *testing.T, app *App, session *Session, name, recordID string) string {
	t.Helper()
	ctx, step := convertTestStep(app, session, name)
	step.UploadRecord.ID = recordID
	if err := execStepConvertToPDF(ctx, step); err != nil {
		t.Fatalf("convert %s as %+v: %v", name, session, err)
	}
	out, _ := ctx.Data["out"].(map[string]any)
	path, _ := out["path"].(string)
	if !strings.HasPrefix(path, privateConversionDir) {
		t.Fatalf("output path %q", path)
	}
	return path
}

func derivedTestStored(app *App, logical string) bool {
	_, err := os.Stat(filepath.Join(app.Dir, filepath.FromSlash(logical)))
	return err == nil
}

func derivedTestPerson(t *testing.T, app *App, logical string) (person int64, recorded bool) {
	t.Helper()
	err := app.DB.QueryRow(`SELECT source_user_id FROM _benmore_derived_uploads WHERE path = ?`, uploadRelPath(logical)).Scan(&person)
	if err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	return person, err == nil
}

// A conversion an admin or a schedule runs on a customer's document is a copy
// of the customer's file: the customer's account erasure removes it with the
// source, and leaves every other account's files and copies alone.
func TestAccountErasureRemovesFilesDerivedFromTheAccountsUploads(t *testing.T) {
	app := derivedTestApp(t)
	admin := &Session{UserID: 9, Role: "admin"}
	byAdmin := derivedTestConvert(t, app, admin, "report.docx", "1")
	// A schedule (no signed-in user) derives a second file from the same source.
	scheduleCtx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	bySchedule, _, err := savePrivateConversionOutput(scheduleCtx, &FlowStep{Name: "out", Type: "export_docx"}, "uploads/private/report.docx", privateConversionScope("docs", "1"), strings.Repeat("ab", 32), ".docx", []byte("exported text"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	// A stamped copy, and a copy of the admin's copy (a stamp of the converted PDF).
	stamped := "uploads/private/__pdf_stamp__/" + strings.Repeat("cd", 32) + "/" + strings.Repeat("ef", 32) + ".pdf"
	ofCopy := "uploads/private/__pdf_stamp__/" + strings.Repeat("12", 32) + "/" + strings.Repeat("34", 32) + ".pdf"
	for derived, source := range map[string]string{stamped: "uploads/private/report.docx", ofCopy: byAdmin} {
		if err := recordDerivedUpload(scheduleCtx, source, derived); err != nil {
			t.Fatal(err)
		}
		full := filepath.Join(app.Dir, filepath.FromSlash(derived))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("stamped"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The other user's document, converted by the same admin.
	othersCopy := derivedTestConvert(t, app, admin, "other.docx", "2")
	// The admin's own upload on the customer's row.
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "staff-note.pdf"), []byte("note"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id, uploader_admin) VALUES ('private/staff-note.pdf', 9, 1)`)

	for _, copyOfCustomer := range []string{byAdmin, bySchedule, stamped, ofCopy} {
		if person, ok := derivedTestPerson(t, app, copyOfCustomer); !ok || person != 1 {
			t.Errorf("%s is recorded as made from account %d (recorded=%v), want the customer (1)", copyOfCustomer, person, ok)
		}
	}
	// The uploader record of the admin's conversion still names the admin: the
	// source's person is kept apart from it.
	var uploader int64
	var asAdmin int
	if err := app.DB.QueryRow(`SELECT user_id, uploader_admin FROM _benmore_upload_owners WHERE path = ?`, uploadRelPath(byAdmin)).Scan(&uploader, &asAdmin); err != nil || uploader != 9 || asAdmin != 1 {
		t.Errorf("uploader record of the admin's conversion: user %d admin %d (%v)", uploader, asAdmin, err)
	}

	got := deleteAccountPrivateUploads(context.Background(), app, 1, 0, "operator@example.com")
	if want := (accountUploadCleanup{Removed: 5}); got != want {
		t.Errorf("erasing the customer: %+v, want %+v (the upload and its four copies)", got, want)
	}
	for _, gone := range []string{"uploads/private/report.docx", byAdmin, bySchedule, stamped, ofCopy} {
		if derivedTestStored(app, gone) {
			t.Errorf("%s is still stored after the customer's erasure", gone)
		}
	}
	for _, kept := range []string{"uploads/private/other.docx", othersCopy, "uploads/private/staff-note.pdf"} {
		if !derivedTestStored(app, kept) {
			t.Errorf("%s, which is not the customer's, was removed", kept)
		}
	}
	// Erasing the admin removes none of it: the copies are the customers', and
	// an admin's own uploads are the app's records.
	got = deleteAccountPrivateUploads(context.Background(), app, 9, 0, "operator@example.com")
	if want := (accountUploadCleanup{KeptAdmin: 3}); got != want {
		t.Errorf("erasing the admin: %+v, want %+v", got, want)
	}
	if !derivedTestStored(app, othersCopy) || !derivedTestStored(app, "uploads/private/staff-note.pdf") {
		t.Errorf("erasing the admin removed another account's copy or an admin upload")
	}
	// Erasing the other user removes their document and the admin's copy of it.
	got = deleteAccountPrivateUploads(context.Background(), app, 2, 0, "operator@example.com")
	if want := (accountUploadCleanup{Removed: 2}); got != want || derivedTestStored(app, othersCopy) {
		t.Errorf("erasing the other user: %+v, want %+v and their copy gone", got, want)
	}
}

// Who a copy is recorded for, and that the record gives nobody a file.
func TestDerivedUploadSourcePersonRules(t *testing.T) {
	app := derivedTestApp(t)
	ctx := &FlowContext{App: app, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	mustExec(t, app.DB, `INSERT INTO _benmore_upload_owners (path, user_id, uploader_admin) VALUES ('private/by-admin.docx', 9, 1), ('private/anonymous.docx', 0, 0)`)
	record := func(source, derived string) {
		t.Helper()
		if err := recordDerivedUpload(ctx, source, derived); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, source string
		want         int64
	}{
		{"a user's upload", "uploads/private/report.docx", 1},
		{"the same reference with a leading slash", "/uploads/private/report.docx", 1},
		{"an upload an admin made", "uploads/private/by-admin.docx", 0},
		{"an upload with no signed-in uploader", "uploads/private/anonymous.docx", 0},
		{"a file with no uploader record", "uploads/private/legacy.docx", 0},
	} {
		derived := "uploads/private/__converted__/docs/1/" + strings.ReplaceAll(tc.name, " ", "-") + ".pdf"
		record(tc.source, derived)
		if person, ok := derivedTestPerson(t, app, derived); !ok || person != tc.want {
			t.Errorf("a copy of %s: account %d (recorded=%v), want %d", tc.name, person, ok, tc.want)
		}
	}
	// The same file made again from the same person's upload keeps the person;
	// made from another person's upload, or first from nobody's, it is nobody's.
	shared := "uploads/private/__pdf_stamp__/shared/out.pdf"
	record("uploads/private/report.docx", shared)
	record("uploads/private/report.docx", shared)
	if person, _ := derivedTestPerson(t, app, shared); person != 1 {
		t.Errorf("a repeat by the same source changed the person to %d", person)
	}
	record("uploads/private/other.docx", shared)
	if person, _ := derivedTestPerson(t, app, shared); person != 0 {
		t.Errorf("a file made from two people's uploads is recorded for account %d, want nobody", person)
	}
	record("uploads/private/report.docx", shared)
	if person, _ := derivedTestPerson(t, app, shared); person != 0 {
		t.Errorf("a shared file became account %d's again", person)
	}
	fromNobody := "uploads/private/__pdf_stamp__/template/out.pdf"
	record("uploads/private/by-admin.docx", fromNobody)
	record("uploads/private/report.docx", fromNobody)
	if person, _ := derivedTestPerson(t, app, fromNobody); person != 0 {
		t.Errorf("a file first made from an admin's upload became account %d's", person)
	}
	for _, uid := range []int64{1, 2, 9} {
		derived, err := accountDerivedUploads(app, uid)
		if err != nil || derived[uploadRelPath(shared)] || derived[uploadRelPath(fromNobody)] {
			t.Errorf("account %d's erasure lists a file that is not theirs alone (%v)", uid, err)
		}
	}
	// The record is not an uploader record: it vouches for nobody. A staff
	// user's copy of the customer's document is still only the staff user's
	// under the uploader rule.
	staff := &Session{UserID: 5, Role: "user"}
	copyByStaff := derivedTestConvert(t, app, staff, "other.docx", "2")
	key := uploadRelPath(copyByStaff)
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (7, 2, '/`+copyByStaff+`'), (8, 3, '/`+copyByStaff+`')`)
	if privateUploadVouched(app, &Session{UserID: 2, Role: "user"}, "docs", "7", key) {
		t.Errorf("the source's uploader can now read the staff user's copy through a row of their own")
	}
	if privateUploadVouched(app, &Session{UserID: 3, Role: "user"}, "docs", "8", key) {
		t.Errorf("a third user can read the copy through a row of their own")
	}
	if !privateUploadVouched(app, staff, "docs", "7", key) {
		t.Errorf("the user who ran the conversion can no longer read its output")
	}
}

// A stamp inside a `transaction: true` flow records its source through the
// flow's transaction: another connection would wait for the write lock the
// flow holds.
func TestDerivedUploadIsRecordedThroughTheFlowTransaction(t *testing.T) {
	app := derivedTestApp(t)
	tx, err := app.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE docs SET file_url = file_url WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	ctx := &FlowContext{App: app, Tx: tx, Data: map[string]any{}, Params: map[string]string{}, Writes: newFlowWriteLog(), backgroundRun: true}
	derived := "uploads/private/__pdf_stamp__/in-tx/out.pdf"
	if err := recordDerivedUpload(ctx, "uploads/private/report.docx", derived); err != nil {
		t.Fatalf("recording inside the flow's transaction: %v", err)
	}
	var person int64
	if err := tx.QueryRow(`SELECT source_user_id FROM _benmore_derived_uploads WHERE path = ?`, uploadRelPath(derived)).Scan(&person); err != nil || person != 1 {
		t.Errorf("recorded account %d (%v)", person, err)
	}
}
