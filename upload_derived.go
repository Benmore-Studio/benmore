//go:build !cli

package main

// Whose file a derived private file was made from.
//
// A flow step that writes a new private file from a private upload (`run:
// convert_to_pdf`, `run: export_docx`, `run: render_pdf_signatures`) stores a
// copy of the upload's content under a name of its own. The uploader record
// of that copy, when it has one, names who ran the step: an admin or a
// schedule that converts a customer's document left a copy the customer's
// account erasure did not remove, because the erasure lists files by their
// recorded uploader (account_delete_uploads.go).
//
// _benmore_derived_uploads records, for each such copy, the account whose
// upload it was made from, and the erasure removes those copies with the
// account's own uploads. The rule:
//
//   - the source's person is the recorded uploader of the source file, when
//     it has one and did not upload it as an admin. A file an admin attached
//     and a file with no uploader record have no person: they are the app's
//     records and stay at an erasure, and so do their copies.
//   - a copy of a copy keeps the person of the first source.
//   - a copy that two runs made from two different people's files (the same
//     bytes under the same name) belongs to neither: it is recorded with no
//     person and no erasure removes it, because the other person's record
//     still references it.
//
// The table is read by the erasure and by recordDerivedUpload, and by nothing
// that decides access: no step, signed URL or connector tool looks at it, so
// it lets nobody read a file. It is its own table, not a column of
// _benmore_upload_owners, because a stamped copy has no uploader record (the
// reference rule alone applies to it) and a row there would put it under the
// uploader rule and refuse flows that serve it today.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const derivedUploadsTable = "_benmore_derived_uploads"

// derivedUploadDB is the app database or the flow's own transaction.
type derivedUploadDB interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

func ensureDerivedUploadsTable(db derivedUploadDB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS _benmore_derived_uploads (
		path TEXT PRIMARY KEY,
		source_user_id INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	return err
}

// uploadSourcePerson is the account whose upload the private file at key (its
// path under uploads/) is, for the erasure of files made from it: 0 when it
// has none.
func uploadSourcePerson(db derivedUploadDB, key string) (int64, error) {
	var person int64
	err := db.QueryRow(`SELECT source_user_id FROM `+derivedUploadsTable+` WHERE path = ?`, key).Scan(&person)
	if err == nil {
		return person, nil // itself a copy: the person of its first source, or none
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var asAdmin int
	err = db.QueryRow(`SELECT user_id, uploader_admin FROM `+privateUploadOwnersTable+` WHERE path = ?`, key).Scan(&person, &asAdmin)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && strings.Contains(err.Error(), "no such table")) {
		return 0, nil // no uploader record: a file from before they were kept, or a step's own output
	}
	if err != nil {
		return 0, err
	}
	if asAdmin != 0 || person < 0 {
		return 0, nil
	}
	return person, nil
}

// recordDerivedUpload records, before the bytes of the private file at
// derivedLogical are stored, whose upload (sourceLogical) it is made from. A
// step that runs in a flow's transaction writes through it: another
// connection would wait for the lock that transaction holds.
func recordDerivedUpload(ctx *FlowContext, sourceLogical, derivedLogical string) error {
	if ctx == nil || ctx.App == nil || ctx.App.DB == nil {
		return fmt.Errorf("derived upload database unavailable")
	}
	var db derivedUploadDB = ctx.App.DB
	if ctx.Tx != nil {
		db = ctx.Tx
	}
	if err := ensureDerivedUploadsTable(db); err != nil {
		return err
	}
	person, err := uploadSourcePerson(db, uploadRelPath(sourceLogical))
	if err != nil {
		return err
	}
	// A row is written for a copy with no person too: a later run that makes
	// the same file from somebody's upload must not make it theirs alone.
	_, err = db.Exec(`INSERT INTO `+derivedUploadsTable+` (path, source_user_id) VALUES (?, ?)
		ON CONFLICT(path) DO UPDATE SET source_user_id = CASE WHEN source_user_id = excluded.source_user_id THEN source_user_id ELSE 0 END`,
		uploadRelPath(derivedLogical), person)
	return err
}
