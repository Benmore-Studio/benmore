package main

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// approval_decide.go - the one transition of an approval: pending to approved
// or rejected.

// approvalDecision is one caller's answer to approval id.
type approvalDecision struct {
	id, status, note string
	by               *Session
	// allowed is the predicate over _benmore_approvals rows "this caller may
	// decide it" (approvalApproverSQL, or "1" for an admin), with its arguments.
	allowed string
	args    []any
	// The requester and the request's title, for the requester's notification.
	requestedBy int64
	title       string
}

// store decides the approval, records who decided it and tells its requester,
// in one transaction. d.allowed is part of the write, so a record that changed
// tenant after the caller was checked is not decided. decided is false when
// the row was no longer pending or no longer the caller's; nothing is stored
// then. An error stores nothing either: the request stays pending and the same
// decision can be sent again.
func (d approvalDecision) store(ctx context.Context, app *App) (decided bool, err error) {
	// The decision is the tenant's: a requester who has left it is not told.
	// Read before the transaction, which holds the write lock.
	notify := approvalNotifiesRequester(app, d.id)
	tx, err := app.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE _benmore_approvals SET status=?, note=?, decided_at=?, decided_by=?, decided_email=? WHERE id=? AND status='pending' AND "+d.allowed,
		append([]any{d.status, d.note, time.Now().UTC().Format(time.RFC3339), d.by.UserID, d.by.Email, d.id}, d.args...)...)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	var notice *approvalNotice
	noticeTitle := "Approval " + d.status
	if notify {
		level := map[string]string{approvalStatusApproved: "success", approvalStatusRejected: "warning"}[d.status]
		noticeID, kind, err := insertNotification(ctx, tx, d.requestedBy, 0, noticeTitle, approvalNotificationText(d.title), level, "")
		switch {
		case err == nil:
			notice = &approvalNotice{id: noticeID, userID: d.requestedBy, kind: kind}
		case !errors.Is(err, errNotificationRecipientMissing): // the account has been removed since
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if notice != nil {
		announceNotification(app.DB, notice.id, notice.userID, notice.kind, noticeTitle)
	}
	return true, nil
}

// stored reads what the approval holds after a decision that stored nothing,
// and whether it is still the caller's.
// sql.ErrNoRows when an account purge has deleted it.
func (d approvalDecision) stored(ctx context.Context, db *sql.DB) (status, note string, mine bool, err error) {
	err = db.QueryRowContext(ctx, "SELECT status, COALESCE(note, ''), COALESCE("+d.allowed+", 0) FROM _benmore_approvals WHERE id = ?", append(append([]any{}, d.args...), d.id)...).
		Scan(&status, &note, &mine)
	return status, note, mine, err
}
