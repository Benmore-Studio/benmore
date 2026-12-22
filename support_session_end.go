//go:build !cli

package main

import (
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"
)

// sessionEndReason is why a session row was deleted, as the audit row of a
// support session that ended with it says.
type sessionEndReason string

const (
	sessionEndedByAdmin          sessionEndReason = "ended"
	sessionEndedSignOut          sessionEndReason = "signed_out"
	sessionEndedRevoked          sessionEndReason = "revoked"
	sessionEndedExpired          sessionEndReason = "expired"
	sessionEndedIdle             sessionEndReason = "idle"
	sessionEndedCredentials      sessionEndReason = "credentials_revoked"
	sessionEndedAccountDeleted   sessionEndReason = "account_deleted"
	sessionEndedAdminAccessEnded sessionEndReason = "admin_access_ended"
)

// endSessions deletes the sessions where selects and returns how many. It is
// the only way a session row is deleted from an app's database
// (TestSessionRowsAreDeletedThroughEndSessions): a support session among
// them, or started from one of them, is recorded as ended and goes too.
func endSessions(tx mutationTx, reason sessionEndReason, where string, args ...any) (int64, error) {
	recorded, err := recordSupportSessionEnds(tx, reason, where, args...)
	if err != nil {
		return 0, err
	}
	// Those selected through their starting session no longer resolve
	// (supportSessionStarterLive); left behind they would be recorded twice.
	for _, id := range recorded.startedFrom {
		if _, err := tx.Exec("DELETE FROM _benmore_sessions WHERE id = ?", id); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec("DELETE FROM _benmore_sessions WHERE "+where, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// endSessionsNow is endSessions in a transaction of its own.
func endSessionsNow(db *sql.DB, reason sessionEndReason, where string, args ...any) (int64, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := endSessions(tx, reason, where, args...)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// recordedSupportEnds names the recorded sessions that where did not select
// itself, only the session they were started from.
type recordedSupportEnds struct{ startedFrom []string }

// recordSupportSessionEnds writes one impersonate_end row, by the admin and
// about the account they were in, for each support session that ends when the
// sessions where selects are deleted. A caller other than endSessions must
// delete those rows in the same transaction. A session platform tooling
// minted names no admin and has its own record (data_delegated_session_end).
func recordSupportSessionEnds(tx mutationTx, reason sessionEndReason, where string, args ...any) (recordedSupportEnds, error) {
	var out recordedSupportEnds
	selected := "SELECT id FROM _benmore_sessions WHERE " + where
	// ended_at is when the session stopped working: a row the cleanup finds
	// later ended when it, or the session it was started from, expired.
	rows, err := tx.Query(`SELECT s.id, s.id IN (`+selected+`), s.user_id, COALESCE(s.email, ''), s.impersonator_user_id, COALESCE(s.impersonator_email, ''),
			COALESCE(datetime(s.created_at), ''),
			min(datetime('now'), COALESCE(datetime(s.expires_at), datetime('now')), COALESCE(datetime(o.expires_at), datetime('now')))
		FROM _benmore_sessions s LEFT JOIN _benmore_sessions o ON o.id = s.started_by_session_id
		WHERE s.is_impersonation = 1 AND s.impersonator_user_id > 0
		  AND (s.id IN (`+selected+`) OR s.started_by_session_id IN (`+selected+`))`, append(append(append([]any{}, args...), args...), args...)...)
	if err != nil {
		// A table from before these columns holds no support session.
		if strings.Contains(err.Error(), "no such column") {
			return out, nil
		}
		return out, err
	}
	type ended struct {
		userID             int64
		email              string
		admin              Session
		startedAt, endedAt string
	}
	var found []ended
	for rows.Next() {
		var id string
		var direct bool
		var e ended
		if err := rows.Scan(&id, &direct, &e.userID, &e.email, &e.admin.UserID, &e.admin.Email, &e.startedAt, &e.endedAt); err != nil {
			rows.Close()
			return out, err
		}
		if !direct {
			out.startedFrom = append(out.startedFrom, id)
		}
		found = append(found, e)
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(found) == 0 {
		return out, nil
	}
	// Without the table no start was recorded either.
	if ok, err := sessionTableExists(tx, "_benmore_audit_log"); err != nil || !ok {
		return out, err
	}
	for _, e := range found {
		if err := auditAccountEvent(tx, nil, accountAuditImpersonateEnd, strconv.FormatInt(e.userID, 10), &e.admin, nil, map[string]any{
			"impersonated_by": e.admin.Email, "target_user": e.email, "reason": string(reason), "started_at": e.startedAt, "ended_at": e.endedAt,
		}); err != nil {
			return out, err
		}
	}
	return out, nil
}

// sweepSessions deletes expired sessions and the support sessions that can no
// longer act: their admin lost admin access, or the session they were started
// from is gone. Neither would resolve again, so the record of the visit
// should not wait out its hour.
func sweepSessions(db *sql.DB) error {
	if _, err := endSessionsNow(db, sessionEndedExpired, "datetime(expires_at) < datetime('now')"); err != nil {
		return fmt.Errorf("expired sessions: %w", err)
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	support, err := queryRowsWith(tx, "SELECT id, impersonator_user_id FROM _benmore_sessions WHERE is_impersonation = 1 AND impersonator_user_id > 0")
	if err != nil {
		return err
	}
	for _, s := range support {
		id := fmt.Sprint(s["id"])
		admin, err := impersonatorStillAdmin(tx, toInt64(s["impersonator_user_id"]), true)
		if err != nil {
			return err
		}
		starter, err := supportSessionStarterLive(tx, id, true)
		if err != nil {
			return err
		}
		reason := sessionEndedAdminAccessEnded
		if admin {
			reason = sessionEndedRevoked
		}
		if !admin || !starter {
			if _, err := endSessions(tx, reason, "id = ?", id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// logSessionSweep reports a cleanup that could not run: nothing it would have
// deleted authenticates, and the next one tries again.
func logSessionSweep(err error) {
	if err != nil {
		log.Printf("sessions: cleanup failed, retried at the next one: %v", err)
	}
}
