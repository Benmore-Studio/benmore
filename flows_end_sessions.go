//go:build !cli

package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// `run: end_sessions` signs an account out from a flow that suspends, demotes
// or removes it:
//
//	on: { request: { method: POST, path: /api/suspend, role: manager, transaction: true } }
//	  - run: end_sessions
//	    with: { user_id: "${{ params.user_id }}" }
//
// It runs in the flow's transaction, so the access goes exactly when the
// suspension commits; the account's open streams end after that. The flow must
// have a role gate. What the gate admits does not decide whom the caller may
// sign out, because a role can come from a membership of one tenant:
//
//   - nobody ends their own sessions with it, and nobody a global admin's;
//   - a global admin may target every other account;
//   - any other caller, and an admin stepped into a tenant, in an app with
//     tenants, may target only an account that was a member of the caller's
//     tenant before the flow's own writes, so a flow that removes the member
//     first still works and one that adds a stranger does not. An account that
//     also belongs to another tenant loses only its sessions in this one: its
//     API tokens and connector grants act for the other tenant too, and stop
//     acting for this one with the membership;
//   - an app without tenants has no such roles, and its gate decides.
//
// `run: revoke_user_sessions` (app_mcp_command_revoke.go) is the counterpart
// inside an approved connector command, whose target is fixed by the approval.

// flowStepRefusal is a step's refusal the caller can act on. An HTTP flow
// answers it with that status, code and message once its transaction has
// rolled back (answerIfStepRefused), instead of the generic 500.
type flowStepRefusal struct {
	step    string // the step type, for the logged failure
	status  int
	code    string
	subject string // what message says was refused
	reason  string
}

func (e *flowStepRefusal) Error() string { return e.step + " " + e.reason }

// answerIfStepRefused writes a step refusal's answer: one JSON object with
// the code, the reason and the request id the failure is logged under.
func answerIfStepRefused(w http.ResponseWriter, err error, requestID string) bool {
	var refusal *flowStepRefusal
	if !errors.As(err, &refusal) {
		return false
	}
	h := w.Header()
	h.Del("Content-Length")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set(requestIDHeader, requestID)
	httpJSON(w, refusal.status, map[string]any{
		"error":      refusal.code,
		"message":    refusal.subject + " " + refusal.reason,
		"request_id": requestID,
	})
	return true
}

func endSessionsRefused(code, reason string) error {
	return &flowStepRefusal{step: "end_sessions", status: http.StatusForbidden, code: code, subject: "signing the account out", reason: reason}
}

func execStepEndSessions(ctx *FlowContext, step *FlowStep) error {
	actor := ctx.Session
	if ctx.App == nil || ctx.Tx == nil || ctx.Request == nil || ctx.backgroundRun || actor == nil || actor.UserID <= 0 {
		return errors.New("end_sessions runs only in a role-gated `transaction: true` flow a signed-in person calls")
	}
	if !accountManagementSession(actor) || delegatedIdentitySession(ctx.App, actor) {
		return endSessionsRefused("credential_not_allowed", "requires the caller's own full-access sign-in, not a scoped credential or a support session")
	}
	raw := strings.TrimSpace(interpolateCtx(step.EndSessionsUserID, ctx))
	if ctx.hasMissingRefs() {
		return nil // the step dispatcher reports the unresolved reference
	}
	target, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || target <= 0 {
		return &flowStepRefusal{step: "end_sessions", status: http.StatusBadRequest, code: "invalid_user_id", subject: "signing the account out", reason: "needs a user id"}
	}
	if target == actor.UserID {
		return endSessionsRefused("target_not_allowed", "cannot target the caller: sign out instead")
	}
	outOfReach := endSessionsRefused("target_not_allowed", "is not possible for this account")

	// The committed rows, not the ones this flow has just written, say who the
	// target is; the flow holds the write lock, so they cannot change now.
	admin, err := accountHoldsAdmin(ctx.App.DB, target)
	if errors.Is(err, sql.ErrNoRows) {
		return outOfReach
	}
	if err != nil {
		return err
	}
	if promoted, err := accountHoldsAdmin(ctx.Tx, target); err != nil {
		return err
	} else if admin || promoted {
		return outOfReach
	}
	tenant := ""
	if group := ctx.App.groupConfig(); group != nil && (!actor.IsAdmin() || actor.ActingAsGroup != "") {
		own := actor.EffectiveGroupID()
		member, elsewhere, err := accountTenants(ctx.App.DB, group, own, target)
		if err != nil {
			return err
		}
		if !member {
			return outOfReach
		}
		if elsewhere {
			tenant = own
		}
	}

	ended, scope, err := endAccountSessions(ctx.Tx, target, tenant)
	if err != nil {
		return fmt.Errorf("end_sessions: %w", err)
	}
	if err := auditAccountEvent(ctx.Tx, ctx.App, accountAuditSessionsEnded, strconv.FormatInt(target, 10), actor, nil,
		map[string]any{"flow": ctx.flowName, "scope": scope, "sessions": ended}); err != nil {
		return err
	}
	app := ctx.App
	ctx.Writes.onCommit(func() { announceSessionState(app, target) })
	if step.Name != "" {
		ctx.DataMu.Lock()
		ctx.Data[step.Name] = map[string]any{"sessions": ended, "scope": scope}
		ctx.DataMu.Unlock()
	}
	return nil
}

// endAccountSessions ends every way the account can act (tenant ""), or its
// sessions in one tenant, and says which it did and how many sessions went.
func endAccountSessions(tx *sql.Tx, userID int64, tenant string) (ended int64, scope string, err error) {
	if tenant != "" {
		ended, err = endSessions(tx, sessionEndedRevoked, "user_id = ? AND group_id = ?", userID, tenant)
		return ended, "tenant", err
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM _benmore_sessions WHERE user_id = ?", userID).Scan(&ended); err != nil {
		return 0, "", err
	}
	return ended, "account", revokeUserAccessExcept(tx, userID, "")
}

// accountHoldsAdmin reports whether the account is an app-wide admin, by its
// role or a grant. sql.ErrNoRows is an account that does not exist.
func accountHoldsAdmin(q rowQuerier, userID int64) (bool, error) {
	var role sql.NullString
	if err := q.QueryRow("SELECT role FROM main._benmore_users WHERE id = ?", userID).Scan(&role); err != nil {
		return false, err
	}
	if strings.EqualFold(strings.TrimSpace(role.String), "admin") {
		return true, nil
	}
	granted, err := userHasGlobalAdminGrantWithSchema(q, userID, "main")
	if err != nil && isNoSuchTable(err) {
		return false, nil
	}
	return granted, err
}

// validateEndSessionsContract keeps `run: end_sessions` where its rule about
// the caller can hold. The loader applies it too: a file that breaks it is not
// served.
func validateEndSessionsContract(file FlowFileGHA) string {
	fail := func(reason string) string {
		return "flows.yaml: run: end_sessions " + reason + ". It ends another account's sessions: use it on an on.request flow with a `role:` gate and `transaction: true`, as `with: { user_id: \"${{ params.user_id }}\" }`."
	}
	req := file.On.Request
	problem := ""
	var walk func(steps []FlowStepGHA, block string)
	walk = func(steps []FlowStepGHA, block string) {
		for _, s := range steps {
			run := ghaStepRunType(s)
			if run == "end_sessions" && problem == "" {
				userID, _ := s.With["user_id"].(string)
				switch {
				case req == nil:
					problem = fail("is allowed only on an HTTP request trigger")
				case strings.TrimSpace(string(req.Role)) == "":
					problem = fail("needs a `role:` on on.request")
				case !req.Transaction:
					problem = fail("needs `transaction: true`, so that nobody is signed out by a flow that then fails")
				case strings.EqualFold(strings.TrimSpace(req.Mode), "async"):
					problem = fail("cannot run in a `mode: async` flow")
				case strings.EqualFold(strings.TrimSpace(req.Method), http.MethodGet), strings.EqualFold(strings.TrimSpace(req.Method), http.MethodHead):
					problem = fail("changes data, so the route cannot be a GET")
				case block != "":
					problem = fail("cannot run inside `" + block + "`; put it at the top level or in an `if:` block")
				case s.Retry != 0 || len(s.OnError) != 0:
					problem = fail("cannot have retry or on_error: a failure rolls the flow back")
				case strings.TrimSpace(userID) == "":
					problem = fail("needs `user_id`")
				}
			}
			inside := block
			if run == "parallel" || run == "for_each" {
				inside = run
			}
			walk(s.Steps, inside)
			walk(s.Else, inside)
			walk(s.OnError, "on_error")
		}
	}
	for _, job := range file.Jobs {
		walk(job.Steps, "")
	}
	return problem
}
