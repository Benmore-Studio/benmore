//go:build !cli

package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

const sessionResponseProblem = "session_from must be the only respond option and name the immediately preceding api, compute or single-row sql step. End a public synchronous POST flow with these two top-level steps, without webhook verification."

// The same check runs for a write, an offline check and loading from disk.
func validSessionResponses(on *FlowTriggerGHA, steps []FlowStepGHA, top bool) bool {
	for i := range steps {
		s := &steps[i]
		if _, set := s.With["session_from"]; set && ghaStepRunType(*s) == "respond" {
			req := on.Request
			if !top || req == nil || !strings.EqualFold(req.Method, "POST") || req.Verify != nil || flowRunsInBackground(*on) || flowRequestSignedIn(req) || sessionResponseSource(steps, i) == "" {
				return false
			}
		}
		if !validSessionResponses(on, s.Steps, false) || !validSessionResponses(on, s.Else, false) || !validSessionResponses(on, s.OnError, false) {
			return false
		}
	}
	return true
}

// Only a step that has run unconditionally can supply the credential. Never
// interpolate a template or fall back to a similarly named request field.
func sessionResponseSource(steps []FlowStepGHA, i int) string {
	s := steps[i]
	id, _ := s.With["session_from"].(string)
	if len(s.With) != 1 || i == 0 || i != len(steps)-1 || id == "" || s.If != "" || len(s.OnError) != 0 {
		return ""
	}
	prev := steps[i-1]
	if prev.ID != id || prev.If != "" || !prev.ContinueOnError.IsZero() || (prev.Run != "api" && prev.Run != "compute" && prev.Run != "sql") {
		return ""
	}
	return flowStepOutputKey(id)
}

func checkSessionResponseRequest(app *App, flow *Flow, r *http.Request, actor *Session) error {
	for i := range flow.Steps {
		step := &flow.Steps[i]
		if step.Respond == nil || step.Respond.sessionFrom == nil {
			continue
		}
		if *step.Respond.sessionFrom == "" || actor != nil || app.DevMode || dashboardUsesRouterIdentity(app) || r.Method != http.MethodPost {
			return errors.New(sessionResponseProblem)
		}
		if !sessionResponseBrowser(r) {
			return errors.New("Sign-in requires a same-origin POST with X-CSRF-Token")
		}
	}
	return nil
}

func sessionResponseBrowser(r *http.Request) bool {
	if r == nil || r.Method != http.MethodPost || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Origin")) != 1 || len(r.Header.Values("Sec-Fetch-Site")) > 1 ||
		len(r.Header.Values("X-CSRF-Token")) != 1 {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	return strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) && validateCSRFToken(r, r.Header.Get("X-CSRF-Token"))
}

func respondSessionCookie(ctx *FlowContext, source string) error {
	if source == "" || !ctx.liveResponse || ctx.verifiedRequest || ctx.Session != nil || ctx.App.DevMode || dashboardUsesRouterIdentity(ctx.App) || !sessionResponseBrowser(ctx.Request) {
		return errors.New(sessionResponseProblem)
	}
	out, _ := ctx.Data[source].(map[string]any)
	if rows, ok := ctx.Data[source].([]map[string]any); ok && len(rows) == 1 {
		out = rows[0]
	}
	token, _ := out["token"].(string)
	if status, ok := out["status"].(int); ok && (status < 200 || status >= 300) {
		token = ""
	}
	ctx.Writer.Header().Set("Cache-Control", "private, no-store")
	ctx.Stopped = true
	var err error
	if ctx.Tx != nil {
		// Only the live HTTP transaction owns this buffer. Failed commits discard it.
		if _, ok := ctx.Writer.(*flowResponseBuffer); !ok {
			return errors.New(sessionResponseProblem)
		}
		err = rotateFlowSessionTx(ctx.Writer, ctx.App, ctx.Tx, token)
	} else {
		err = rotateFlowSession(ctx.Writer, ctx.App, token)
	}
	if err != nil {
		if ctx.Tx != nil {
			ctx.respondFailure = errors.New("sign-in refused")
			ctx.respondFailureStep = source
		}
		if errors.Is(err, sql.ErrNoRows) {
			httpJSON(ctx.Writer, http.StatusUnauthorized, map[string]string{"error": "Sign-in expired or refused"})
		} else {
			httpJSON(ctx.Writer, http.StatusServiceUnavailable, map[string]string{"error": "Sign-in unavailable"})
		}
		return nil
	}
	invalidateRequestSession(ctx.Request)
	httpJSON(ctx.Writer, http.StatusOK, map[string]bool{"ok": true})
	return nil
}

// A rotation, never a new sign-in. Fresh -> consumed by exactly one UPDATE
// or refused after expiry/revocation. Preserve the original expiry, grants,
// sign-in provenance and idle clock. A lost response requires a new sign-in.
func rotateFlowSession(w http.ResponseWriter, app *App, token string) error {
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	buf := newFlowResponseBuffer()
	if err = rotateFlowSessionTx(buf, app, tx, token); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	for _, cookie := range buf.Header().Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", cookie)
	}
	return nil
}

func rotateFlowSessionTx(w http.ResponseWriter, app *App, tx *sql.Tx, token string) error {
	if len(token) != 64 {
		return sql.ErrNoRows
	}
	if _, err := hex.DecodeString(token); err != nil {
		return sql.ErrNoRows
	}
	s, err := loadStoredSessionChecked(tx, true, sessionStorageKey(token))
	if err != nil {
		return err
	}
	if s == nil || s.UserID <= 0 || s.CredentialScopes != "" || s.ActingAsGroup != "" || requireVerifiedEmail(app) && !s.Verified {
		return sql.ErrNoRows
	}
	if verdict, _ := sessionIdleVerdict(app, tx, s, time.Now().Unix()); verdict != idleActive && verdict != idleNotSubject {
		return sql.ErrNoRows
	}
	need, err := needsMFAEnrollmentWith(app, tx, s.UserID)
	if err != nil {
		return err
	}
	if need {
		return sql.ErrNoRows
	}
	var buf [32]byte
	if _, err = rand.Read(buf[:]); err != nil {
		return err
	}
	next := hex.EncodeToString(buf[:])
	var seconds int64
	err = tx.QueryRow(`UPDATE main._benmore_sessions SET id=?
        WHERE id=? AND is_impersonation=0 AND (login_at<>? OR ?)
        AND unixepoch(created_at) > unixepoch()-60 AND unixepoch(created_at)<=unixepoch()
        AND unixepoch(expires_at)>unixepoch()
        RETURNING unixepoch(expires_at)-unixepoch()`, sessionStorageKey(next), s.ID, loginAtTokenExchange, !authFeatureDisabled(app, "api_tokens")).Scan(&seconds)
	if err != nil {
		return err
	}
	if seconds <= 0 || seconds > int64((1<<63-1)/time.Second) {
		return sql.ErrNoRows
	}
	replaceSessionCookie(w, app, next, time.Duration(seconds)*time.Second)
	return nil
}
