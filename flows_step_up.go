//go:build !cli

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// What a flow can ask of its caller beyond being signed in:
//
//	on:
//	  request:
//	    auth: required
//	    recent_sign_in: 10m      # signed in, in this browser, that recently
//	    confirm_password: true   # and typed the password (or a factor code)
//
// Both are for the person in front of the browser. An API token, a session
// sent as a Bearer header, a scoped or act-as session and one somebody else
// drives (support, developer tooling) never pass, whatever they send, and are
// refused before a password is compared, so none of them can test guesses.
//
// The password and the code are taken out of the request before the flow binds
// anything from it (takeFlowProof): no step, log line, job or error report of
// the flow can hold them.

const (
	flowRecentSignInMin = time.Minute
	flowRecentSignInMax = 24 * time.Hour
)

// flowRecentSignIn reads on.request.recent_sign_in: how old the sign-in may
// be. "" is no such rule.
func flowRecentSignIn(value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || d < flowRecentSignInMin || d > flowRecentSignInMax {
		return 0, fmt.Errorf("on.request.recent_sign_in %q must be a duration from 1m to 24h, such as `recent_sign_in: 10m`", value)
	}
	return d, nil
}

// asksStepUp reports whether the flow asks its caller to prove again who they
// are. Such a flow runs for a live browser request only: never from the queue,
// a schedule or a connector.
func (f *Flow) asksStepUp() bool {
	return f != nil && (f.RecentSignIn > 0 || f.ConfirmPassword)
}

var errFlowStepUpUnattended = errors.New("a flow with recent_sign_in: or confirm_password: runs only for the person in the browser")

// flowProof is what the request sent to confirm the account.
type flowProof struct{ password, code string }

// flowProofFields are the request fields a confirm_password flow takes.
var flowProofFields = []string{"current_password", "totp_code"}

func (p *flowProof) set(field, value string) {
	if field == "current_password" {
		p.password = value
	} else {
		p.code = strings.TrimSpace(value)
	}
}

// errFlowProofInQuery refuses a password in the address, which browsers,
// proxies and logs keep.
var errFlowProofInQuery = errors.New("send current_password or totp_code in the request body, not in the address")

// takeFlowProof removes the proof fields from the body of a confirm_password
// request and returns them. A body it cannot read is left as it is: the
// ordinary reading refuses it, or the missing proof does.
func takeFlowProof(app *App, r *http.Request) (flowProof, error) {
	var proof flowProof
	query := r.URL.Query()
	for _, field := range flowProofFields {
		if query.Has(field) {
			return proof, errFlowProofInQuery
		}
	}
	if r.Body == nil {
		return proof, nil
	}
	if urlEncodedFormRequest(r) {
		if err := parseFormBody(r); err != nil {
			return proof, err
		}
		for _, field := range flowProofFields {
			proof.set(field, r.PostForm.Get(field))
			r.PostForm.Del(field)
			r.Form.Del(field)
		}
		return proof, nil
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return proof, nil
	}
	limit := flowJSONBodyLimit(app.Dir)
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return proof, err
	}
	rest := r.Body
	put := func(body []byte) {
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), rest), rest}
	}
	var fields map[string]json.RawMessage
	if int64(len(raw)) > limit || json.Unmarshal(raw, &fields) != nil {
		put(raw)
		return proof, nil
	}
	for _, field := range flowProofFields {
		var value string
		if json.Unmarshal(fields[field], &value) == nil {
			proof.set(field, value)
		}
		delete(fields, field)
	}
	kept, err := json.Marshal(fields)
	if err != nil {
		return proof, err
	}
	put(kept)
	r.ContentLength = int64(len(kept))
	return proof, nil
}

// flowStepUpPassed applies the flow's step-up rules to a caller who passed its
// auth and role gates and whose inputs are valid. It writes the refusal and
// returns false.
func flowStepUpPassed(w http.ResponseWriter, r *http.Request, app *App, flow *Flow, session *Session, proof flowProof) bool {
	if !flow.asksStepUp() {
		return true
	}
	refuse := func(status int, body map[string]any) bool {
		w.Header().Set("Cache-Control", "private, no-store")
		httpJSON(w, status, withRefusalDocs(body, fmt.Sprint(body["code"])))
		return false
	}
	within := flow.RecentSignIn
	if within == 0 {
		within = -1 // whenever it was, but the person's own sign-in here
	}
	if !directSignInWithin(app, r, session, within) {
		return refuse(http.StatusForbidden, map[string]any{
			"error": "sign in again to do this", "code": "recent_sign_in_required", "sign_in": app.Paths.Login,
		})
	}
	if !flow.ConfirmPassword {
		return true
	}
	if proof == (flowProof{}) {
		return refuse(http.StatusForbidden, map[string]any{
			"error": "confirm it's you: send current_password or totp_code", "code": "confirm_password_required",
		})
	}
	switch outcome, err := proveAccount(app, session.UserID, proof.password, proof.code); outcome {
	case accountProven:
		return true
	case accountProofLocked:
		return refuse(http.StatusTooManyRequests, map[string]any{
			"error": "too many attempts, try again in 15 minutes", "code": "confirm_password_locked",
		})
	default:
		if err != nil {
			serverErrorJSON(w, r, app, "flow "+flow.Name+" confirmation", err, mfaUncheckedText)
			return false
		}
		return refuse(http.StatusForbidden, map[string]any{
			"error": "the password or code is not right", "code": "confirm_password_refused",
		})
	}
}

// accountProof is the outcome of checking a password or a factor code of a
// signed-in account.
type accountProof int

const (
	accountNotProven accountProof = iota
	accountProven
	accountProofLocked
)

// proveAccount checks the current password when one is sent, else the code of
// the account's enrolled second factor, each under its per-account lockout.
// The caller has established that the session is the account's own direct
// sign-in. An error means the code could not be checked.
func proveAccount(app *App, userID int64, password, code string) (accountProof, error) {
	if password != "" {
		switch ok, locked := currentPasswordMatches(app, userID, password); {
		case locked:
			return accountProofLocked, nil
		case ok:
			return accountProven, nil
		}
		return accountNotProven, nil
	}
	key := mfaLockKey(userID)
	defer lockAttempt(key)()
	if isAccountLocked(app.DB, key) {
		return accountProofLocked, nil
	}
	ok, err := ValidateMFACode(app.DB, userID, code)
	recordLoginAttempt(app.DB, key, ok)
	if ok {
		return accountProven, nil
	}
	return accountNotProven, err
}

// flowStepUpProblems lists what a step-up rule of on.request cannot mean:
// refused when the file is written.
func flowStepUpProblems(req *FlowRequestTrigger) []string {
	recent, err := flowRecentSignIn(req.RecentSignIn)
	confirm, confirmErr := flowRequestSwitch("confirm_password", req.ConfirmPassword)
	var problems []string
	for _, err := range []error{err, confirmErr} {
		if err != nil {
			problems = append(problems, "flows.yaml: "+err.Error())
		}
	}
	if recent == 0 && !confirm {
		return problems
	}
	key := "recent_sign_in"
	if confirm {
		key = "confirm_password"
	}
	refuse := func(why string) {
		problems = append(problems, "flows.yaml: on.request."+key+" "+why)
	}
	if normalizeFlowAuth(req.Auth, "", nil) != "required" && strings.TrimSpace(string(req.Role)) == "" {
		refuse("needs `auth: required` or a `role:`: it asks something of the signed-in caller.")
	}
	if strings.EqualFold(strings.TrimSpace(req.Mode), "async") {
		refuse("does not go with `mode: async`: the check is about the person in the browser. Check in a synchronous flow and queue the work from it with `run: enqueue`.")
	}
	if req.Verify != nil {
		refuse("does not go with `verify:`: a signed webhook has no person to ask.")
	}
	if !confirm {
		return problems
	}
	switch strings.ToUpper(strings.TrimSpace(req.Method)) {
	case "", http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		refuse("needs method POST, PUT or PATCH: the password is read from the request body.")
	}
	for _, field := range flowProofFields {
		if _, declared := req.Inputs[field]; declared {
			refuse(fmt.Sprintf("takes `%s` out of the request before the flow runs, so it cannot be a declared input. Remove it from `inputs:`.", field))
		}
	}
	return problems
}
