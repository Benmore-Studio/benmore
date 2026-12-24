//go:build !cli

package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// Only a declaration opts an app into passwordless entry. The route, never
// the client, chooses its purpose. Send -> pending -> consumed or expired.
// A failed transaction keeps the proof pending. The cookie never leaves the
// transaction buffer until the account, consent, challenge and audit commit.
type flowCodePurpose string

const (
	codeLogin           flowCodePurpose = "login"
	codeSignup          flowCodePurpose = "signup"
	codeReauth          flowCodePurpose = "reauth"
	codeResponseProblem                 = "sign_in_code must be login, signup or reauth as the only option on the final respond step. Use one synchronous POST job with strict_json and transaction true. Only reauth takes auth: required. Only signup can precede it with unconditional sql steps."
)

func plainCodeStep(s FlowStepGHA) bool {
	return s.If == "" && s.When == "" && s.ForEach == "" && s.Retry == 0 &&
		len(s.OnError) == 0 && len(s.Steps) == 0 && len(s.Else) == 0
}

func validCodeResponses(file *FlowFileGHA, steps []FlowStepGHA, top bool) bool {
	for i, s := range steps {
		raw, declared := s.With["sign_in_code"]
		if !declared {
			if !validCodeResponses(file, s.Steps, false) || !validCodeResponses(file, s.Else, false) || !validCodeResponses(file, s.OnError, false) {
				return false
			}
			continue
		}
		req := file.On.Request
		if !top || req == nil || len(file.Jobs) != 1 || file.Idempotent ||
			file.On.Event != nil || file.On.Schedule != nil || flowRunsInBackground(file.On) {
			return false
		}
		if !strings.EqualFold(req.Method, "POST") || !req.Transaction ||
			req.Verify != nil || req.Secret != "" || len(req.Permissions) != 0 || req.Role != "" {
			return false
		}
		if strict, err := flowStrictJSONFlag(req.StrictJSON); err != nil || !strict {
			return false
		}
		if s.Run != "respond" || i != len(steps)-1 || len(s.With) != 1 || !plainCodeStep(s) {
			return false
		}
		mode, _ := raw.(string)
		switch flowCodePurpose(mode) {
		case codeLogin:
			return i == 0 && !flowRequestSignedIn(req)
		case codeReauth:
			return i == 0 && req.Auth == "required"
		case codeSignup:
			for _, prior := range steps[:i] {
				if prior.Run != "sql" || !plainCodeStep(prior) {
					return false
				}
			}
			return !flowRequestSignedIn(req)
		default:
			return false
		}
	}
	return true
}

func flowCodeResponse(steps []FlowStep) flowCodePurpose {
	if n := len(steps); n > 0 && steps[n-1].Respond != nil {
		return steps[n-1].Respond.signInCode
	}
	return ""
}

type flowCodeRequest struct {
	purpose                                     flowCodePurpose
	identifier, challenge, code, mfa, sessionID string
}

func (p flowCodeRequest) lockKey() string { return "otp:" + p.identifier }

func (p flowCodeRequest) proof(app *App, route string) string {
	// Each variable field uses an unambiguous encoding. The challenge
	// identifier is public. A database copy cannot test guesses of the code.
	return tempCookiePurposeMAC(app, "flow-code-"+string(p.purpose), stepField(route)+"|"+stepField(p.identifier)+"|"+stepField(p.challenge)+"|"+stepField(p.code)+"|"+stepField(p.sessionID))
}

func (p flowCodeRequest) account(q rowQuerier, app *App) (int64, string, error) {
	var id int64
	var email string
	query := `SELECT count(*),coalesce(min(id),0),coalesce(min(email),'') FROM main._benmore_users WHERE email=? COLLATE NOCASE`
	if authIdentifier(app) == "phone" {
		query = `SELECT count(*),coalesce(min(id),0),coalesce(min(email),'') FROM main._benmore_users WHERE phone=?`
	}
	var count int
	if err := q.QueryRow(query, p.identifier).Scan(&count, &id, &email); err != nil {
		return 0, "", err
	}
	if count > 1 || count == 1 && id <= 0 {
		return 0, "", sql.ErrNoRows
	}
	return id, email, nil
}

func (p flowCodeRequest) send(app *App, route string) (flowCodeRequest, error) {
	p.challenge = generateToken(32)
	p.code = generateOTP()
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	id, email, err := p.account(tx, app)
	if err != nil {
		return p, err
	}
	if (id == 0) != (p.purpose == codeSignup) {
		return p, sql.ErrNoRows
	}
	binding := ""
	if id != 0 {
		_, _, binding, err = mfaSetupAccountState(app, tx, id, email)
		if err != nil {
			return p, sql.ErrNoRows
		}
		if p.purpose == codeReauth && !p.currentSession(tx, app, id) {
			return p, sql.ErrNoRows
		}
	}
	purpose := "flow-" + string(p.purpose)
	// Keep one live proof per destination and purpose. Invalidating the
	// previous code and storing its replacement share the writer lock.
	if _, err = tx.Exec(`DELETE FROM main._benmore_signin_challenges WHERE expires_at<=unixepoch() OR (purpose=? AND email=?)`, purpose, p.identifier); err != nil {
		return p, err
	}
	_, err = tx.Exec(`INSERT INTO main._benmore_signin_challenges(token_hash,user_id,purpose,email,otp_key,credential_binding,expires_at) VALUES(?,?,?,?,?,?,unixepoch()+600)`, sessionStorageKey(p.challenge), id, purpose, p.identifier, p.proof(app, route), binding)
	if err != nil {
		return p, err
	}
	return p, tx.Commit()
}

func (p flowCodeRequest) currentSession(tx *sql.Tx, app *App, id int64) bool {
	s, err := loadStoredSessionChecked(tx, true, p.sessionID)
	if err != nil || s == nil || s.UserID != id || !directLoginSessionWith(tx, s, true) {
		return false
	}
	verdict, _ := sessionIdleVerdict(app, tx, s, time.Now().Unix())
	return verdict == idleActive || verdict == idleNotSubject
}

// signInCodesServed reports whether app's sign_in_code flows answer at all.
func signInCodesServed(app *App) bool {
	return !app.DevMode && !dashboardUsesRouterIdentity(app) && !oauthOnly(app) && !otpLoginEnabled(app) && serverSecret != ""
}

func prepareFlowCode(ctx *FlowContext, flow *Flow, body map[string]any, w http.ResponseWriter) (flowCodeRequest, bool) {
	app, r := ctx.App, ctx.Request
	p := flowCodeRequest{purpose: flowCodeResponse(flow.Steps)}
	w.Header().Set("Cache-Control", "private, no-store")
	refuse := func(status int) (flowCodeRequest, bool) {
		httpJSON(w, status, map[string]string{"error": "Sign-in unavailable or refused"})
		return p, false
	}
	if !ctx.liveResponse || !flow.Transaction || flow.Async || ctx.verifiedRequest ||
		!flow.Trigger.StrictJSON || !sessionResponseBrowser(r) || r.URL.RawQuery != "" {
		return refuse(403)
	}
	if !signInCodesServed(app) {
		return refuse(403)
	}
	if p.purpose == codeSignup && authFeatureDisabled(app, "signup") {
		return refuse(403)
	}
	if p.purpose == codeReauth {
		s := ctx.Session
		cookie, err := requestSessionCookie(r)
		if err != nil || s == nil || !directLoginSession(app, s) || !SecureCompare(sessionStorageKey(cookie.Value), s.ID) {
			return refuse(403)
		}
		p.sessionID = s.ID
	} else if getSession(app, r) != nil {
		return refuse(403)
	}
	p.identifier, _ = body["identifier"].(string)
	if authIdentifier(app) == "phone" {
		if !strings.HasPrefix(p.identifier, "+") || !smsValidE164(p.identifier) {
			return refuse(400)
		}
	} else {
		p.identifier = normalizeEmail(p.identifier)
		if !validAuthEmail(p.identifier) {
			return refuse(400)
		}
		if ok, _ := emailAllowedForApp(app, p.identifier); !ok {
			return refuse(403)
		}
	}
	locked, err := accountLockedWith(app.DB, p.lockKey())
	if err != nil {
		return refuse(503)
	}
	if authIsIPLocked(app.DB, clientIP(r)) || locked {
		return refuse(429)
	}
	switch body["action"] {
	case "send":
		rate, window := signupIPLimit(app)
		if ok, _, _ := signupIPLimiterFor(rate, window).Check(appLimiterKey(app, "signup-ip", clientRateBucket(clientIP(r)))); !ok {
			return refuse(429)
		}
		if ok, _, _ := signupMailboxLimiter.Check(appLimiterKey(app, "signup-mb", mailboxRateKey(p.identifier))); !ok {
			return refuse(429)
		}
		sent, err := p.send(app, flow.Trigger.Path)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return refuse(503)
		}
		// A mismatch gets the same opaque answer. The code never enters the
		// flow context, template bindings, response or logs.
		if err == nil {
			if authIdentifier(app) == "phone" {
				err = SendSMS(app.Dir, p.identifier, "Your sign-in code is "+sent.code+". It expires in 10 minutes.")
			} else {
				subject, html := renderAuthOTPEmail(app, r, p.identifier, sent.code, "Your sign-in code", "Enter the code to confirm your identity. It expires in 10 minutes.", "If you did not request this code, ignore this message.")
				err = sendAccountMail(app, p.identifier, subject, html, accountEmailProven(app, p.identifier))
			}
			if err != nil {
				// Retire only this send, never a concurrent replacement.
				_, _ = app.DB.Exec("DELETE FROM main._benmore_signin_challenges WHERE token_hash=?", sessionStorageKey(sent.challenge))
				return refuse(503)
			}
		}
		httpJSON(w, 202, map[string]string{"challenge": sent.challenge})
		return p, false
	case "verify":
		p.challenge, _ = body["challenge"].(string)
		p.code, _ = body["code"].(string)
		p.mfa, _ = body["mfa_code"].(string)
		if len(p.challenge) != 64 || len(p.code) != 6 || len(p.mfa) > 128 {
			return refuse(400)
		}
		return p, true
	default:
		return refuse(400)
	}
}

// Caller holds the writer. Look up the destination again and compare its
// credential generation before consuming a single-use proof.
func (p flowCodeRequest) verify(ctx *FlowContext, route string) (int64, string, error) {
	app, tx := ctx.App, ctx.Tx
	var savedID int64
	var mac, binding string
	hash := sessionStorageKey(p.challenge)
	err := tx.QueryRow(`SELECT user_id,otp_key,credential_binding FROM main._benmore_signin_challenges WHERE token_hash=? AND purpose=? AND email=? AND expires_at>unixepoch()`, hash, "flow-"+string(p.purpose), p.identifier).Scan(&savedID, &mac, &binding)
	if err != nil {
		return 0, "", err
	}
	if !SecureCompare(mac, p.proof(app, route)) {
		return 0, "", errFlowCodeGuess
	}
	id, email, err := p.account(tx, app)
	if err != nil {
		return 0, "", err
	}
	if savedID != id || (id == 0) != (p.purpose == codeSignup) {
		return 0, "", sql.ErrNoRows
	}
	if id != 0 {
		_, _, current, err := mfaSetupAccountState(app, tx, id, email)
		if err != nil || !SecureCompare(binding, current) || (p.purpose == codeReauth && !p.currentSession(tx, app, id)) {
			return 0, "", sql.ErrNoRows
		}
	}
	if err = consumeSignInChallenge(tx, signInChallenge{Hash: hash}); err != nil {
		return 0, "", err
	}
	if p.purpose == codeSignup {
		// Only the proven address is given authority. A phone proof does not
		// verify an email. Profile and consent writes use the resulting ID.
		username := "user_" + generateToken(12)
		if authIdentifier(app) == "phone" {
			err = tx.QueryRow(`INSERT INTO main._benmore_users(username,phone) VALUES(?,?) RETURNING id`, username, p.identifier).Scan(&id)
		} else {
			email = p.identifier
			err = tx.QueryRow(`INSERT INTO main._benmore_users(username,email,verified) VALUES(?,?,1) RETURNING id`, username, email).Scan(&id)
		}
		if err != nil {
			return 0, "", err
		}
	}
	return id, email, nil
}

var errFlowCodeGuess = errors.New("invalid sign-in code")
var errFlowMFAGuess = fmt.Errorf("second factor: %w", errFlowCodeGuess)

func (p flowCodeRequest) finish(ctx *FlowContext, id int64, email string) error {
	tx, app := ctx.Tx, ctx.App
	current, foundEmail, err := p.account(tx, app)
	if err != nil {
		return err
	}
	if current != id || foundEmail != email {
		return sql.ErrNoRows
	}
	if allowed, _ := emailAllowedForApp(app, email); !allowed {
		return sql.ErrNoRows
	}
	var verified, pending int
	var secret string
	if err = tx.QueryRow(`SELECT coalesce(verified,0),coalesce(password_change_required,0),coalesce(totp_secret,'') FROM main._benmore_users WHERE id=? AND `+accountActiveSQL(""), id).Scan(&verified, &pending, &secret); err != nil {
		return err
	}
	if pending != 0 || (verified != 1 && (authIdentifier(app) != "phone" || requireVerifiedEmail(app))) {
		return sql.ErrNoRows
	}
	need, err := needsMFAEnrollmentWith(app, tx, id)
	if err != nil {
		return err
	}
	if need {
		return sql.ErrNoRows
	}
	if secret != "" && !strings.HasPrefix(secret, totpPendingPrefix) {
		locked, err := accountLockedWith(tx, mfaLockKey(id))
		if err != nil {
			return err
		}
		if locked {
			return sql.ErrNoRows
		}
		if p.mfa == "" {
			return errFlowMFAGuess
		}
		if ok, err := validateMFACodeWith(tx, id, p.mfa); !ok {
			if err != nil {
				log.Printf("auth: the second factor of user %d could not be checked: %v", id, err)
			}
			return errFlowMFAGuess
		}
	}
	duration := app.SessionDuration
	if duration <= 0 {
		duration = defaultSessionDuration
	}
	var token string
	if p.purpose == codeReauth {
		token = generateToken(32)
		var seconds int64
		err = tx.QueryRow(`UPDATE main._benmore_sessions SET id=?,login_at=unixepoch() WHERE id=? AND user_id=? AND login_at<>? AND unixepoch(expires_at)>unixepoch() RETURNING unixepoch(expires_at)-unixepoch()`, sessionStorageKey(token), p.sessionID, id, loginAtTokenExchange).Scan(&seconds)
		if err != nil {
			return err
		}
		if seconds <= 0 || seconds > int64((1<<63-1)/time.Second) {
			return sql.ErrNoRows
		}
		duration = time.Duration(seconds) * time.Second
	} else {
		group, err := resolveGroupIDChecked(tx, app.Group, id, email)
		if err != nil {
			return err
		}
		token, err = createSignInSessionTx(tx, id, email, group, duration)
		if err != nil {
			return err
		}
	}
	if err = auditSignIn(tx, app, "code_"+string(p.purpose), id, email); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE main._benmore_users SET last_login_at=CURRENT_TIMESTAMP WHERE id=?", id); err != nil {
		return err
	}
	replaceSessionCookie(ctx.Writer, app, token, duration)
	httpJSON(ctx.Writer, 200, map[string]bool{"ok": true})
	ctx.Stopped = true
	return nil
}

func (p flowCodeRequest) run(ctx *FlowContext, flow *Flow) (int64, error) {
	if ctx.Tx == nil || !ctx.liveResponse {
		return 0, errors.New(codeResponseProblem)
	}
	if _, ok := ctx.Writer.(*flowResponseBuffer); !ok {
		return 0, errors.New(codeResponseProblem)
	}
	id, email, err := p.verify(ctx, flow.Trigger.Path)
	if err != nil {
		return 0, err
	}
	if p.purpose == codeSignup {
		const key = "signup_user_id"
		ctx.Params[key] = fmt.Sprint(id)
		ctx.Data[key] = id
		delete(ctx.NullParams, key)
		executeSteps(ctx, flow.Steps[:len(flow.Steps)-1])
		if ctx.Error != nil {
			return 0, ctx.Error
		}
		if ctx.Stopped {
			return 0, errors.New(codeResponseProblem)
		}
	}
	return id, p.finish(ctx, id, email)
}
