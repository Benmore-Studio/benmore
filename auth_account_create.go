//go:build !cli

package main

// POST /api/_auth/users: an admin makes an account for somebody else, who
// chooses the password through the emailed reset link. The admin never sees or
// sets a credential.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// accountCreateLimiter caps the accounts, and so the mails, one admin session
// can cause; forgotPasswordLimiter is the mailbox's cap, shared with the reset
// links it gets.
var accountCreateLimiter = NewRateLimiter(60, time.Hour)

const accountExistsCode = "account_exists"

var (
	errAccountExists     = errors.New("an account with this address already exists")
	errAccountPhoneTaken = errors.New("an account with this phone number already exists")
)

func handleCreateAccount(w http.ResponseWriter, r *http.Request, app *App) {
	if accountSettingsDisabled(w, r, app) {
		return
	}
	// The hosted dashboard's accounts are made by its own sign-up.
	if platformDashboardApp(app) {
		http.NotFound(w, r)
		return
	}
	session := adminConsoleSession(w, r, app, "admin with a full-access session required")
	if session == nil || !requireCSRF(w, r) {
		return
	}
	var body struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	email, role := normalizeEmail(body.Email), strings.TrimSpace(body.Role)
	if role == "" {
		role = "user"
	}
	if problem := newAccountProblem(app, email, role); problem != "" {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": problem})
		return
	}
	// Both caps before anything is stored, the admin's first: a request it
	// refuses spends nothing of the mailbox's.
	for _, limit := range []struct {
		limiter       *RateLimiter
		kind, subject string
	}{
		{accountCreateLimiter, "account-create", strconv.FormatInt(session.UserID, 10)},
		{forgotPasswordLimiter, "fp", mailboxRateKey(email)},
	} {
		if ok, retry, _ := limit.limiter.Check(appLimiterKey(app, limit.kind, limit.subject)); !ok {
			refuseRateLimited(w, r, retry)
			return
		}
	}
	id, username, refused, err := createAccountAs(w, r, app, session, email, role)
	if refused {
		return
	}
	if errors.Is(err, errAccountExists) {
		httpJSON(w, http.StatusConflict, withRefusalDocs(map[string]any{"error": errAccountExists.Error(), "code": accountExistsCode}, accountExistsCode))
		return
	}
	if err != nil {
		serverErrorJSON(w, r, app, "account create", err, "The account could not be created")
		return
	}
	FireUserHooks(app, "insert", id)
	httpJSON(w, http.StatusCreated, map[string]any{
		"id": id, "email": email, "username": username, "role": role,
		"link_sent": sendNewAccountLink(app, r, id, email),
	})
}

// newAccountProblem is newAccountRuleProblem plus what the emailed
// set-password link of POST /api/_auth/users needs.
func newAccountProblem(app *App, email, role string) string {
	if problem := newAccountRuleProblem(app, email, role); problem != "" {
		return problem
	}
	if authIdentifier(app) == "phone" {
		return "auth.identifier is phone, so an account made from an email address alone could not sign in"
	}
	if !oauthOnly(app) && app.Design != nil && app.Design.Auth["password_reset"] == "false" {
		return "auth.password_reset is false, so the person could not set a password from the emailed link"
	}
	return ""
}

// newAccountRuleProblem applies the rules a sign-up applies to its address,
// and the ones a role grant applies to its role.
func newAccountRuleProblem(app *App, email, role string) string {
	if email == "" {
		return "email is required"
	}
	if !validAuthEmail(email) {
		return "Invalid email"
	}
	if ok, reason := emailAllowedForApp(app, email); !ok {
		return reason
	}
	if msg := undeliverableAddress(app, email); msg != "" {
		return msg
	}
	if err := undeclaredRoleError(app, role); err != nil {
		return err.Error()
	}
	return ""
}

// firstSignInWays lists how somebody whose account holds no password can sign
// in to app: each way proves the account's address or number itself. closed
// names, for every way that is not open, the setting that closes it.
func firstSignInWays(app *App) (open, closed []string) {
	providers := oauthProvidersForApp(app.Dir)
	configured := GetConfiguredProviders(app.Dir)
	for _, name := range configured {
		provider := providers[name]
		if oauthEmailVerified(&provider, name, nil) {
			open = append(open, "social sign-in with "+name)
		} else {
			// Without the proof it cannot open an existing account.
			closed = append(closed, "oauth."+name+".trust_email is not true, so "+name+" does not prove an address")
		}
	}
	if len(configured) == 0 {
		closed = append(closed, "no social sign-in provider is configured (oauth: in app.yaml, with its client id and secret)")
	}

	byPhone := authIdentifier(app) == "phone"
	mail := EmailProviderConfigured(app.Dir) != ""
	const noMail = "the app has no mail service (SMTP_HOST is not set)"
	var codePaths []string
	for i := range app.Flows {
		if flowCodeResponse(app.Flows[i].Steps) == codeLogin {
			codePaths = append(codePaths, app.Flows[i].Trigger.Path)
		}
	}
	switch {
	case len(codePaths) == 0:
		closed = append(closed, "no flow answers with sign_in_code: login")
	case !signInCodesServed(app):
		closed = append(closed, "sign_in_code flows are refused while auth.otp or auth.oauth_only is true, and in development mode")
	case byPhone && SMSProviderConfigured(app.Dir) == "" && !smsGatewayReachable():
		closed = append(closed, "the sign_in_code flow has no SMS service (SMS_PROVIDER is not set)")
	case !byPhone && !mail:
		closed = append(closed, "the sign_in_code flow cannot send: "+noMail)
	default:
		for _, path := range codePaths {
			open = append(open, "a code sent by "+path)
		}
	}

	switch {
	case oauthOnly(app):
		closed = append(closed, "auth.oauth_only is true, so a reset link would set a password nobody can use")
	case authFeatureDisabled(app, "password_reset"):
		closed = append(closed, "auth.password_reset is false, so no reset link sets a password")
	case !mail:
		closed = append(closed, "no reset link can be sent: "+noMail)
	default:
		open = append(open, "an emailed reset link from "+app.Paths.ForgotPassword+", which sets a password")
	}
	return open, closed
}

// newAccount is an account somebody else makes for a person: it holds no
// password. Source, when set, names the platform tool in the audit row.
type newAccount struct {
	Username, Email, Role, FirstName, Phone, Source string
}

// insertAccountWithoutPassword is the one write that makes such an account,
// with its audit row in the caller's transaction. It never touches an existing
// account: an address or number that is taken is errAccountExists. The empty
// password_hash matches no password, so the only ways in are the ones that
// prove the address or number: it counts as verified, like the accounts
// `benmore users create` makes with a password.
func insertAccountWithoutPassword(tx *sql.Tx, app *App, actor *Session, a newAccount) (int64, error) {
	var other int64
	switch err := tx.QueryRow("SELECT id FROM _benmore_users WHERE email = ? COLLATE NOCASE", a.Email).Scan(&other); {
	case err == nil:
		return 0, errAccountExists
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	cols := []string{"username", "email", "password_hash", "role", "verified"}
	vals := []any{a.Username, a.Email, "", a.Role, 1}
	if a.FirstName != "" {
		cols, vals = append(cols, "first_name"), append(vals, a.FirstName)
	}
	if a.Phone != "" {
		switch err := tx.QueryRow("SELECT id FROM _benmore_users WHERE phone = ?", a.Phone).Scan(&other); {
		case err == nil:
			return 0, errAccountPhoneTaken
		case !errors.Is(err, sql.ErrNoRows):
			return 0, err
		}
		cols, vals = append(cols, "phone"), append(vals, a.Phone)
	}
	res, err := tx.Exec("INSERT INTO _benmore_users ("+strings.Join(cols, ", ")+") VALUES (?"+strings.Repeat(", ?", len(cols)-1)+")", vals...)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	audited := map[string]any{"email": a.Email, "role": a.Role}
	if a.Source != "" {
		audited["source"] = a.Source
	}
	return id, auditAccountEvent(tx, app, accountAuditUserCreated, strconv.FormatInt(id, 10), actor, nil, audited)
}

// createAccountAs stores the account and its audit row in one transaction,
// after checking there that the caller is still an admin.
func createAccountAs(w http.ResponseWriter, r *http.Request, app *App, session *Session, email, role string) (id int64, username string, refused bool, err error) {
	username = GenerateUniqueUsername(app.DB, strings.Split(email, "@")[0], 0)
	tx, err := app.DB.BeginTx(r.Context(), nil)
	if err != nil {
		return 0, "", false, err
	}
	defer tx.Rollback()
	if refuseLapsedAdmin(w, r, app, tx, session) {
		return 0, "", true, nil
	}
	id, err = insertAccountWithoutPassword(tx, app, session, newAccount{Username: username, Email: email, Role: role})
	if err != nil {
		return 0, "", false, err
	}
	return id, username, false, tx.Commit()
}

// sendNewAccountLink mails the set-password link and reports whether it went
// out. The account stands either way: "Forgot password" sends another one. An
// app with social sign-in only has no password to set.
func sendNewAccountLink(app *App, r *http.Request, id int64, email string) bool {
	if oauthOnly(app) {
		return false
	}
	base, ok := securityLinkBaseURL(app, r)
	if !ok {
		return false
	}
	token := generateToken(32)
	if !storeResetLink(app.DB, email, token, resetLinkLifetime(app)) {
		return false
	}
	subject, body := renderAuthNewAccountEmail(app, r, email, base+app.Paths.ResetPassword+"?token="+token)
	if err := sendAccountMail(app, email, subject, body, accountEmailProven(app, email)); err != nil {
		log.Printf("auth: the set-password link of new account %d was not sent: %s", id, logSendError(err, email))
		return false
	}
	return true
}
