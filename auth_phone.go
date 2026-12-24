//go:build !cli

package main

// Sign-in codes by text message for accounts that sign in with an address or
// a username: `auth: { otp: true, otp_channel: sms }`.
//
// The code is texted only to a number the account has proved, and only once
// its email address is verified; any other account's code is mailed. So the
// setting never sends a second factor to a number somebody typed in, and an
// account's first code still proves its address.
//
//	POST /api/_auth/phone         {phone, current_password | totp_code}  texts a code to phone
//	POST /api/_auth/phone/verify  {phone, code}                          stores phone as proved
//
// The proof is the number itself, in verified_phone: it holds while phone
// still equals it, so a number changed by any other writer (the admin panel,
// a flow, an operator) is unproved without that writer knowing.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const verifiedPhoneColumn = "verified_phone"

// verifiedPhoneSQL is true of an account whose sign-in code may be texted.
const verifiedPhoneSQL = "COALESCE(phone, '') <> '' AND phone = COALESCE(" + verifiedPhoneColumn + ", '') AND COALESCE(verified, 0) = 1"

// otpChannelEmail and otpChannelSMS are the values of auth.otp_channel and of
// a stored code's channel.
const (
	otpChannelEmail = "email"
	otpChannelSMS   = "sms"
)

var otpChannelValues = map[string]bool{otpChannelEmail: true, otpChannelSMS: true}

// textsProvedPhones reports whether auth.otp_channel makes a proved number
// matter. Where phone is the sign-in identifier, codes are texted to it as
// they are without the setting.
func textsProvedPhones(app *App) bool {
	return otpLoginEnabled(app) && authIdentifier(app) != "phone" && app.Design.Auth["otp_channel"] == otpChannelSMS
}

// loginOTPChannel is how the next code of a pending step is sent. A sign-up
// under `identifier: phone` is keyed by the address, which it proves.
func loginOTPChannel(app *App, q rowQuerier, id int64, email, key string) (string, error) {
	if authIdentifier(app) == "phone" {
		if key == email || email != "" && app.Design.Auth["otp_channel"] == otpChannelEmail {
			return otpChannelEmail, nil
		}
		return otpChannelSMS, nil
	}
	if !textsProvedPhones(app) {
		return otpChannelEmail, nil
	}
	var proved bool
	if err := q.QueryRow("SELECT "+verifiedPhoneSQL+" FROM _benmore_users WHERE id = ?", id).Scan(&proved); err != nil {
		return "", err
	}
	if proved {
		return otpChannelSMS, nil
	}
	return otpChannelEmail, nil
}

// loginOTPPhone is the number a texted code goes to.
func loginOTPPhone(app *App, q rowQuerier, id int64) (string, error) {
	where := verifiedPhoneSQL
	if authIdentifier(app) == "phone" {
		where = "COALESCE(phone, '') <> ''"
	}
	var phone string
	err := q.QueryRow("SELECT phone FROM _benmore_users WHERE id = ? AND "+where, id).Scan(&phone)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("the account has no phone number to text")
	}
	return phone, err
}

// phoneProofRequester caps the texts one account can cause to numbers it
// names; otpResendMailboxLimiter and SendSMS cap them per number.
var phoneProofRequester = NewRateLimiter(5, time.Hour)

// phoneProofKey is the code row of one account proving one number, so a code
// is worth nothing for another number or another account.
func phoneProofKey(userID int64, phone string) string {
	return fmt.Sprintf("phone-proof:%d:%s", userID, phone)
}

func registerPhoneProofRoutes(mux appRouteRegistrar, app *App) {
	mux.HandleFunc("POST /api/_auth/phone", func(w http.ResponseWriter, r *http.Request) { handlePhoneProofStart(w, r, app) })
	mux.HandleFunc("POST /api/_auth/phone/verify", func(w http.ResponseWriter, r *http.Request) { handlePhoneProofFinish(w, r, app) })
}

type phoneProofRequest struct {
	Phone           string `json:"phone"`
	CurrentPassword string `json:"current_password"`
	TOTPCode        string `json:"totp_code"`
	Code            string `json:"code"`
}

// phoneProofCaller admits the account's own full-access session and reads the
// request. It writes the refusal and returns nil otherwise.
func phoneProofCaller(w http.ResponseWriter, r *http.Request, app *App) (*Session, phoneProofRequest) {
	var body phoneProofRequest
	if accountSettingsDisabled(w, r, app) {
		return nil, body
	}
	session := getSession(app, r)
	if session == nil {
		httpJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return nil, body
	}
	if !requireOwnAccountManagement(w, app, session) {
		return nil, body
	}
	if !credentialManagementSession(app, session) {
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "a sign-in number is changed from a login session outside act-as mode"})
		return nil, body
	}
	if !isBearerAuth(r) && !validateCSRF(r) {
		writeCSRFRefused(w, "invalid CSRF token")
		return nil, body
	}
	if !textsProvedPhones(app) {
		httpJSON(w, http.StatusNotFound, map[string]any{"error": "this app does not send sign-in codes by text message"})
		return nil, body
	}
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body)
	body.Phone = strings.TrimSpace(body.Phone)
	if !strings.HasPrefix(body.Phone, "+") || !smsValidE164(smsNormalizePhone(body.Phone)) {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "phone must be an international number that starts with +"})
		return nil, body
	}
	body.Phone = smsNormalizePhone(body.Phone)
	return session, body
}

func handlePhoneProofStart(w http.ResponseWriter, r *http.Request, app *App) {
	session, body := phoneProofCaller(w, r, app)
	if session == nil {
		return
	}
	password, code := body.CurrentPassword, strings.TrimSpace(body.TOTPCode)
	if password == "" && (code == "" || !CheckMFA(app.DB, session.UserID)) {
		httpJSON(w, http.StatusBadRequest, map[string]any{"error": "current_password is required"})
		return
	}
	switch outcome, err := proveAccount(app, session.UserID, password, code); {
	case err != nil:
		serverErrorJSON(w, r, app, "phone proof", err, mfaUncheckedText)
		return
	case outcome == accountProofLocked:
		httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many attempts, try again in 15 minutes"})
		return
	case outcome != accountProven:
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "incorrect password or code"})
		return
	}
	account := strconv.FormatInt(session.UserID, 10)
	for _, limit := range []struct {
		limiter *RateLimiter
		key     string
	}{{phoneProofRequester, appLimiterKey(app, "phone-user", account)}, {otpResendMailboxLimiter, appLimiterKey(app, "otp-resend", body.Phone)}} {
		if ok, wait, _ := limit.limiter.Check(limit.key); !ok {
			setRetryAfter(w, wait)
			httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "Too many codes were sent. " + tryAgainIn(wait)})
			return
		}
	}
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		serverErrorJSON(w, r, app, "phone proof", err, "The code could not be sent")
		return
	}
	defer tx.Rollback()
	if refuseEndedCredential(w, r, app, tx, session) {
		return
	}
	text, err := storeOTPTx(tx, phoneProofKey(session.UserID, body.Phone), otpChannelSMS)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverErrorJSON(w, r, app, "phone proof", err, "The code could not be sent")
		return
	}
	if err := SendSMS(app.Dir, body.Phone, "Your verification code: "+text); err != nil {
		log.Printf("auth: SMS send failed for a phone proof (user=%d): %s", session.UserID, logSendError(err, body.Phone))
		httpJSON(w, http.StatusBadGateway, map[string]any{"error": "the code could not be sent; check the number and try again"})
		return
	}
	httpJSON(w, http.StatusOK, map[string]any{"status": "code_sent"})
}

func handlePhoneProofFinish(w http.ResponseWriter, r *http.Request, app *App) {
	session, body := phoneProofCaller(w, r, app)
	if session == nil {
		return
	}
	fail := func(err error) {
		serverErrorJSON(w, r, app, "phone proof", err, "The number could not be saved")
	}
	// Wrong codes count for the account across codes and numbers.
	lockKey := "phone-proof:" + strconv.FormatInt(session.UserID, 10)
	defer lockAttempt(lockKey)()
	if isAccountLocked(app.DB, lockKey) {
		httpJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many attempts, try again in 15 minutes"})
		return
	}
	EnsureAuditLogTable(app.DB)
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		fail(err)
		return
	}
	defer tx.Rollback()
	if refuseEndedCredential(w, r, app, tx, session) {
		return
	}
	key := phoneProofKey(session.UserID, body.Phone)
	var stored string
	err = tx.QueryRow("UPDATE _benmore_otp SET attempts=attempts+1 WHERE email=? AND attempts<5 AND datetime(expires_at)>datetime('now') RETURNING code", key).Scan(&stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		fail(err)
		return
	}
	if err != nil || !SecureCompare(strings.TrimSpace(body.Code), stored) {
		if err := tx.Commit(); err != nil {
			fail(err)
			return
		}
		recordLoginAttempt(app.DB, lockKey, false)
		httpJSON(w, http.StatusForbidden, map[string]any{"error": "wrong or expired code"})
		return
	}
	if _, err = tx.Exec("DELETE FROM _benmore_otp WHERE email=?", key); err != nil {
		fail(err)
		return
	}
	if _, err = tx.Exec("UPDATE _benmore_users SET phone=?, "+verifiedPhoneColumn+"=? WHERE id=?", body.Phone, body.Phone, session.UserID); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			httpJSON(w, http.StatusConflict, map[string]any{"error": "this number is used by another account"})
			return
		}
		fail(err)
		return
	}
	if err = auditAccountEvent(tx, app, accountAuditPhoneVerified, strconv.FormatInt(session.UserID, 10), session, nil, map[string]any{"phone": body.Phone}); err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(err)
		return
	}
	recordLoginAttempt(app.DB, lockKey, true)
	FireUserHooks(app, "update", session.UserID)
	httpJSON(w, http.StatusOK, map[string]any{"status": "phone_verified", "phone": body.Phone})
}
