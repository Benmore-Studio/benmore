//go:build !cli

package main

// POST /verify-otp/resend: a new sign-in code for a step that is waiting for
// one. The step cookie proves the password was right; nothing here starts a
// step, names an account or answers differently for an address.

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// otpResendSuffix follows the path of the code step, wherever an app moved it.
const otpResendSuffix = "/resend"

const (
	otpStepLifetime = 10 * time.Minute
	// maxOTPResends and otpResendInterval bound one pending step;
	// otpResendMailboxLimiter bounds a mailbox (or phone) across steps, since
	// signing in again starts a new one.
	maxOTPResends     = 3
	otpResendInterval = time.Minute
)

var otpResendMailboxLimiter = NewRateLimiter(recipientMailRate, recipientMailWindow)

// otpResendLimited is a resend one of those limits refuses. wait is zero when
// waiting does not help: this step has no resends left.
type otpResendLimited struct {
	message string
	wait    time.Duration
}

func (e otpResendLimited) Error() string { return e.message }

func handleResendOTP(w http.ResponseWriter, r *http.Request, app *App) {
	mergeJSONBodyIntoForm(r)
	otpPath := authStepTarget(app.Paths.VerifyOTP, r)
	// The same origin check as the code itself (handleVerifyOTP).
	if _, ok := csrfOriginReason(r); !ok {
		authRedirect(w, r, otpPath, authCodeCSRF, "This form expired. Reload the page and try again.")
		return
	}
	cookie, err := requestFlowCookie(r, flowCookieOTP)
	if err != nil || cookie.Value == "" {
		authRedirect(w, r, otpPath, authCodeStepExpired, "Session expired. Please log in again.")
		return
	}
	step, code, err := reissueLoginOTP(app, cookie.Value)
	var limited otpResendLimited
	if errors.As(err, &limited) {
		if wantsJSON(r) && limited.wait > 0 {
			setRetryAfter(w, limited.wait)
		}
		authRedirect(w, r, otpPath, authCodeTooManyAttempts, limited.message)
		return
	}
	if err != nil {
		refuseSignInChallenge(w, r, app, otpPath, err)
		return
	}
	// The step lives as long as its newest code.
	setFlowCookie(w, flowCookieOTP, cookie.Value, !app.DevMode, int(otpStepLifetime.Seconds()))
	if err := deliverLoginOTP(app, r, step.UserID, step.Email, step.OTPKey, code); err != nil {
		authRedirect(w, r, otpPath, authCodeServerError, "The code could not be sent. Try again in a minute.")
		return
	}
	const sent = "A new code was sent. Older codes no longer work."
	authSucceeded(w, r, otpPath, sent, map[string]any{"message": sent})
}

// reissueLoginOTP replaces the code of the pending step raw names. The guarded
// UPDATE takes one of the step's resends in the transaction that stores the
// new code, so two tabs asking at once send one mail and a refused request
// takes nothing.
func reissueLoginOTP(app *App, raw string) (step signInChallenge, code string, err error) {
	tx, err := signInWriteTx(app.DB)
	if err != nil {
		return step, "", err
	}
	defer tx.Rollback()
	step, err = signInChallengeIdentity(app, tx, raw, tempCookieOTP)
	if err != nil {
		return step, "", err
	}
	// Wrong codes lock the step for the account, across codes; a new code
	// would not open it.
	locked, err := accountLockedWith(tx, "otp:"+step.OTPKey)
	if err != nil {
		return step, "", err
	}
	if locked {
		return step, "", otpResendLimited{message: "Too many attempts. Try again in 15 minutes."}
	}
	now := time.Now()
	res, err := tx.Exec(`UPDATE _benmore_signin_challenges SET code_resends=code_resends+1, code_sent_at=?, expires_at=?
		WHERE token_hash=? AND code_resends<? AND code_sent_at<=?`,
		now.Unix(), now.Add(otpStepLifetime).Unix(), step.Hash, maxOTPResends, now.Add(-otpResendInterval).Unix())
	if err != nil {
		return step, "", err
	}
	if n, err := res.RowsAffected(); err != nil {
		return step, "", err
	} else if n != 1 {
		var resends int
		var sentAt int64
		if err := tx.QueryRow("SELECT code_resends, code_sent_at FROM _benmore_signin_challenges WHERE token_hash=?", step.Hash).Scan(&resends, &sentAt); err != nil {
			return step, "", err
		}
		if resends >= maxOTPResends {
			return step, "", otpResendLimited{message: "No more codes can be sent for this sign-in. Please log in again."}
		}
		wait := max(time.Unix(sentAt, 0).Add(otpResendInterval).Sub(now), time.Second)
		return step, "", otpResendLimited{fmt.Sprintf("A code was sent less than a minute ago. Try again in %d seconds.", int(wait.Seconds()+0.999)), wait}
	}
	channel, err := loginOTPChannel(app, tx, step.UserID, step.Email, step.OTPKey)
	if err != nil {
		return step, "", err
	}
	mailbox := mailboxRateKey(step.Email)
	if channel == otpChannelSMS {
		if mailbox, err = loginOTPPhone(app, tx, step.UserID); err != nil {
			return step, "", err
		}
	}
	if ok, wait, _ := otpResendMailboxLimiter.Check(appLimiterKey(app, "otp-resend", mailbox)); !ok {
		return step, "", otpResendLimited{"Too many codes were sent. " + tryAgainIn(wait), wait}
	}
	if code, err = storeOTPTx(tx, step.OTPKey, channel); err != nil {
		return step, "", err
	}
	return step, code, tx.Commit()
}
