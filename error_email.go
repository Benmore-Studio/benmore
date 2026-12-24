//go:build !cli

package main

// ERROR_EMAIL: an error or fatal group mailed to one address, at most once an
// hour per group (claimHourly, as Slack), through the app's own email path, so
// the platform's quota, suppression list and pause apply. Nothing here reports
// an error event: a mail that cannot be sent is counted and logged, never
// mailed about.

import (
	"context"
	"fmt"
	"html"
	"log"
	"strings"
	"time"
)

const (
	errorEmailEnv = "ERROR_EMAIL"
	// errorEmailBudget is how many mails an hour one stream sends at most
	// (server and browser reports count apart): a bad deploy can open many
	// groups at once, and every mail spends the app's allowance.
	errorEmailBudget  = 10
	errorEmailTimeout = 10 * time.Second
)

// validateErrorEmail accepts exactly one address.
func validateErrorEmail(value string) error {
	list, err := parseEmailAddressList(value)
	if err != nil || len(list) > 1 || value != "" && len(list) == 0 || validateEmailHeaders(value) != nil {
		return fmt.Errorf("%s must be one email address", errorEmailEnv)
	}
	return nil
}

func (r *errorReporter) sendEmail(ctx context.Context, ev errorEvent, claim bool) {
	if GetEnv(r.app.Dir, errorEmailEnv) == "" || claim && !r.claimHourly(ctx, "last_email_at", ev) {
		return
	}
	if !r.mailLimiter.Allow(errorBudget("email", ev.Source)) {
		r.counters.throttled.Add(1)
		return
	}
	r.sendEmailDirect(ctx, ev)
}

// sendEmailDirect sends without the claim and the budget (the synthetic
// delivery test calls it).
func (r *errorReporter) sendEmailDirect(ctx context.Context, ev errorEvent) deliveryResult {
	to := GetEnv(r.app.Dir, errorEmailEnv)
	if to == "" || r.app.errorDeliveryOff.Load() {
		return deliveryResult{}
	}
	if validateErrorEmail(to) != nil {
		r.counters.failed.Add(1)
		return deliveryResult{Rejected: true}
	}
	subject, text := r.errorEmailText(ev)
	// The email path takes no context: a slow provider must not hold the
	// worker, which also delivers to Sentry and Slack.
	sent := make(chan error, 1)
	go func() {
		sent <- SendEmailOpts(r.app.Dir, EmailOpts{To: to, Subject: subject, BodyText: text, BodyHTML: "<pre>" + html.EscapeString(text) + "</pre>"})
	}()
	timer := time.NewTimer(errorEmailTimeout)
	defer timer.Stop()
	var err error
	select {
	case err = <-sent:
	case <-timer.C:
		err = context.DeadlineExceeded
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		r.counters.failed.Add(1)
		log.Printf("errors: the %s notification was not sent: %s", errorEmailEnv, logSendErrorRecipients(err, to))
		return deliveryResult{}
	}
	return deliveryResult{OK: true}
}

// errorEmailText is the mail of a scrubbed event: the fields a Slack message
// carries and the request id, and no sample, stack, address or user.
func (r *errorReporter) errorEmailText(ev errorEvent) (subject, text string) {
	app := scrubForExport(r.app, r.app.AppID)
	oneLine := func(s string, max int) string {
		return truncateRunes(strings.Join(strings.Fields(s), " "), max)
	}
	culprit := oneLine(errorCulprit(ev), 200)
	subject = oneLine(fmt.Sprintf("[%s] %s: %s", app, ev.Level, firstNonEmptyStr(culprit, ev.Kind)), 200)
	text = fmt.Sprintf("%s\n\nwhere: %s\nkind: %s %s\n", truncateRunes(ev.Message, 1000), culprit, ev.Source, ev.Kind)
	if ev.RequestID != "" {
		text += "request id: " + ev.RequestID + "\n"
	}
	return subject, text + "\nThis error is mailed at most once an hour. All errors: benmore errors, or the app's Errors tab.\n"
}
