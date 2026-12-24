//go:build !cli

package main

// Centralized detection of which external integrations an app has wired,
// plus structured warnings for app.yaml configurations that depend on
// missing provider env vars.
//
// This file gives every caller one place to ask "does this app have X
// wired", in place of inline `GetEnv(...) != ""` checks with their own
// messages, plus a `ProviderGapWarnings(app)` that walks the app's auth
// config and returns plain-English warnings for any
// "feature-enabled-but-provider-missing" mismatch, so the gap shows
// before a user's sign-up fails on it at runtime. Called from app
// validation (so the developer sees the gap before deploying) and at
// app load time (so it is in the app log).
//
// External integrations the framework knows about:
//
//   Email   - Resend, Postmark, or generic SMTP
//   SMS     - Twilio or generic webhook
//   Stripe  - Billing
//   OAuth   - Per-provider <NAME>_CLIENT_ID + <NAME>_CLIENT_SECRET
//
// S3 uploads are detected too but don't get a warning - they're opt-in
// at the platform level, not driven from app.yaml, so there's no
// "you-configured-X-but-didn't-wire-Y" mismatch to detect.

import (
	"fmt"
	"strings"
)

// EmailProviderConfigured returns "platform", "smtp", or "" when no
// email path exists for this app. The order matches SendEmailOpts's
// preference: the platform email gateway always wins when reachable;
// SMTP (any provider's SMTP credentials) is the off-platform path.
func EmailProviderConfigured(appDir string) string {
	if emailGatewayReachable() {
		return "platform"
	}
	if GetEnv(appDir, "SMTP_HOST") != "" {
		return "smtp"
	}
	return ""
}

// SMSProviderConfigured returns the SMS provider name in use, or ""
// when nothing is wired: the one SendSMS uses (explicit
// SMS_PROVIDER wins; otherwise SMS_ACCOUNT_SID implies Twilio and
// SMS_WEBHOOK_URL implies the generic webhook path).
func SMSProviderConfigured(appDir string) string {
	return smsProviderName(func(key string) string { return GetEnv(appDir, key) })
}

// smsProviderName is the provider an app's own values name, "" for none.
// SendSMS and the platform's SMS status both decide by it.
func smsProviderName(get func(key string) string) string {
	if v := get("SMS_PROVIDER"); v != "" {
		return v
	}
	if get("SMS_ACCOUNT_SID") != "" {
		return "twilio"
	}
	if get("SMS_WEBHOOK_URL") != "" {
		return "webhook"
	}
	return ""
}

// StripeConfigured returns true when both the API key and webhook
// secret env vars (the names of which the app may have overridden in
// app.yaml via auth.billing_api_key_env / auth.billing_webhook_secret_env)
// are set. Mirrors the resolution in billing.go's BillingConfig.
func StripeConfigured(appDir string, app *App) bool {
	apiKeyVar := "STRIPE_SECRET_KEY"
	webhookSecretVar := "STRIPE_WEBHOOK_SECRET"
	if app != nil && app.Design != nil {
		if v, ok := app.Design.Auth["billing_api_key_env"]; ok && v != "" {
			apiKeyVar = v
		}
		if v, ok := app.Design.Auth["billing_webhook_secret_env"]; ok && v != "" {
			webhookSecretVar = v
		}
	}
	return GetEnv(appDir, apiKeyVar) != "" && GetEnv(appDir, webhookSecretVar) != ""
}

// ProviderGapWarnings returns human-readable warnings for every
// app.yaml configuration that depends on a missing external provider.
// Returns nil when everything required is wired. Each message names
// the relevant env var(s), points at the right setup link,
// and (where applicable) flags the custom-domain need for production
// deliverability - many providers will accept a generic sender for
// development but require a verified domain before live traffic
// flows.
//
// Severity: warnings, not errors. The app still loads and runs; the
// hook or flow that actually depends on the missing provider will
// fail loudly at runtime. This surface is the "spot the gap before
// you hit it" preview.
func ProviderGapWarnings(app *App) []string {
	if app == nil || app.Design == nil {
		return nil
	}
	var warns []string
	auth := app.Design.Auth
	identifier := auth["identifier"]

	// Email gap - verify_email or email-mode OTP requires an email provider.
	needsEmail := []string{}
	if auth["verify_email"] == "true" {
		needsEmail = append(needsEmail, "auth.verify_email: true")
	}
	texted := identifier == "phone" || auth["otp_channel"] == "sms"
	if auth["otp"] == "true" && identifier != "phone" {
		needsEmail = append(needsEmail, "auth.otp: true")
	}
	if len(needsEmail) > 0 && EmailProviderConfigured(app.Dir) == "" {
		warns = append(warns, fmt.Sprintf(
			"%s requires an email provider, but none is configured. "+
				"On the hosted platform email works with zero config. "+
				"Off-platform, set SMTP_HOST+SMTP_PORT+SMTP_USER+SMTP_PASS in env.yaml or your "+
				"environment (AWS SES SMTP credentials work directly). For production "+
				"from-addresses, verify your sending domain (DKIM) with your mail provider first - an "+
				"unverified sender lowers inbox-placement rates.",
			strings.Join(needsEmail, " + "),
		))
	}

	// SMS gap - phone-OTP requires an SMS provider.
	if auth["otp"] == "true" && texted {
		if SMSProviderConfigured(app.Dir) == "" {
			warns = append(warns,
				"auth.otp: true with identifier: phone or otp_channel: sms requires an SMS provider, "+
					"but none is configured. Set SMS_ACCOUNT_SID + SMS_AUTH_TOKEN "+
					"(Twilio - buy a number first at https://www.twilio.com/console) "+
					"or SMS_WEBHOOK_URL (generic HTTP POST to any provider - Vonage, "+
					"MessageBird, AWS SNS, etc.). Twilio trial accounts can only send "+
					"to numbers manually verified in the Twilio dashboard; production "+
					"needs a paid number, which also means a real domain to register "+
					"with carriers for A2P 10DLC compliance in the US.",
			)
		}
	}

	if problem := billingProviderProblem(app.Design); problem != "" {
		warns = append(warns, problem)
	}
	// Stripe gap - billing_provider: stripe requires both keys + a webhook.
	if auth["billing_provider"] == "stripe" {
		if !StripeConfigured(app.Dir, app) {
			warns = append(warns,
				"auth.billing_provider: stripe requires STRIPE_SECRET_KEY and "+
					"STRIPE_WEBHOOK_SECRET to be set. Get the keys at "+
					"https://dashboard.stripe.com/apikeys; register the webhook at "+
					"https://dashboard.stripe.com/webhooks with the endpoint "+
					"https://<your-domain>/api/_billing/webhook and copy the "+
					"signing secret. Test-mode keys work without a custom domain; "+
					"live keys assume a verified business domain on file with Stripe.",
			)
		}
	}

	// Built-in OAuth providers activate from per-app <NAME>_CLIENT_ID and
	// <NAME>_CLIENT_SECRET values. Custom metadata uses top-level oauth in
	// app.yaml; nested auth.oauth is invalid. Missing credentials skip route
	// registration, so inspect configured providers when diagnosing absent login.

	return warns
}
