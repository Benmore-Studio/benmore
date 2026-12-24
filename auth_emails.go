//go:build !cli

package main

import (
	"bytes"
	"fmt"
	stdhtml "html"
	"html/template"
	"log"
	"net/http"
	"strings"
)

// Framework-managed auth email templates (convention over configuration).
//
// An app can override any framework-sent auth email by dropping a matching
// file in emails/:
//
//	emails/auth-verify-email.html         – signup & verification-resend links
//	emails/auth-reset-password.html       – password reset links
//	emails/auth-otp.html                  – sign-in / sign-up 6-digit OTP codes
//	emails/auth-confirm-email-change.html – new-address confirmation links
//	emails/auth-email-changed.html        – security notice to the previous address
//
// Each file may include optional YAML frontmatter for `subject:`:
//
//	---
//	subject: Welcome to {{site_name}} — confirm your email
//	---
//	<!doctype html>...
//
// Placeholders use standard Benmore `{{var}}` syntax (context-aware HTML
// escaping via interpolateRowHTML). When a file is absent — or when a custom
// template omits the required verification/reset URL or OTP code — the
// framework falls back to its built-in branded HTML email shell
// (RenderBrandedEmail / RenderBrandedCodeEmail) using app.yaml branding
// (seo.site_name, seo.logo / seo.favicon, seo.footer, brand / colors.primary).
const (
	authEmailVerifyTemplate        = "auth-verify-email"
	authEmailResetPasswordTemplate = "auth-reset-password"
	authEmailOTPTemplate           = "auth-otp"
	authEmailConfirmChangeTemplate = "auth-confirm-email-change"
	authEmailChangedNoticeTemplate = "auth-email-changed"
)

// parseEmailTemplateFrontmatter splits optional leading YAML frontmatter from
// an email template and returns the parsed subject (if set) plus the stripped
// HTML body.
func parseEmailTemplateFrontmatter(raw string) (subject string, body string) {
	trimmed := strings.TrimLeft(raw, " \t\r\n")
	lines := strings.Split(trimmed, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return "", raw
	}
	endLine := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			endLine = i
			break
		}
	}
	if endLine < 0 {
		return "", raw
	}
	fmBlock := strings.Join(lines[1:endLine], "\n")
	body = strings.TrimLeft(strings.Join(lines[endLine+1:], "\n"), " \t\r\n")
	var fm map[string]any
	if err := yamlUnmarshal([]byte(fmBlock), &fm); err == nil && fm != nil {
		if s, ok := fm["subject"].(string); ok {
			subject = strings.TrimSpace(s)
		}
	}
	return subject, body
}

func sanitizeEmailSubject(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.TrimSpace(s)
}

// authEmailBrandVars seeds the common brand placeholders every custom auth
// email template can reference.
func authEmailBrandVars(brand EmailBrand) map[string]any {
	color := brand.BrandColor
	if color == "" {
		color = "#3a6cf0"
	}
	footer := brand.Footer
	if footer == "" {
		footer = brand.SiteName
	}
	return map[string]any{
		"site_name":   brand.SiteName,
		"site_url":    brand.SiteURL,
		"logo_url":    brand.LogoURL,
		"brand_color": color,
		"footer":      footer,
	}
}

// renderCustomAuthEmail loads emails/<templateName>.html via app.readSourceFile
// (honoring reviewed-app digests and os.Root symlink containment). If present
// and valid, it renders the subject (from optional frontmatter `subject:`) and
// HTML body. When requiredToken is non-empty, the rendered body must contain
// either the raw or HTML-escaped token; otherwise the override is ignored with
// a warning so a broken template can never lock users out of verification,
// password reset, or OTP sign-in.
func renderCustomAuthEmail(app *App, templateName string, vars map[string]any, defaultSubject, requiredToken string) (subject, body string, ok bool) {
	if app == nil || app.Dir == "" {
		return "", "", false
	}
	rel := "emails/" + templateName + ".html"
	raw, err := app.readSourceFile(rel)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return "", "", false
	}
	fmSubject, tmplBody := parseEmailTemplateFrontmatter(string(raw))
	renderedBody := interpolateRowHTML(tmplBody, vars, app.Dir)
	if strings.TrimSpace(renderedBody) == "" {
		log.Printf("auth email: custom template %s rendered empty body - falling back to default", rel)
		return "", "", false
	}
	if requiredToken != "" {
		escapedToken := stdhtml.EscapeString(requiredToken)
		if !strings.Contains(renderedBody, requiredToken) && !strings.Contains(renderedBody, escapedToken) {
			log.Printf("auth email: custom template %s omitted required link/code placeholder - falling back to default", rel)
			return "", "", false
		}
	}
	subject = defaultSubject
	if fmSubject != "" {
		if rendered := sanitizeEmailSubject(interpolateRow(fmSubject, vars, app.Dir)); rendered != "" {
			subject = rendered
		}
	}
	return subject, renderedBody, true
}

// renderAuthVerifyEmail builds the subject and HTML body for signup and resend
// verification emails. Honors emails/auth-verify-email.html if present; else
// renders the app-branded default shell.
func renderAuthVerifyEmail(app *App, r *http.Request, toEmail, introPlain, verifyURL string) (subject, body string) {
	brand := AppEmailBrand(app, r)
	defaultSubject := "Verify your email · " + brand.SiteName
	vars := authEmailBrandVars(brand)
	vars["url"] = verifyURL
	vars["email"] = toEmail
	vars["intro"] = introPlain
	if s, b, ok := renderCustomAuthEmail(app, authEmailVerifyTemplate, vars, defaultSubject, verifyURL); ok {
		return s, b
	}
	body = RenderBrandedEmail(
		brand,
		"Verify your email",
		stdhtml.EscapeString(introPlain),
		"Verify email",
		verifyURL,
		"This link expires in 1 hour. If you didn't request this, you can safely ignore this email.",
	)
	return defaultSubject, body
}

// renderAuthResetPasswordEmail builds the subject and HTML body for password
// reset emails. Honors emails/auth-reset-password.html if present; else renders
// the app-branded default shell.
func renderAuthResetPasswordEmail(app *App, r *http.Request, toEmail, resetURL string) (subject, body string) {
	return renderResetLinkEmail(app, r, toEmail, resetURL, "Reset your password",
		"Click the button below to set a new password for your %s account.",
		"If you didn't request this, you can safely ignore this email - no changes will be made to your account.")
}

// renderAuthNewAccountEmail is the same link and template for an account an
// admin made (POST /api/_auth/users): it has no password until the link is
// used.
func renderAuthNewAccountEmail(app *App, r *http.Request, toEmail, resetURL string) (subject, body string) {
	return renderResetLinkEmail(app, r, toEmail, resetURL, "Set your password",
		"An account was created for you on %s. Click the button below to choose its password.",
		"If the link has expired, ask for a new one with \"Forgot password\" on the sign-in page.")
}

func renderResetLinkEmail(app *App, r *http.Request, toEmail, resetURL, heading, introFormat, outro string) (subject, body string) {
	brand := AppEmailBrand(app, r)
	lifetime := resetLinkLifetime(app)
	defaultSubject := heading + " · " + brand.SiteName
	vars := authEmailBrandVars(brand)
	vars["url"] = resetURL
	vars["email"] = toEmail
	vars["expires_minutes"] = int(lifetime.Minutes())
	vars["intro"] = fmt.Sprintf(introFormat, brand.SiteName)
	if s, b, ok := renderCustomAuthEmail(app, authEmailResetPasswordTemplate, vars, defaultSubject, resetURL); ok {
		return s, b
	}
	body = RenderBrandedEmail(
		brand,
		heading,
		fmt.Sprintf(introFormat, stdhtml.EscapeString(brand.SiteName))+" This link expires in "+lifetimeText(lifetime)+".",
		"Set password",
		resetURL,
		outro,
	)
	return defaultSubject, body
}

// renderAuthOTPEmail builds the subject and HTML body for sign-in and sign-up
// email OTP codes. Honors emails/auth-otp.html if present; else renders the
// app-branded code shell.
func renderAuthOTPEmail(app *App, r *http.Request, toEmail, code, headline, introPlain, outroPlain string) (subject, body string) {
	brand := AppEmailBrand(app, r)
	defaultSubject := "Your verification code · " + brand.SiteName
	vars := authEmailBrandVars(brand)
	vars["code"] = code
	vars["email"] = toEmail
	vars["expires_minutes"] = 10
	vars["intro"] = introPlain
	if s, b, ok := renderCustomAuthEmail(app, authEmailOTPTemplate, vars, defaultSubject, code); ok {
		return s, b
	}
	body = RenderBrandedCodeEmail(
		brand,
		headline,
		stdhtml.EscapeString(introPlain),
		code,
		stdhtml.EscapeString(outroPlain),
	)
	return defaultSubject, body
}

// renderAuthConfirmEmailChangeEmail builds the subject and HTML body for
// pending email-change confirmation links. Honors
// emails/auth-confirm-email-change.html if present; else renders the
// app-branded default shell.
func renderAuthConfirmEmailChangeEmail(app *App, r *http.Request, newEmail, confirmURL string) (subject, body string) {
	brand := AppEmailBrand(app, r)
	defaultSubject := "Confirm your new email · " + brand.SiteName
	vars := authEmailBrandVars(brand)
	vars["url"] = confirmURL
	vars["email"] = newEmail
	if s, b, ok := renderCustomAuthEmail(app, authEmailConfirmChangeTemplate, vars, defaultSubject, confirmURL); ok {
		return s, b
	}
	body = RenderBrandedEmail(
		brand,
		"Confirm your new email",
		fmt.Sprintf("Someone asked to change the email on your %s account to this address. Click below within 1 hour to confirm.", stdhtml.EscapeString(brand.SiteName)),
		"Confirm email change",
		confirmURL,
		"If you didn't ask for this, ignore this message; nothing changes.",
	)
	return defaultSubject, body
}

// renderAuthEmailChangedNotice builds the subject and HTML body for the
// security notification sent to an account's previous address after an email
// change completes. Honors emails/auth-email-changed.html if present.
func renderAuthEmailChangedNotice(app *App, r *http.Request, oldEmail, newEmail string) (subject, body string) {
	brand := AppEmailBrand(app, r)
	defaultSubject := "Your email was changed · " + brand.SiteName
	vars := authEmailBrandVars(brand)
	vars["old_email"] = oldEmail
	vars["new_email"] = newEmail
	if s, b, ok := renderCustomAuthEmail(app, authEmailChangedNoticeTemplate, vars, defaultSubject, ""); ok {
		return s, b
	}
	body = RenderBrandedEmail(
		brand,
		"Your email was changed",
		fmt.Sprintf("The email address on your %s account was changed to %s.", stdhtml.EscapeString(brand.SiteName), stdhtml.EscapeString(newEmail)),
		"",
		"",
		"If you didn't make this change, contact support immediately.",
	)
	return defaultSubject, body
}

// renderAuthMFAResetNotice tells an account that an operator of the app removed
// its second factor. It is sent outside a request.
func renderAuthMFAResetNotice(app *App) (subject, body string) {
	brand := AppEmailBrand(app, nil)
	name := stdhtml.EscapeString(brand.SiteName)
	return "Two-step sign-in was turned off · " + brand.SiteName, RenderBrandedEmail(
		brand,
		"Two-step sign-in was turned off",
		fmt.Sprintf("The team that runs %s removed the authenticator from your account and signed it out everywhere. Sign in with your password, then set two-step sign-in up again.", name),
		"",
		"",
		"If you did not ask for this, contact support immediately.",
	)
}

// ---- Branded auth confirmation pages ---------------------------------------

// authConfirmExtraCSS extends appMCPPageBaseCSS with form-field and alert
// styling for the framework's security-critical auth confirmation pages
// (/verify-email, /settings/confirm-email, /auth/change-password).
const authConfirmExtraCSS = `
.mark.mark-logo{background:transparent}
.mark.mark-logo img{object-fit:contain}
label.field{display:block;margin:16px 0 0;font-weight:600;font-size:14px}
label.field input{display:block;width:100%;min-height:46px;margin:8px 0 0;padding:0 12px;border-radius:10px;border:1px solid var(--border-strong);background:var(--card);color:var(--text);font:inherit;font-weight:400}
.auth-links{margin-top:18px;font-size:14px;color:var(--muted)}
.auth-links a{color:var(--primary);font-weight:500}
.auth-signout{margin-top:14px;text-align:center}
.btn-link{background:none;border:0;padding:4px 8px;font:inherit;font-size:14px;color:var(--muted);text-decoration:underline;text-underline-offset:3px;cursor:pointer}
.btn-link:hover{color:var(--text)}
`

// authPageLogo returns the app's same-origin logo or favicon path for
// framework-rendered auth confirmation pages. Rejects external/protocol-relative
// URLs so the page's strict `img-src 'self'` CSP stays intact.
func authPageLogo(app *App) string {
	if app == nil || app.Design == nil {
		return ""
	}
	for _, key := range []string{"logo", "favicon"} {
		f := strings.TrimSpace(app.Design.SEO[key])
		if f != "" && len(f) <= 512 && strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "//") && !strings.ContainsAny(f, "\\\"'<>\r\n\t ") {
			return f
		}
	}
	return ""
}

const authConfirmPageShellHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="robots" content="noindex"><title>{{.Title}} · {{.App}}</title>{{if .Favicon}}<link rel="icon" href="{{.Favicon}}">{{end}}<style>{{.BaseCSS}}</style><style>{{.ThemeCSS}}</style></head>
<body>
<header><span class="mark{{if .Logo}} mark-logo{{end}}" aria-hidden="true">{{if .Logo}}<img src="{{.Logo}}" alt="">{{else}}{{.Initial}}{{end}}</span><span class="appname">{{.App}}</span></header>
<main>{{template "content" .}}</main>
<footer><a href="{{.Home}}">Back to {{.App}}</a></footer>
</body></html>`

var authConfirmPageBase = template.Must(template.New("auth-confirm").Parse(authConfirmPageShellHTML))

func authConfirmPageSet(content string) *template.Template {
	return template.Must(template.Must(authConfirmPageBase.Clone()).Parse(`{{define "content"}}` + content + `{{end}}`))
}

type authConfirmPageView struct {
	App, Initial, Title, Home, Logo, Favicon string
	BaseCSS, ThemeCSS                        template.CSS
	Data                                     any
}

// writeAuthConfirmPage renders one of the framework's security-critical auth
// confirmation pages with the app's own branding (app.yaml site_name, logo,
// favicon, theme/brand color, automatic light/dark mode) while keeping strict
// framing, referrer, caching, and scriptless CSP protections intact.
func writeAuthConfirmPage(w http.ResponseWriter, app *App, status int, t *template.Template, title string, data any) {
	baseCSS := appMCPPageBaseCSS + authConfirmExtraCSS
	themeCSS := appMCPPageThemeCSS(app)
	logo := authPageLogo(app)
	favicon := appMCPPageFavicon(app)
	view := authConfirmPageView{
		App:      appSiteName(app),
		Title:    title,
		Home:     "/",
		Logo:     logo,
		Favicon:  favicon,
		BaseCSS:  template.CSS(baseCSS),
		ThemeCSS: themeCSS,
		Data:     data,
	}
	view.Initial = appMCPPageInitial(view.App)

	var buf bytes.Buffer
	if err := t.Execute(&buf, view); err != nil {
		log.Printf("auth-confirm-page: title=%q err=%v", title, err)
		http.Error(w, "page unavailable", http.StatusInternalServerError)
		return
	}

	csp := "default-src 'none'; style-src " + appMCPStyleHash(baseCSS) + " " + appMCPStyleHash(string(themeCSS))
	if logo != "" || favicon != "" {
		csp += "; img-src 'self'"
	}
	csp += "; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	// The token is in the URL/form: no other origin gets a Referer, while
	// keeping Origin intact for the page's own same-origin form POST.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
