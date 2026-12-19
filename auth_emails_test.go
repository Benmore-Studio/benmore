//go:build !cli

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newBrandedAuthTestApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	return &App{
		Dir: dir,
		Design: &DesignConfig{
			Colors: map[string]string{
				"primary": "#0f766e",
			},
			SEO: map[string]string{
				"site_name": "Example Compliance",
				"url":       "https://brand.example.com",
				"logo":      "/static/brand-logo.svg",
				"favicon":   "/static/favicon.ico",
				"footer":    "Example Compliance Inc.",
			},
		},
		Paths: &AuthPaths{
			Login:          "/login",
			Logout:         "/auth/logout",
			VerifyEmail:    "/verify-email",
			ForgotPassword: "/forgot-password",
			ResetPassword:  "/reset-password",
		},
	}
}

func TestAuthEmailsDefaultBrandedShells(t *testing.T) {
	app := newBrandedAuthTestApp(t)
	req := httptest.NewRequest(http.MethodPost, "https://brand.example.com/auth/signup", nil)

	t.Run("verify email uses branded shell with app design", func(t *testing.T) {
		verifyURL := "https://brand.example.com/verify-email?token=tok123&next=%2Fapp"
		subj, body := renderAuthVerifyEmail(app, req, "user@example.com", "Thanks for signing up for Example Compliance! Click below to verify your email address.", verifyURL)
		if subj != "Verify your email · Example Compliance" {
			t.Fatalf("subject = %q", subj)
		}
		for _, want := range []string{
			"<!DOCTYPE html>",
			"Example Compliance",
			"https://brand.example.com/static/brand-logo.svg",
			"#0f766e",
			"Example Compliance Inc.",
			"https://brand.example.com/verify-email?token=tok123&amp;next=%2Fapp",
			"Verify email",
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("verify email body missing %q", want)
			}
		}
	})

	t.Run("reset password uses branded shell", func(t *testing.T) {
		resetURL := "https://brand.example.com/reset-password?token=rst456"
		subj, body := renderAuthResetPasswordEmail(app, req, "user@example.com", resetURL)
		if subj != "Reset your password · Example Compliance" {
			t.Fatalf("subject = %q", subj)
		}
		for _, want := range []string{"<!DOCTYPE html>", "#0f766e", resetURL, "Reset password", "Example Compliance"} {
			if !strings.Contains(body, want) {
				t.Fatalf("reset email body missing %q", want)
			}
		}
	})

	t.Run("otp uses branded code shell", func(t *testing.T) {
		subj, body := renderAuthOTPEmail(app, req, "user@example.com", "482913", "Your sign-in code", "Enter this code:", "Expires in 10 minutes.")
		if subj != "Your verification code · Example Compliance" {
			t.Fatalf("subject = %q", subj)
		}
		for _, want := range []string{"<!DOCTYPE html>", "#0f766e", "482913", "Example Compliance"} {
			if !strings.Contains(body, want) {
				t.Fatalf("otp email body missing %q", want)
			}
		}
	})

	t.Run("confirm email change uses branded shell", func(t *testing.T) {
		confirmURL := "https://brand.example.com/settings/confirm-email?token=chg789"
		subj, body := renderAuthConfirmEmailChangeEmail(app, req, "new@example.com", confirmURL)
		if subj != "Confirm your new email · Example Compliance" {
			t.Fatalf("subject = %q", subj)
		}
		for _, want := range []string{"<!DOCTYPE html>", "#0f766e", confirmURL, "Confirm email change"} {
			if !strings.Contains(body, want) {
				t.Fatalf("confirm email change body missing %q", want)
			}
		}
	})

	t.Run("email changed notice uses branded shell", func(t *testing.T) {
		subj, body := renderAuthEmailChangedNotice(app, req, "old@example.com", "new@example.com")
		if subj != "Your email was changed · Example Compliance" {
			t.Fatalf("subject = %q", subj)
		}
		for _, want := range []string{"<!DOCTYPE html>", "#0f766e", "new@example.com", "Example Compliance"} {
			if !strings.Contains(body, want) {
				t.Fatalf("email changed notice missing %q", want)
			}
		}
	})
}

func TestAuthEmailsCustomTemplateOverridesAndFailSafe(t *testing.T) {
	app := newBrandedAuthTestApp(t)
	req := httptest.NewRequest(http.MethodPost, "https://brand.example.com/auth/signup", nil)

	emailsDir := filepath.Join(app.Dir, "emails")
	if err := os.MkdirAll(emailsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeTmpl := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(emailsDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("custom verify email with frontmatter subject and HTML escaping", func(t *testing.T) {
		tmpl := "---\nsubject: Welcome to {{site_name}} — confirm {{email}}\n---\n<!doctype html><html><body><p>Hello {{email}}</p><a style=\"background:{{brand_color}}\" href=\"{{url}}\">Confirm now</a><p>{{footer}}</p></body></html>"
		writeTmpl("auth-verify-email.html", tmpl)

		// Verify the write-time validator accepts custom auth email templates with frontmatter and <!doctype html>.
		if verdict, _ := writeGateVerdict(app.Dir, "emails/auth-verify-email.html", tmpl, true, false, nil); verdict.Message != "" {
			t.Fatalf("writeGateVerdict rejected custom auth email template: %s", verdict.Message)
		}

		verifyURL := "https://brand.example.com/verify-email?token=abc&next=/home"
		subj, body := renderAuthVerifyEmail(app, req, "alice+1@example.com", "Welcome!", verifyURL)
		if subj != "Welcome to Example Compliance — confirm alice+1@example.com" {
			t.Fatalf("custom subject = %q", subj)
		}
		if !strings.Contains(body, "Confirm now") || !strings.Contains(body, "#0f766e") || !strings.Contains(body, "Example Compliance Inc.") {
			t.Fatalf("custom body missing expected tokens: %s", body)
		}
		if !strings.Contains(body, "https://brand.example.com/verify-email?token=abc&amp;next=/home") {
			t.Fatalf("custom body missing escaped URL: %s", body)
		}
	})

	t.Run("frontmatter subject strips CRLF header injection", func(t *testing.T) {
		app.Design.SEO["site_name"] = "Example\r\nBcc: evil@example.com"
		defer func() { app.Design.SEO["site_name"] = "Example Compliance" }()

		writeTmpl("auth-reset-password.html", "---\nsubject: Reset for {{site_name}}\n---\n<a href=\"{{url}}\">Reset</a>")
		subj, _ := renderAuthResetPasswordEmail(app, req, "bob@example.com", "https://brand.example.com/reset-password?token=r1")
		if strings.ContainsAny(subj, "\r\n\x00") {
			t.Fatalf("subject kept control chars: %q", subj)
		}
	})

	t.Run("custom OTP template receives code and expires_minutes", func(t *testing.T) {
		writeTmpl("auth-otp.html", "---\nsubject: Code {{code}} for {{site_name}}\n---\n<div>Use <strong>{{code}}</strong> within {{expires_minutes}}m</div>")
		subj, body := renderAuthOTPEmail(app, req, "bob@example.com", "918273", "Your code", "Enter:", "Expires soon")
		if subj != "Code 918273 for Example Compliance" {
			t.Fatalf("otp subject = %q", subj)
		}
		if !strings.Contains(body, "<strong>918273</strong> within 10m") {
			t.Fatalf("otp body = %q", body)
		}
	})

	t.Run("custom email-changed template receives old_email and new_email", func(t *testing.T) {
		writeTmpl("auth-email-changed.html", "<p>Changed from {{old_email}} to {{new_email}}</p>")
		subj, body := renderAuthEmailChangedNotice(app, req, "old@example.com", "<script>@example.com")
		if subj != "Your email was changed · Example Compliance" {
			t.Fatalf("default subject expected when frontmatter omitted, got %q", subj)
		}
		if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;@example.com") {
			t.Fatalf("expected HTML-escaped new_email, got %q", body)
		}
	})

	t.Run("missing required url placeholder falls back to branded default", func(t *testing.T) {
		writeTmpl("auth-confirm-email-change.html", "<html><body><p>Oops, I forgot the link!</p></body></html>")
		confirmURL := "https://brand.example.com/settings/confirm-email?token=safe123"
		subj, body := renderAuthConfirmEmailChangeEmail(app, req, "new@example.com", confirmURL)
		if subj != "Confirm your new email · Example Compliance" {
			t.Fatalf("fallback subject = %q", subj)
		}
		if !strings.Contains(body, confirmURL) || !strings.Contains(body, "Confirm email change") {
			t.Fatalf("expected fallback to branded default containing confirmURL, got %q", body)
		}
	})

	t.Run("missing required OTP code falls back to branded default", func(t *testing.T) {
		writeTmpl("auth-otp.html", "<html><body><p>Forgot the code placeholder</p></body></html>")
		_, body := renderAuthOTPEmail(app, req, "bob@example.com", "554433", "Your code", "Enter:", "Expires soon")
		if !strings.Contains(body, "554433") {
			t.Fatalf("expected fallback to branded default containing OTP code, got %q", body)
		}
	})
}

func TestRenderBrandedEmailEscapesAndSanitizesBrand(t *testing.T) {
	brand := EmailBrand{
		SiteName:   `<img src=x onerror=alert(1)>`,
		SiteURL:    `https://example.com/?a=1&b="2"`,
		LogoURL:    `https://example.com/logo.png?x="y"`,
		BrandColor: `red;background-image:url(https://evil.test)`,
		Footer:     `<b>Footer</b>`,
	}
	out := RenderBrandedEmail(brand, "Hello", "Safe body", "Click", "https://example.com/go?a=1&b=2", "Note")
	if strings.Contains(out, "<img src=x") || strings.Contains(out, "background-image:url") || strings.Contains(out, "<b>Footer</b>") {
		t.Fatalf("unsafe brand values were not sanitized/escaped: %s", out)
	}
	if !strings.Contains(out, "#3a6cf0") {
		t.Fatalf("invalid BrandColor should fall back to #3a6cf0: %s", out)
	}
}

func TestAuthConfirmPagesUseAppBrandingAndStrictHeaders(t *testing.T) {
	app := newBrandedAuthTestApp(t)
	req := httptest.NewRequest(http.MethodGet, "https://brand.example.com/verify-email", nil)

	cases := []struct {
		name  string
		write func(w *httptest.ResponseRecorder)
		want  []string
	}{
		{
			name: "verify-email confirm page",
			write: func(w *httptest.ResponseRecorder) {
				renderVerifyEmailConfirm(w, req, app, "tok-abc", "peters@example.com", "", http.StatusOK)
			},
			want: []string{"Confirm your email", "Example Compliance", "/static/brand-logo.svg", "--primary:#0f766e", "peters@example.com", "Verify email"},
		},
		{
			name: "confirm-email-change page",
			write: func(w *httptest.ResponseRecorder) {
				renderEmailChangeConfirm(w, req, app, "tok-chg", "new@example.com", "", http.StatusOK, true)
			},
			want: []string{"Confirm your new email", "Example Compliance", "/static/brand-logo.svg", "--primary:#0f766e", "new@example.com", "Confirm email change"},
		},
		{
			name: "required password change page",
			write: func(w *httptest.ResponseRecorder) {
				renderPasswordChange(w, req, app, "", http.StatusOK)
			},
			want: []string{"Choose your password", "Example Compliance", "/static/brand-logo.svg", "--primary:#0f766e", "Save password and sign in"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.write(rec)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			csp := rec.Header().Get("Content-Security-Policy")
			for _, must := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'", "img-src 'self'", "'sha256-"} {
				if !strings.Contains(csp, must) {
					t.Fatalf("CSP missing %q: %q", must, csp)
				}
			}
			if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Fatalf("X-Frame-Options = %q, want DENY", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
				t.Fatalf("Referrer-Policy = %q, want same-origin", got)
			}
			body := rec.Body.String()
			for _, w := range tc.want {
				if !strings.Contains(body, w) {
					t.Fatalf("body missing %q", w)
				}
			}
		})
	}

	t.Run("external logo rejected to keep img-src self CSP intact", func(t *testing.T) {
		appExt := newBrandedAuthTestApp(t)
		appExt.Design.SEO["logo"] = "https://evil.example/track.png"
		appExt.Design.SEO["favicon"] = "https://evil.example/fav.ico"
		rec := httptest.NewRecorder()
		renderVerifyEmailConfirm(rec, req, appExt, "tok-abc", "peters@example.com", "", http.StatusOK)
		if strings.Contains(rec.Body.String(), "evil.example") {
			t.Fatalf("external logo/favicon leaked into auth confirm page")
		}
		if strings.Contains(rec.Header().Get("Content-Security-Policy"), "img-src") {
			t.Fatalf("img-src should be omitted when no same-origin logo/favicon exists: %q", rec.Header().Get("Content-Security-Policy"))
		}
	})
}
