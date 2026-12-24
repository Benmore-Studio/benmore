//go:build !cli

package main

// auth.login_path: where the sign-in page is, for an app that serves it from
// a single-page script and so has no page file to mark type="login".

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

const defaultLoginPath = "/login"

// appAuthPaths is the auth paths an app serves: the ones its pages declare
// (DiscoverAuthPaths), with auth.login_path over the discovered sign-in page.
func appAuthPaths(pages map[string]*Page, design *DesignConfig) *AuthPaths {
	paths := DiscoverAuthPaths(pages)
	taken := []string{paths.Signup, paths.ForgotPassword, paths.ResetPassword, paths.VerifyOTP, paths.VerifyMFA}
	if login := configuredLoginPath(design); login != "" && !slices.Contains(taken, login) {
		paths.Login = login
	}
	return paths
}

// configuredLoginPath is auth.login_path, "" when it is unset or not a path
// the app could serve a page at.
func configuredLoginPath(design *DesignConfig) string {
	if design == nil || loginPathProblem(design.Auth["login_path"]) != "" {
		return ""
	}
	return design.Auth["login_path"]
}

// frameworkPagePaths are the framework's own POST routes outside /api. The
// sign-in form posts to its page's path, so it cannot share one of them.
var frameworkPagePaths = []string{"/signup", "/logout", "/forgot-password", "/reset-password", "/verify-email",
	"/verify-otp", "/verify-otp/resend", "/verify-mfa", "/mcp", "/auth/cli-session", "/auth/device", "/auth/device/code",
	"/auth/device/token", passwordChangePagePath}

var frameworkPathPrefixes = []string{"/_", "/api/", "/static/", "/oauth/", "/settings/"}

// loginPathProblem says why value cannot be auth.login_path. The route table
// takes the path as a pattern and every refused sign-in redirects to it, so it
// is one plain page path of this app and nothing the framework serves itself.
func loginPathProblem(value string) string {
	if value == "" {
		return ""
	}
	plain := !strings.ContainsAny(value, "?#{}%\\ \t\r\n") && isSafeNext(value)
	reserved := slices.Contains(frameworkPagePaths, value) || slices.ContainsFunc(frameworkPathPrefixes, func(prefix string) bool {
		return strings.HasPrefix(value+"/", prefix)
	})
	if plain && !reserved && value != "/" && path.Clean(value) == value {
		return ""
	}
	return fmt.Sprintf("app.yaml: auth.login_path = %q is not a page of this app. Write the path of the sign-in page, such as \"/signin\": it starts with one /, has no query or trailing slash, and is neither / nor a path the framework serves (/signup, /settings, /api, /static, /oauth and the like).", value)
}
