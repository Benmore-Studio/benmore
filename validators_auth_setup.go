//go:build !cli

package main

// Sign-in settings that are legal and leave somebody outside: a step with no
// page, a mail nobody sends, a role list that matches no account. Each is a
// warning (authzWarnings): the app loads, and the author may know better.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// authSetup is what the checks below read of an app.
type authSetup struct {
	dir     string
	auth    map[string]string
	paths   *AuthPaths
	pages   map[string]*Page
	group   *GroupConfig
	access  *AccessConfig
	roles   *RolesConfig
	wsRooms []WSRoomRule
	source  authSourceUse
}

func (s *authSetup) on(flag string) bool { return s.auth[flag] == "true" }

// authSourceUse is what the app's own page and script source shows of sign-in.
type authSourceUse struct {
	passwordForm bool // a password field, or an SDK password sign-in
	signupForm   bool
	phoneWord    bool
	enrollsMFA   bool
	passkeys     bool
	resendVerify bool
	// handles names the step paths a file uses for more than a link to them:
	// a route the script draws, a request it sends, the form that posts there.
	handles map[string]bool
}

var (
	passwordFormRe = regexp.MustCompile(`type=\\?["']password\\?["']|\bauth\.signIn\(|\bLogin\(`)
	signupFormRe   = regexp.MustCompile(`action=\\?["']/signup\\?["']|\bauth\.signUp\(|\bSignup\(`)
	phoneWordRe    = regexp.MustCompile(`(?i)\bphone`)
	mfaEnrollRe    = regexp.MustCompile(`/api/_auth/mfa/setup|\bmfa\.enroll\(|\bMfaSetup\(`)
	passkeyUseRe   = regexp.MustCompile(`/api/_auth/passkeys|\bpasskeys?\.(?:signIn|register|add|list|supported)\(`)
	hrefToRe       = regexp.MustCompile("href\\s*=\\s*[{]?\\\\?[\"'`]/[^\"'`]*")
)

// authSourceUseOf reads what a browser is sent: static/, and the app's pages
// and partials. A step path that only appears as the target of a link
// is not handled by the file that links to it.
func authSourceUseOf(dir string, pages map[string]*Page, partials map[string]string, steps []string) authSourceUse {
	use := authSourceUse{handles: map[string]bool{}}
	visit := func(data string) {
		use.passwordForm = use.passwordForm || passwordFormRe.MatchString(data)
		use.signupForm = use.signupForm || signupFormRe.MatchString(data)
		use.phoneWord = use.phoneWord || phoneWordRe.MatchString(data)
		use.enrollsMFA = use.enrollsMFA || mfaEnrollRe.MatchString(data)
		use.passkeys = use.passkeys || passkeyUseRe.MatchString(data)
		use.resendVerify = use.resendVerify || strings.Contains(data, "/api/_auth/resend-verification")
		text := hrefToRe.ReplaceAllString(data, "")
		for _, step := range steps {
			use.handles[step] = use.handles[step] || strings.Contains(text, strings.Trim(step, "/"))
		}
	}
	walkStaticSource(dir, func(_ string, data []byte) { visit(string(data)) })
	for _, page := range pages {
		visit(page.RawHTML)
	}
	for _, partial := range partials {
		visit(partial)
	}
	return use
}

// walkStaticSource visits the script and page files under static/, each named
// by its path in the app. A file over 2 MiB is a built bundle and is left out;
// so are type declarations, which name every SDK call and make none.
func walkStaticSource(dir string, visit func(rel string, data []byte)) {
	_ = filepath.WalkDir(filepath.Join(dir, "static"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".ts", ".tsx", ".js", ".jsx", ".html":
		default:
			return nil
		}
		if info, err := d.Info(); err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 || strings.HasSuffix(path, ".d.ts") {
			return nil
		}
		if data, err := os.ReadFile(path); err == nil {
			rel, _ := filepath.Rel(dir, path)
			visit(rel, data)
		}
		return nil
	})
}

// authStepPageFiles are the files that serve a page at route.
func authStepPageFiles(route string) []string {
	page := strings.Trim(strings.SplitN(strings.SplitN(route, "?", 2)[0], "#", 2)[0], "/")
	if page == "" {
		return nil
	}
	files := []string{"static/" + page + ".html", "static/" + page + "/index.html", page + ".html"}
	if filepath.Ext(page) != "" {
		files = append(files, "static/"+page, page)
	}
	return files
}

// authStepPageServed reports whether one of them exists.
func authStepPageServed(dir, route string) bool {
	return slices.ContainsFunc(authStepPageFiles(route), func(file string) bool {
		st, err := os.Stat(filepath.Join(dir, filepath.FromSlash(file)))
		return err == nil && st.Mode().IsRegular()
	})
}

func (s *authSetup) served(route string) bool {
	return s.pages[route] != nil || authStepPageServed(s.dir, route)
}

// authSetupWarnings is every warning of this file, for the app in dir.
func authSetupWarnings(dir string, appYAML []byte, group *GroupConfig, access *AccessConfig, roles *RolesConfig, wsRooms []WSRoomRule) []CheckFinding {
	doc, _, err := parseAppConfigDocument(appYAML)
	if err != nil {
		return nil // the app.yaml validator reports it
	}
	design := designFromAppYAML(doc)
	if design == nil || len(design.Auth) == 0 {
		return nil
	}
	pages, partials, _ := LoadPages(dir)
	s := &authSetup{dir: dir, auth: design.Auth, pages: pages, paths: appAuthPaths(pages, design), group: group, access: access, roles: roles, wsRooms: wsRooms}
	s.source = authSourceUseOf(dir, pages, partials, []string{s.paths.VerifyOTP, s.paths.VerifyMFA, s.paths.ForgotPassword, s.paths.ResetPassword})

	var out []CheckFinding
	for _, msg := range slices.Concat(s.stepPages(), s.verification(), s.mfaRoles(), s.passkeysOff(), s.phoneSignup()) {
		out = append(out, CheckFinding{Severity: "warning", Source: "security", File: "app.yaml", Message: msg})
	}
	return append(out, s.codeFlows()...)
}

// stepPages names the steps a sign-in or a recovery sends a person to while
// the app has no page there.
func (s *authSetup) stepPages() []string {
	var out []string
	missing := func(route, who string) {
		if !s.served(route) && !s.source.handles[route] {
			out = append(out, fmt.Sprintf("app.yaml: no page serves %s (looked for %s), and %s. They stop there. Add the page: a new scaffold carries one, and api(at:\"auth.step_pages\") lists what its form posts.",
				route, strings.Join(authStepPageFiles(route), ", "), who))
		}
	}
	if s.on("otp") {
		missing(s.paths.VerifyOTP, "auth.otp sends every password sign-in there to enter the emailed or texted code")
	}
	if s.auth["require_mfa_for_roles"] != "" || s.source.enrollsMFA {
		missing(s.paths.VerifyMFA, "an account with an authenticator is sent there after its password")
	}
	if s.auth["password_reset"] != "false" && !s.on("oauth_only") && s.source.passwordForm {
		missing(s.paths.ForgotPassword, "a person who forgot their password has nowhere to ask for a reset link")
		missing(s.paths.ResetPassword, "every emailed reset link opens it")
	}
	return out
}

// verification names what an unverified address is kept from while nothing
// sends the mail that would verify it.
func (s *authSetup) verification() []string {
	if s.on("verify_email") || s.on("otp") || s.on("oauth_only") || s.auth["signup"] == "false" {
		return nil
	}
	if s.on("require_verified") {
		return []string{"app.yaml: auth.require_verified is on and nothing sends a verification mail, so every new password account is refused at sign-in. Set auth.verify_email: true (a link at sign-up) or auth.otp: true (a code at each sign-in)."}
	}
	var keyed []string
	if s.group != nil && emailKeyedColumn(s.group.UserField) {
		keyed = append(keyed, "groups.user_field: "+s.group.UserField)
	}
	if s.access != nil {
		for table, ops := range s.access.rules {
			for _, mode := range ops {
				if rule := parseMemberOf(mode); rule != nil && emailKeyedColumn(rule.UserCol) {
					keyed = append(keyed, fmt.Sprintf("access.%s: %s", table, mode))
				}
			}
		}
	}
	for _, room := range s.wsRooms {
		if room.Rule != nil && emailKeyedColumn(room.Rule.UserCol) {
			keyed = append(keyed, fmt.Sprintf("ws_rooms.%q", room.Pattern))
		}
	}
	if len(keyed) == 0 || s.source.resendVerify {
		return nil
	}
	slices.Sort(keyed)
	return []string{fmt.Sprintf("app.yaml: membership is keyed by email (%s) and counts only for a verified address, but nothing verifies one: a person added by email who signs up with a password never gets access. Turn on auth.verify_email.",
		strings.Join(slices.Compact(keyed), ", "))}
}

// mfaRoles names the listed roles that no account's own role can match.
// require_mfa_for_roles reads the account's role, never its role in a tenant.
func (s *authSetup) mfaRoles() []string {
	tenantRoles := s.group != nil && s.group.RoleField != ""
	founding := ""
	if s.group != nil && s.group.Bootstrap != nil {
		founding = s.group.Bootstrap.FoundingRole
	}
	var out []string
	for _, role := range strings.Split(s.auth["require_mfa_for_roles"], ",") {
		role = strings.TrimSpace(role)
		if role == "" || role == "*" || strings.EqualFold(role, "admin") || strings.EqualFold(role, "user") {
			continue
		}
		declared := false
		if s.roles != nil {
			for name := range s.roles.Roles {
				declared = declared || strings.EqualFold(name, role)
			}
		}
		switch {
		case founding != "" && strings.EqualFold(role, founding):
			out = append(out, fmt.Sprintf("app.yaml: auth.require_mfa_for_roles lists %q, which groups.bootstrap gives as a role inside a tenant. The setting reads the account's own role only, so a tenant's %s is not asked for a second factor. List \"*\" to ask everyone.", role, role))
		case s.roles != nil && !declared, s.roles == nil && tenantRoles:
			out = append(out, fmt.Sprintf("app.yaml: auth.require_mfa_for_roles lists %q, which is not a role declared under roles:. The setting reads the account's own role, never one from groups.role_field, so nobody is asked for a second factor by it. Use a declared role, or \"*\" to ask everyone.", role))
		}
	}
	return out
}

func (s *authSetup) passkeysOff() []string {
	if !s.on("oauth_only") || s.auth["passkeys"] != "" || !s.source.passkeys {
		return nil
	}
	return []string{"app.yaml: auth.oauth_only turns passkeys off, and the app's source uses them: every passkey call answers 404. Set auth.passkeys: true to keep both."}
}

func (s *authSetup) phoneSignup() []string {
	identifier, _ := canonicalAuthIdentifier(s.auth["identifier"])
	if identifier != "phone" || s.auth["signup"] == "false" || s.on("oauth_only") || !s.source.signupForm || s.source.phoneWord {
		return nil
	}
	return []string{"app.yaml: auth.identifier is phone and the sign-up form has no phone field. A sign-up without one is refused (\"phone is required\"), because the account could never sign in. Add an input named phone."}
}

// codeFlows names the flows that sign a person in with a code while a setting
// closes that way in.
func (s *authSetup) codeFlows() []CheckFinding {
	setting := ""
	switch {
	case s.on("oauth_only"):
		setting = "auth.oauth_only"
	case s.on("otp"):
		setting = "auth.otp"
	default:
		return nil
	}
	var out []CheckFinding
	for _, rel := range flowFilesFor(s.dir, "") {
		var file FlowFileGHA
		data, err := os.ReadFile(filepath.Join(s.dir, rel))
		if err != nil || yamlUnmarshal(data, &file) != nil {
			continue // the flow validator reports it
		}
		for _, job := range file.Jobs {
			if n := len(job.Steps); n > 0 && job.Steps[n-1].With["sign_in_code"] != nil {
				out = append(out, CheckFinding{Severity: "warning", Source: "security", File: rel,
					Message: fmt.Sprintf("this flow answers with sign_in_code, and %s: true in app.yaml makes every request to it answer 403. Remove %s, or remove the flow.", setting, setting)})
			}
		}
	}
	return out
}
