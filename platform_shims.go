//go:build !cli && !platform

package main

// platform_shims.go is the open-source framework seam. It is compiled ONLY
// in the framework server build (!cli && !platform) - the build that omits
// every platform-tagged file. It provides two things the always-compiled
// framework runtime references:
//
//  1. Real implementations of small, generic helpers that a build with the
//     platform tag takes from platform-tagged files (clientIP, protoOf, …).
//     This file is excluded there, so there is no duplicate symbol. The
//     implementations are kept byte-identical on purpose.
//
//  2. No-op / nil stubs for genuinely platform-only features (the platform
//     dashboard user sync). Every framework
//     call site already guards on the zero value these return ("platform
//     absent"), so the framework degrades cleanly to single-app behavior.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

// ---- generic helpers (mirrors of the platform-build originals) ----

// clientIP returns the request's client address. No router exists in this
// edition, so its X-Benmore-App marker is never trusted; see client_ip.go.
func clientIP(r *http.Request) string {
	return resolveClientIP(r, false)
}

// protoOf returns the public-facing scheme, proxy-correct.
func protoOf(r *http.Request) string {
	return normalizedRequestProto(r)
}

// isInternalTable reports whether a table is a framework-internal table that
// should be hidden from app introspection.
func isInternalTable(name string) bool {
	internal := map[string]bool{
		"_benmore_sessions":        true,
		"_benmore_idempotency":     true,
		"_benmore_locks":           true,
		"_benmore_jobs":            true,
		"_benmore_context_nodes":   true,
		"_benmore_context_edges":   true,
		"_benmore_request_log":     true,
		"_benmore_login_attempts":  true,
		"_benmore_password_resets": true,
		"_benmore_api_tokens":      true,
		"_benmore_custom_fields":   true,
		"_benmore_read_audit":      true,
		"_benmore_usage":           true,
		"_benmore_draft_capture":   true,
		"_benmore_events":          true,
		"_benmore_analytics":       true,
		"_benmore_visitors":        true,
		"_benmore_funnels":         true,
		"_benmore_security_scans":  true,
	}
	return internal[name]
}

// generateAPIToken mints a random opaque API token.
func generateAPIToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return "bm_" + hex.EncodeToString(b)
}

// hashAPIToken returns the SHA-256 hex of a token for at-rest storage.
func hashAPIToken(plaintext string) string {
	if plaintext == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// ---- platform-only feature stubs (no-op / nil = "platform absent") ----

// platformDomain is the hosting apex domain (e.g. apps.example.com); empty here.
var platformDomain string

// HostPlatform is the multi-tenant in-process host. It never exists in a
// single-app framework deployment; the framework only nil-checks the global
// (e.g. server.go's CSP frame-ancestors branch), never dereferences it.
type HostPlatform struct{}

var hostPlatform *HostPlatform

func platformAppEnv(dir string) (map[string]string, error) { return nil, nil }

// syncPlatformUserFromDashboard mirrors an app login into the platform users
// table. No platform → no-op.
func syncPlatformUserFromDashboard(app *App, email, passwordHash string) {}

// syncPlatformUserFromOAuth mirrors an OAuth sign-in into the platform users
// table. No platform → no-op.
func syncPlatformUserFromOAuth(app *App, email string) {}

// platformDashboardApp reports whether app is the platform dashboard app.
// Without the platform engine no app is.
func platformDashboardApp(app *App) bool { return false }

// platformSignupRefusal is why the platform dashboard app may not create an
// account for email. No platform → never.
func platformSignupRefusal(app *App, email string) string { return "" }

// platformEmailProved records an email proof made on the dashboard app. No
// platform → no-op.
func platformEmailProved(app *App, email string, passwordProved bool) {}

// platformPasswordChanged mirrors a dashboard password change or reset and
// revokes platform credentials. No platform → no-op.
func platformPasswordChanged(app *App, email, passwordHash string, emailProved bool) {}

// platformAccountDeleted revokes platform credentials of a deleted dashboard
// account. No platform → no-op.
func platformAccountDeleted(app *App, email string) {}

// handlePlatformAccountDeletion is the hosted dashboard's Delete account.
// Unreachable here: platformDashboardApp is false for every app.
func handlePlatformAccountDeletion(w http.ResponseWriter, r *http.Request, app *App) {
	http.NotFound(w, r)
}

func registerHostedDashboardRoutes(mux appRouteRegistrar, app *App) {}

// loadAppBuildState loads an app's build state from the platform DB. No
// platform → no-op (App.BuildSeconds stays zero).
func loadAppBuildState(app *App, subdomain string) {}

// StartWALShipper is a platform durability feature. Framework/cloud builds
// keep local WAL maintenance only.
func StartWALShipper(app *App) {}

// checkStorageCap enforces a per-app storage quota. Quotas are a hosting/
// platform concern; the framework never caps a self-hosted app's storage, so
// this is a no-op (never blocked).
func checkStorageCap(app *App, projectedBytes int64) (string, bool) { return "", false }

// refuseRouterTenantData is the hosted router's tenant-data lock.
// Framework and cloud builds have no router.
func refuseRouterTenantData(path string) error { return nil }

// storageLimitRemedy follows a storage refusal. Without plan limits the only
// way to reach one is a full disk.
func storageLimitRemedy() string { return "Delete data or free disk space, then retry." }

// oauthMintCLIToken issues a hosted-platform CLI login after OAuth. There
// is no platform here, so it never issues a token - OAuth just creates the
// session and falls through to the normal redirect.
func oauthMintCLIToken(w http.ResponseWriter, r *http.Request, app *App, session *Session, cliPort string) bool {
	return false
}

// A standalone app has no hosted router to authenticate forwarded headers.
func routerMarkerTrusted(*http.Request) bool { return false }
func routerMarkerSigned(*http.Request) bool  { return false }

// dashboardIdentityFromRouter resolves the platform dashboard's caller from
// the platform router when the router owns its sign-in. No platform → the
// app resolves its own sessions.
func dashboardIdentityFromRouter(app *App, r *http.Request) (*Session, bool) { return nil, false }

// dashboardUsesRouterIdentity reports whether app is the dashboard with its
// sign-in owned by the platform router. No platform → never.
func dashboardUsesRouterIdentity(app *App) bool { return false }

// dashboardFlowWriteRefusal refuses a dashboard flow's write to credential
// tables the platform router owns. No platform → nothing is refused.
func dashboardFlowWriteRefusal(app *App, query string) error { return nil }

// platformPageSession reports the embedded dashboard's browser session, which
// a page still renders for although it carries a scope marker
// (page_scoped_credentials.go). No platform → no such session.
func platformPageSession(app *App, session *Session) bool { return false }

func wrapHostedOperations(next http.Handler, _ *App) http.Handler { return next }

func registerAppMCPConnectorControl(appRouteRegistrar, *App) {}

func (cgroupFS) defaultMemoryPercent(fallback int) int { return fallback }
