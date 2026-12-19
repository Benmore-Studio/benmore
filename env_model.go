package main

// Development and production share a logical app name. Only the
// instance subdomain carries the development suffix.

import (
	"fmt"
	"strings"
)

// AppEnv is the environment an app instance runs in.
type AppEnv string

const (
	// EnvProd is the production instance - the canonical app at
	// <sub>.<domain>. This is the default everywhere; an empty/absent
	// env string resolves to prod.
	EnvProd AppEnv = "prod"
	// EnvDev is the development instance - the sibling at
	// <sub>-dev.<domain> with its own data.db.
	EnvDev AppEnv = "dev"
)

// devSubdomainSuffix is appended to a logical (prod) subdomain to derive
// its dev sibling's subdomain. The leading hyphen is load-bearing: a prod
// subdomain is always "<base>-<6 char suffix>" (see randomSubdomainSuffix,
// whose alphabet contains no hyphen), so a prod subdomain can NEVER end in
// "-dev". That makes HasSuffix(sub, devSubdomainSuffix) an unambiguous test
// for "is this a dev instance" - there is no logical app whose own
// subdomain ends in -dev.
const devSubdomainSuffix = "-dev"

// Valid reports whether e is a recognized environment.
func (e AppEnv) Valid() bool {
	return e == EnvProd || e == EnvDev
}

// IsDev is a small readability helper.
func (e AppEnv) IsDev() bool { return e == EnvDev }

// String renders the env for logs/labels.
func (e AppEnv) String() string {
	if e == "" {
		return string(EnvProd)
	}
	return string(e)
}

// ParseEnv parses a CLI/MCP env argument. The empty string defaults to
// prod (so existing callers that pass nothing keep production behavior).
// Accepts a few friendly aliases; anything else is an error so a typo
// like "--env prdo" fails loudly instead of silently shipping to the
// wrong instance.
func ParseEnv(s string) (AppEnv, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "prod", "production":
		return EnvProd, nil
	case "dev", "development":
		return EnvDev, nil
	default:
		return "", fmt.Errorf("unknown environment %q (expected \"dev\" or \"prod\")", s)
	}
}

// InstanceSubdomain maps a logical (prod) subdomain + an env to the
// subdomain of the instance that serves it. prod is the identity case;
// dev appends the -dev suffix.
//
// It is idempotent on already-derived input: passing a subdomain that is
// already a dev subdomain together with EnvDev returns it unchanged, and
// any input together with EnvProd returns its logical (de-dev'd) form. So
// callers can pass either the logical subdomain or whatever subdomain they
// happen to hold without double-suffixing.
func InstanceSubdomain(logicalSub string, env AppEnv) string {
	base := LogicalSubdomain(logicalSub)
	if env == EnvDev {
		return base + devSubdomainSuffix
	}
	return base
}

// LogicalSubdomain returns the canonical (prod) subdomain for any instance
// subdomain - i.e. it strips a trailing -dev. Ownership and
// collaborators are keyed on this logical subdomain
// regardless of which instance a request names. Identity on a prod
// subdomain.
func LogicalSubdomain(instanceSub string) string {
	return strings.TrimSuffix(instanceSub, devSubdomainSuffix)
}

// devSuffixedLogicalApps returns the logical subdomains that
// break the invariant above by ending in -dev. The creation paths do not
// produce one (the random suffix has no hyphen). LogicalSubdomain maps such
// a name - its routing, ownership and per-app user - onto ANOTHER app
// ("shop-dev" resolves to "shop"), so the router reports these at startup.
func devSuffixedLogicalApps(logicalSubs []string) []string {
	var bad []string
	for _, s := range logicalSubs {
		if IsDevSubdomain(s) {
			bad = append(bad, s)
		}
	}
	return bad
}

// IsDevSubdomain reports whether an instance subdomain names the dev
// instance. Relies on the no-hyphen-in-suffix invariant documented on
// devSubdomainSuffix.
func IsDevSubdomain(instanceSub string) bool {
	return strings.HasSuffix(instanceSub, devSubdomainSuffix)
}

// resolveBuildEnv picks the environment for a build-loop operation
// (write_file, edit_file, push, logs, …). An explicitly-requested env always
// wins. With no request, the default is dev for an app that HAS a dev instance
// (devProvisioned), else prod - so a prod-only app's operations go to prod
// and a dev-mode app's edit loop defaults to its dev instance (the
// "benmore push -> dev" model). Pure logic so it unit-tests anywhere.
func resolveBuildEnv(requested string, devProvisioned bool) (AppEnv, error) {
	if strings.TrimSpace(requested) != "" {
		return ParseEnv(requested)
	}
	if devProvisioned {
		return EnvDev, nil
	}
	return EnvProd, nil
}

// EnvOfSubdomain returns the environment a given instance subdomain serves.
func EnvOfSubdomain(instanceSub string) AppEnv {
	if IsDevSubdomain(instanceSub) {
		return EnvDev
	}
	return EnvProd
}
