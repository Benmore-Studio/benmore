//go:build !cli

package main

// Scoped credentials on flows.
//
// A scoped credential (scopedCredential: an API token or Bearer session
// minted with explicit scopes, a connector grant) is narrowed by auto-CRUD
// table by table. A flow has no table of its own, so the only scope it can
// ask for is the permissions: it declares.
//
// The rule: a scoped credential acts as its user in a flow only through the
// flow's permissions:. With
// BENMORE_PLATFORM_SCOPED_FLOWS_REQUIRE_PERMISSIONS=1 an auth-required or
// role: flow without them refuses it (403), a public or auth: optional flow
// runs for it as for an anonymous caller, scheduling refuses such a flow and
// /_internal/flows.json leaves it out. Without the switch the call runs and
// the app log names the flow, at most once per app and flow every ten
// minutes. Unscoped credentials and ordinary sign-ins are never affected.

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// scopedFlowsRequirePermissionsEnv is the operator's switch that enforces
// the rule. BENMORE_PLATFORM_* keys are platform-reserved
// (tenantReservedEnvKey): no app can store one in its environment, a stored
// one is dropped when an app's environment is written, and env.yaml values
// never reach the process environment.
const scopedFlowsRequirePermissionsEnv = "BENMORE_PLATFORM_SCOPED_FLOWS_REQUIRE_PERMISSIONS"

func scopedFlowsRequirePermissions() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(scopedFlowsRequirePermissionsEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// scopedCredentialFlowRefusal is the 403 a scoped credential gets, with the
// switch on, from an auth-required or role: flow that declares no
// permissions: the flow has no scope a narrowed token could have been minted
// for.
const scopedCredentialFlowRefusal = "this credential is limited to the scopes it was issued with, and this flow declares no permissions: a scoped API token or session can call an auth-required flow only when the flow lists on.request.permissions within its scopes. Declare permissions: on the flow, or call it with an unscoped credential"

// scopedFlowUnpermitted reports whether session is a scoped credential
// reaching flow, which declares no permissions:. Callers decide by
// scopedFlowsRequirePermissions whether to refuse it or note it
// (logScopedFlowWithoutPermissions).
func scopedFlowUnpermitted(flow *Flow, session *Session) bool {
	return flow != nil && len(flow.Permissions) == 0 && scopedCredential(session)
}

// scopedFlowWithoutPermissionsLogged throttles logScopedFlowWithoutPermissions per app and flow.
var scopedFlowWithoutPermissionsLogged sync.Map // app dir + "\x00" + flow name -> time.Time

const scopedFlowLogInterval = 10 * time.Minute

// logScopedFlowWithoutPermissions notes, at most once per app and flow every ten
// minutes, a scoped credential that ran flow with the switch off.
// anonymousWithSwitch is true for a public or optional flow, which with the
// switch on runs for such a credential as for an anonymous caller.
func logScopedFlowWithoutPermissions(app *App, flow *Flow, session *Session, anonymousWithSwitch bool) {
	if app == nil || flow == nil || session == nil {
		return
	}
	key := app.Dir + "\x00" + flow.Name
	now := time.Now()
	if last, ok := scopedFlowWithoutPermissionsLogged.Load(key); ok && now.Sub(last.(time.Time)) < scopedFlowLogInterval {
		return
	}
	scopedFlowWithoutPermissionsLogged.Store(key, now)
	withSwitch := "Where the server requires flow permissions for scoped credentials, this call answers 403"
	if anonymousWithSwitch {
		withSwitch = "Where the server requires flow permissions for scoped credentials, the flow runs for such a credential as for an anonymous caller (no user_id bound)"
	}
	log.Printf("flow %s [%s]: a scoped API token or session (scopes %q) ran it as its full account, and the flow declares no permissions:. %s. To hold the credential to its scopes here, declare on.request.permissions: [<the scopes its callers' tokens carry>] on the flow, or have the integration use an unscoped (*) credential (api(at:\"flows\") permissions)",
		flow.Name, filepath.Base(app.Dir), session.CredentialScopes, withSwitch)
}
