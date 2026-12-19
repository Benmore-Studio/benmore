//go:build !cli

package main

// Connector switches are shared by local serving and hosted commands.
// State changes are serialized in the process that owns the app.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

const (
	// appMCPControlTimeout bounds one action, enrollment included. A caller
	// hanging up must not abandon an enrollment half way, so the action does
	// not inherit the request context.
	appMCPControlTimeout = 90 * time.Second
)

type appMCPConnectorRequest struct {
	Action string `json:"action"` // status, enable or disable
	Writes bool   `json:"writes"`
	// Export and Publication identify which reserved capability switch is
	// being controlled. enable sets selected switches; disable clears them.
	Export      bool `json:"export"`
	Publication bool `json:"publication"`
	// Revoke, with disable, also rotates the read epoch, invalidating every
	// connector grant and token. Plain disable is a pause.
	Revoke bool `json:"revoke"`
	// AutoApprove, with enable --writes, turns grant-consented auto-approval
	// on (with a fresh epoch); with disable it turns only auto-approval off.
	AutoApprove bool `json:"auto_approve,omitempty"`
}

// appMCPConnectorStatus is the owner-visible switch state. It never carries
// the epochs, which are the credentials connector calls compare against.
type appMCPConnectorStatus struct {
	AuthorityConfigured bool `json:"authority_configured"`
	Exposed             bool `json:"exposed"`
	ApprovedWrites      bool `json:"approved_writes"`
	AutoApprove         bool `json:"auto_approve"`
	ExternalExport      bool `json:"external_export"`
	PublicPublication   bool `json:"public_publication"`
	ManifestPresent     bool `json:"manifest_present"`
	ManifestValid       bool `json:"manifest_valid"`
	CommandTools        int  `json:"command_tools"`
	// GrantApprovalTools counts command tools declared approval: grant, the
	// only ones auto-approval can apply.
	GrantApprovalTools int `json:"grant_approval_tools"`
	// Enrollment is none, pending, active, stale (active for an older owner
	// epoch; enable --writes re-enrolls it), changed (active, but the reviewed
	// commands now read or write a different set of tables; enable --writes
	// re-enrolls it), retired (ledger removed when the connector was disabled;
	// enable --writes re-enrolls it), out_of_order (active, but another trigger
	// on an enrolled table fires before its revision triggers, so inserts that
	// trigger rewrites fail and verification refuses the enrollment; enable
	// --writes or a reload puts them first) or unavailable.
	Enrollment string `json:"revision_enrollment"`
	// ApprovedWritesOffReason is set while a restart's suspension of approved
	// writes is still recorded and writes did not resume (changed reviewed
	// digests, stale review, unverified enrollment), or after a hot reload of
	// this process turned writes or auto-approve off and the owner has not
	// changed a switch since. Fixed phrase.
	ApprovedWritesOffReason string `json:"approved_writes_off_reason,omitempty"`
	// Problem is a fixed phrase, never raw error text or a filesystem path.
	Problem string `json:"problem,omitempty"`
}

func appMCPConnectorStatusFor(ctx context.Context, app *App) (st appMCPConnectorStatus) {
	app.mu.RLock()
	withheld := app.mcpWithheld != ""
	app.mu.RUnlock()
	if withheld {
		defer func() {
			st.ManifestPresent = true
			if st.Problem == "" {
				st.Problem = "mcp.yaml's review does not match the current source, so the connector is off; review the source, run `benmore mcp review <appdir> --reviewed` and push mcp.yaml"
			}
		}()
	}
	st = appMCPConnectorStatus{AuthorityConfigured: os.Getenv("BENMORE_MCP_AUTHORITY_DIR") != "", Enrollment: "unavailable"}
	if generation := snapshotAppMCPGeneration(app); generation != nil && generation.manifest != nil {
		st.ManifestPresent = true
		st.ManifestValid = validateAppMCPWriteManifest(app.Dir, generation.manifest) == nil
		for _, tool := range generation.manifest.Tools {
			if tool.Handler.Kind == "flow" && tool.Handler.Operation == "command" {
				st.CommandTools++
				if tool.Approval == "grant" {
					st.GrantApprovalTools++
				}
			}
		}
	}
	if !st.AuthorityConfigured {
		st.Problem = "connector authority directory is not configured for this instance"
		return st
	}
	state, err := currentAppMCPEpoch(app.Dir)
	if os.IsNotExist(err) {
		st.Enrollment = "none"
		return st
	}
	if err != nil {
		st.Problem = "connector authority state is unreadable"
		return st
	}
	st.Exposed, st.ExternalExport, st.PublicPublication = state.Exposed, state.ExternalExport, state.PublicPublication
	st.ApprovedWrites = state.Version == 2 && state.ApprovedWrites != nil && *state.ApprovedWrites
	st.AutoApprove = st.ApprovedWrites && state.AutoApprove
	_, release, lease, err := acquireAppMCPWritePolicy(ctx, app.Dir)
	if err != nil {
		st.Problem = "revision enrollment state is unreadable"
		return st
	}
	defer release()
	switch enrollment, err := readAppMCPRevisionEnrollment(lease); {
	case os.IsNotExist(err):
		st.Enrollment = "none"
	case err != nil:
		st.Problem = "revision enrollment record is invalid"
	case enrollment.State == "pending":
		st.Enrollment = "pending"
	case enrollment.State == "retired":
		st.Enrollment = "retired"
	case enrollment.OwnerEpoch != state.Epoch:
		st.Enrollment = "stale"
	case appMCPRevisionUniverseChanged(ctx, app, snapshotAppMCPGeneration(app), enrollment):
		st.Enrollment = "changed"
	case appMCPRevisionTriggersOutOfOrder(ctx, app.DB, enrollment.TableNames):
		st.Enrollment = "out_of_order"
		st.Problem = "another trigger on an enrolled table fires before its revision triggers, so inserts that trigger rewrites fail; run enable --writes or reload the app to put the revision triggers first"
	default:
		st.Enrollment = "active"
	}
	st.ApprovedWritesOffReason = appMCPWritesOffReason(st, state, snapshotAppMCPGeneration(app), withheld, app.mcpWritesOffByReload.Load())
	return st
}

// appMCPConnectorApply runs one owner switch change. enable turns exposure on
// (and, with writes, enrolls revisions and turns approved writes on); disable
// with writes only turns writes off; disable is a PAUSE: both off, grants and
// tokens survive a later enable; disable with revoke also rotates the read
// epoch, invalidating every connector grant and token, and deletes every
// user's stored external connection credential. Turning writes off
// rotates the write epoch, so an approved but uncommitted operation can never
// run, including after a later re-enable; stored operations, approvals and
// audit rows are left in place.
func appMCPConnectorApply(ctx context.Context, app *App, req appMCPConnectorRequest) (err error) {
	defer func() {
		if err == nil && app != nil {
			// The owner has set the switches since: a reload no longer
			// explains their state.
			app.mcpWritesOffByReload.Store(0)
		}
	}()
	action, writes := req.Action, req.Writes
	if os.Getenv("BENMORE_MCP_AUTHORITY_DIR") == "" {
		return errors.New("connector authority directory is not configured for this instance")
	}
	if req.Revoke && (action != "disable" || writes || req.Export || req.Publication || req.AutoApprove) {
		return errors.New("revoke applies to a full disable only")
	}
	if req.AutoApprove && action == "enable" && !writes {
		return errors.New("auto-approve requires --writes")
	}
	switch {
	case action == "disable" && req.Revoke:
		_, err := updateAppMCPEpochContext(ctx, app.Dir, false, true, false)
		// The upstream credentials users stored for its connections go too,
		// even if the epoch could not rotate: revoke only removes access.
		_, purgeErr := purgeAppMCPConnectionCredentials(ctx, app.DB, nil)
		return errors.Join(appMCPRetireAfterDisable(ctx, app, appMCPNothingToDisable(app, err)), purgeErr)
	case action == "disable" && (req.Export || req.Publication || req.AutoApprove):
		if writes {
			if _, err := setAppMCPApprovedWritesContext(ctx, app.Dir, false); err != nil {
				return err
			}
		}
		_, err := mutateAppMCPEpochContext(ctx, app.Dir, nil, false, false, func(state *appMCPEpochState) error {
			if req.AutoApprove && state.Version == 2 {
				// Rotate even when already off: disabling is always a fresh epoch.
				state.AutoApprove = false
				var rotateErr error
				if state.AutoApproveEpoch, rotateErr = rotateAppMCPCapabilityEpoch(); rotateErr != nil {
					return rotateErr
				}
			}
			if req.Export {
				state.ExternalExport = false
				var rotateErr error
				state.ExternalExportEpoch, rotateErr = rotateAppMCPCapabilityEpoch()
				if rotateErr != nil {
					return rotateErr
				}
			}
			if req.Publication {
				state.PublicPublication = false
				var rotateErr error
				state.PublicPublicationEpoch, rotateErr = rotateAppMCPCapabilityEpoch()
				if rotateErr != nil {
					return rotateErr
				}
			}
			return nil
		})
		return appMCPNothingToDisable(app, err)
	case action == "disable" && writes:
		_, err := setAppMCPApprovedWritesContext(ctx, app.Dir, false)
		return appMCPNothingToDisable(app, err)
	case action == "disable":
		_, err := updateAppMCPEpochContext(ctx, app.Dir, false, false, false)
		return appMCPRetireAfterDisable(ctx, app, appMCPNothingToDisable(app, err))
	case action != "enable":
		return fmt.Errorf("unknown action %q", action)
	}
	generation := snapshotAppMCPGeneration(app)
	if generation == nil || generation.manifest == nil {
		app.mu.RLock()
		withheld := app.mcpWithheld != ""
		app.mu.RUnlock()
		if withheld {
			return errors.New("mcp.yaml's review does not match the current source, so the connector is off; review the source, run `benmore mcp review <appdir> --reviewed` and push mcp.yaml before enabling")
		}
		return errors.New("no reviewed mcp.yaml is loaded; nothing to expose")
	}
	if !writes {
		exposed := true
		_, err := mutateAppMCPEpochContext(ctx, app.Dir, &exposed, false, true, func(state *appMCPEpochState) error {
			if req.Export {
				state.ExternalExport = true
				var rotateErr error
				state.ExternalExportEpoch, rotateErr = rotateAppMCPCapabilityEpoch()
				if rotateErr != nil {
					return rotateErr
				}
			}
			if req.Publication {
				state.PublicPublication = true
				var rotateErr error
				state.PublicPublicationEpoch, rotateErr = rotateAppMCPCapabilityEpoch()
				if rotateErr != nil {
					return rotateErr
				}
			}
			return nil
		})
		return err
	}
	if err := validateAppMCPWriteManifest(app.Dir, generation.manifest); err != nil {
		return fmt.Errorf("manifest check failed: %w", err)
	}
	commands, grantTools := 0, 0
	for _, tool := range generation.manifest.Tools {
		if tool.Handler.Kind == "flow" && tool.Handler.Operation == "command" {
			commands++
			if tool.Approval == "grant" {
				grantTools++
			}
		}
	}
	if commands == 0 {
		return errors.New("manifest declares no command tools; approved writes stay off")
	}
	if req.AutoApprove && grantTools == 0 {
		return errors.New("manifest declares no command tool with approval: grant; nothing to auto-approve, so no switch changed")
	}
	wasExposed := false
	if state, err := currentAppMCPEpoch(app.Dir); err == nil {
		wasExposed = state.Exposed
	} else if !os.IsNotExist(err) {
		return err
	}
	exposed := true
	if _, err := mutateAppMCPEpochContext(ctx, app.Dir, &exposed, false, true, func(state *appMCPEpochState) error {
		if req.Export {
			state.ExternalExport = true
			var rotateErr error
			state.ExternalExportEpoch, rotateErr = rotateAppMCPCapabilityEpoch()
			if rotateErr != nil {
				return rotateErr
			}
		}
		if req.Publication {
			state.PublicPublication = true
			var rotateErr error
			state.PublicPublicationEpoch, rotateErr = rotateAppMCPCapabilityEpoch()
			if rotateErr != nil {
				return rotateErr
			}
		}
		return nil
	}); err != nil {
		return err
	}
	err = appMCPEnrollAndEnableWrites(ctx, app, generation)
	if err == nil && req.AutoApprove {
		// After writes are on: enabling writes rotates the write epoch, which
		// ends auto-approval. The new switch always gets a fresh epoch.
		if _, autoErr := setAppMCPAutoApproveContext(ctx, app.Dir, true); autoErr != nil {
			return fmt.Errorf("approved writes are on, auto-approval stays off: %w", autoErr)
		}
	}
	if err != nil && !wasExposed {
		// Refusing must not leave a read-only connector live that the owner
		// did not ask for. The caller's deadline may be what failed, so the
		// rollback gets its own.
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, rollback := updateAppMCPEpochContext(rollbackCtx, app.Dir, false, false, false); rollback != nil {
			err = errors.Join(err, errors.New("could not restore exposure off"))
		}
	}
	return err
}

// appMCPRetireAfterDisable removes the revision ledger once exposure is off
// (retireAppMCPRevisionLedger). The disable has already applied, so a failure
// is logged, not returned; start-up retries it.
func appMCPRetireAfterDisable(ctx context.Context, app *App, disableErr error) error {
	if disableErr != nil {
		return disableErr
	}
	generation := snapshotAppMCPGeneration(app)
	if _, err := retireAppMCPRevisionLedger(ctx, app, generation != nil && generation.manifest != nil); err != nil {
		log.Printf("MCP revision ledger: could not remove the ledger after disable: %v", err)
	}
	return nil
}

// appMCPNothingToDisable turns an update failure into success ONLY when the
// authority root is present and valid and just this app's state file is
// missing (nothing was ever enabled, so no grant can exist). A missing or
// unusable root is a failure: a revoke must never report success unchecked.
func appMCPNothingToDisable(app *App, err error) error {
	if err == nil || !os.IsNotExist(err) {
		return err
	}
	root, key, rootErr := appMCPAuthorityRoot(app.Dir)
	if rootErr != nil {
		return errors.New("connector authority is unavailable")
	}
	defer root.Close()
	if _, statErr := root.Lstat(key + ".json"); os.IsNotExist(statErr) {
		return nil
	}
	return err
}

// Each helper acquires and releases its own policy lease; they cannot nest.
// An enrollment recorded for an older owner epoch (after a revoke or a
// restore) is re-enrolled; one stuck pending needs an operator.
func appMCPEnrollAndEnableWrites(ctx context.Context, app *App, generation *appMCPRuntimeGeneration) error {
	// Loads keep the revision triggers first; this repairs an order a load did
	// not. It recreates them with the same text, so the enrollment stays valid.
	if err := reseatAppMCPRevisionTriggersDB(ctx, app.DB); err != nil {
		return fmt.Errorf("put revision triggers first: %w", err)
	}
	_, release, lease, err := acquireAppMCPWritePolicy(ctx, app.Dir)
	if err != nil {
		return err
	}
	state, stateErr := lease.read()
	enrollment, readErr := readAppMCPRevisionEnrollment(lease)
	release()
	if stateErr != nil {
		return errors.New("connector authority state is unreadable")
	}
	switch {
	case os.IsNotExist(readErr):
		if _, err := initializeAppMCPRevisionEnrollment(ctx, app, generation); err != nil {
			return fmt.Errorf("revision enrollment failed: %w", err)
		}
	case readErr != nil:
		return errors.New("revision enrollment record is unusable; an operator must repair it before approved writes can be enabled")
	case enrollment.State == "pending":
		return errors.New("revision enrollment is pending from an interrupted attempt; an operator must repair it before approved writes can be enabled")
	case enrollment.State == "retired" || enrollment.OwnerEpoch != state.Epoch || appMCPRevisionUniverseChanged(ctx, app, generation, enrollment):
		// A reviewed change to which tables the commands read or write (a new
		// command, a removed model) leaves the enrollment covering the old set;
		// verification refuses it ("universe changed; explicit repair is
		// required"). The owner's enable --writes is that explicit repair, as
		// it is for a stale epoch.
		if _, err := repairAppMCPRevisionEnrollment(ctx, app, generation); err != nil {
			return fmt.Errorf("revision re-enrollment failed: %w", err)
		}
	}
	if _, err := enableAppMCPRevisionEnrolledWrites(ctx, app, generation); err != nil {
		return fmt.Errorf("approved writes stay off: %w", err)
	}
	return nil
}

var appMCPControlLocks sync.Map // canonical app path -> *sync.Mutex

// lockAppMCPControl serializes enable and disable (apply plus audit) per app,
// keyed like the policy gate, so concurrent requests cannot interleave a
// rollback with another change however the app directory is spelled.
func lockAppMCPControl(dir string) (unlock func()) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	mu, _ := appMCPControlLocks.LoadOrStore(canonicalDBPath(dir), &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

var appMCPControlPathText = regexp.MustCompile(`\S*/\S*|\d{1,3}(\.\d{1,3}){3}\S*`)

// appMCPControlText is error text safe to return: any token containing a
// slash (filesystem paths, URLs) or starting with an IPv4 address (a loopback
// host:port) is removed.
func appMCPControlText(err error) string {
	return appMCPControlPathText.ReplaceAllString(err.Error(), "<path>")
}

// appMCPConnectorAudit records who changed which switch from what to what.
// Only booleans are recorded, never an epoch.
func appMCPConnectorAudit(app *App, subject string, req appMCPConnectorRequest, before, after appMCPConnectorStatus, applyErr error) error {
	view := func(st appMCPConnectorStatus) map[string]any {
		return map[string]any{"exposed": st.Exposed, "approved_writes": st.ApprovedWrites, "auto_approve": st.AutoApprove, "external_export": st.ExternalExport, "public_publication": st.PublicPublication}
	}
	oldValues, newValues := view(before), view(after)
	newValues["action"], newValues["writes_flag"], newValues["export_flag"], newValues["publication_flag"], newValues["revoke"] = req.Action, req.Writes, req.Export, req.Publication, req.Revoke
	newValues["auto_approve_flag"] = req.AutoApprove
	if applyErr != nil {
		newValues["refused"] = appMCPControlText(applyErr)
	}
	oldJSON, _ := json.Marshal(oldValues)
	newJSON, _ := json.Marshal(newValues)
	return insertAuditRowChecked(app.DB, "mcp_connector_switch", "mcp_connector", "", &Session{Email: subject}, string(oldJSON), string(newJSON))
}
