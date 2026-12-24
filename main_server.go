//go:build !cli

package main

// Server commands are omitted from CLI-only binaries.

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

// serverDispatch handles the framework's local commands (new, serve).
// Returns true when it ran the command, false otherwise (so main.go falls
// through to the unknown-command error).
func serverDispatch(cmd string) bool {
	switch cmd {
	case "new":
		runServerNew()
		return true
	case "serve":
		runServerServe()
		return true
	case "test":
		runServerTest()
		return true
	}
	// host / router / migrate-media are platform commands; they
	// live behind the `platform` build tag. In the open-source framework
	// build dispatchPlatformServer is a stub that returns false, so the
	// only server command is `serve` - run one app on one port.
	return dispatchPlatformServer(cmd)
}

// runServerTest is `benmore test`. It runs on a disposable copy of the app's
// source (runServerTestsOnCopy), so the workspace is never written. A run that
// cannot reach the tests still prints a result with a SUMMARY entry, which
// --json consumers read as "nothing ran".
func runServerTest() {
	dir, mode, asJSON, err := parseServerTestArgs()
	if err != nil {
		if hasFlag("json") {
			printTestResults(testSetupFailure(nil, "arguments", err), true)
		}
		fmt.Fprintf(os.Stderr, "Usage: benmore test [dir] [--app|--framework] [--json] [--trace]\n%s\n", err)
		os.Exit(1)
	}
	enableFlowTrace()
	results, setupErr := runServerTestsOnCopy(dir, mode)
	printTestResults(results, asJSON)
	if setupErr != nil {
		fmt.Fprintf(os.Stderr, "test: %s\n", setupErr)
	}
	if !testResultsPassed(results) {
		os.Exit(1)
	}
}

func parseServerTestArgs() (dir, mode string, asJSON bool, err error) {
	pos := cliPositionalArgs()
	if len(pos) > 1 {
		return "", "", false, fmt.Errorf("expected at most one app directory, got %d", len(pos))
	}
	if hasFlag("app") && hasFlag("framework") {
		return "", "", false, fmt.Errorf("--app and --framework are mutually exclusive")
	}
	if len(pos) == 1 {
		dir = pos[0]
		if abs, absErr := filepath.Abs(dir); absErr == nil {
			dir = abs
		}
	} else {
		dir, _ = os.Getwd()
	}
	if !hasLocalAppSource(dir) {
		return "", "", false, errNoLocalAppSource
	}
	switch {
	case hasFlag("app"):
		mode = "app"
	case hasFlag("framework"):
		mode = "framework"
	default:
		mode = "all"
	}
	return dir, mode, hasFlag("json"), nil
}

func loadAppForServerTests(dir string) (*App, error) {
	if err := resetServerTestDatabase(dir); err != nil {
		return nil, err
	}
	oldTestBoot, hadTestBoot := os.LookupEnv("BENMORE_TEST_BOOT")
	_ = os.Setenv("BENMORE_TEST_BOOT", "1")
	defer func() {
		if hadTestBoot {
			_ = os.Setenv("BENMORE_TEST_BOOT", oldTestBoot)
		} else {
			_ = os.Unsetenv("BENMORE_TEST_BOOT")
		}
	}()
	// Nothing a test run reports reaches the developer's Sentry or Slack.
	return loadAppWithOptions(dir, appLoadOptions{noErrorDelivery: true})
}

func resetServerTestDatabase(dir string) error {
	// A test load ALWAYS deletes data.db for a clean run. `benmore test` and
	// `benmore verify` load a disposable copy of the source (copyTestSource),
	// which has no .benmore/, so this never meets a real app. It stays a
	// backstop: a directory with .benmore/ holds an app's state - a hosted app
	// instance, a workspace an app was served or deployed from - and its
	// data.db is not deleted unless the operator opts in with
	// BENMORE_TEST_RESET=1.
	if _, err := os.Stat(filepath.Join(dir, ".benmore")); err == nil && os.Getenv("BENMORE_TEST_RESET") != "1" {
		return fmt.Errorf("refusing to reset data.db in %s: .benmore/ holds this app's state (a deployed app or a linked workspace); benmore test runs on a copy of the source instead. Set BENMORE_TEST_RESET=1 to override", filepath.Base(dir))
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := filepath.Join(dir, "data.db"+suffix)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("reset %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func runServerNew() {
	args := os.Args[2:]
	if len(args) == 1 && args[0] == "--list" {
		fmt.Print(starterList())
		return
	}
	dir, key, err := newAppArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "benmore new:", err)
		fmt.Fprint(os.Stderr, usageForError(commandUsage("new")))
		os.Exit(2)
	}
	out, err := createStarter(dir, key)
	if err != nil {
		log.Fatalf("benmore new: %s", err)
	}
	fmt.Print(out)
}

// Check exactly the absolute path the writer uses. An empty directory may
// already be a git repository. Its basename also names the default app.
func scaffoldTargetDir(dir string) (string, error) {
	target, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		return target, nil
	} else if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(target)
	if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() != ".git" && e.Name() != ".DS_Store" }) {
		return "", fmt.Errorf("%s already exists and is not an empty directory", dir)
	}
	return target, nil
}

// scaffoldNextSteps is what `benmore new` prints after it writes the app: the
// commands this edition runs next, and nothing it does not have. The
// framework edition has no development mode, so it names no local address
// (the scaffolded AGENTS.md says there is no localhost development mode).
func scaffoldNextSteps(absDir string) string {
	if editionName == "framework" {
		return fmt.Sprintf("Created %s\n\nNext:\n  benmore test %s\n  benmore serve %s --port 8080\n\n`benmore test` runs the generated tests and tests/*.yaml on a copy of the source.\n`benmore serve` is the self-hosted runtime, not a development mode: run it as a\nservice and open the app at the address your deployment gives that port.\nAGENTS.md in the new directory describes the runtime; `benmore docs build` is the guide.\n", absDir, scaffoldPath(absDir), scaffoldPath(absDir))
	}
	return fmt.Sprintf("Created %s\n\nNext:\n  cd %s\n  benmore check --local .\n  benmore deploy . --env dev\n  benmore open .\n\nOptional app connector: after deploying, pull the complete source before authoring and reviewing mcp.yaml. See `benmore docs connector`.\n", absDir, scaffoldPath(absDir))
}

// bootCheckApplies reports whether startup runs the full source check. A
// hosted app's files passed the write gate when they were written, and the
// check (a second app load plus a parse of every static/ and src/ script)
// runs before the app serves anything, inside the process's memory and CPU
// limits, where a large script bundle could keep the app from starting.
func bootCheckApplies() bool {
	return !hostedTenantProcess()
}

// startServedApp is the start of a served process: the boot check, the start-up
// load and the one-shot resume of approved connector writes, in that order.
// Tests restart through it so they cannot skip a step the real process takes.
func startServedApp(dir string) (*App, error) {
	// Run the unified validators before boot. A hosted app's write-time
	// gate catches broken flows / malformed YAML; a self-hosted `serve`
	// has no write gate, so without this a broken
	// `INSERT…SELECT…ON CONFLICT` flow would load silently. Findings are
	// printed; the check itself never stops the boot.
	if bootCheckApplies() {
		serveBootCheck(dir)
	}
	app, err := loadAppWithOptions(dir, appLoadOptions{startup: true})
	if err != nil {
		return nil, err
	}
	resumeAppMCPApprovedWrites(app)
	return app, nil
}

// runServerServe boots a single app on a single port.
func runServerServe() {
	// Before the load: boot (migrations, the source check) is when the
	// heap first meets the process's memory limit. The platform owns a
	// hosted tenant's memory policy; a self-hosted GOMEMLIMIT wins.
	startGoMemoryLimitFromCgroup(hostedTenantProcess())
	logMallocArenaCap()
	dir := getAppDir(2)
	if !hasLocalAppSource(dir) {
		log.Printf("WARN: %s holds no app.yaml, schema.prisma or schema.sql; it is served as an app with no tables. Pass the app folder: benmore serve <dir>", dir)
	}
	port, _ := strconv.Atoi(getFlag("port", "8080"))

	enableFlowTrace()
	if !hostedTenantProcess() {
		log.Printf("  edits to flows, schema and config load on `kill -HUP %d` or a restart; files under static/ are served as edited", os.Getpid())
	}

	mcpLocal := hasFlag("mcp-local") || hasFlag("mcp-writes")
	if mcpLocal {
		authority, err := prepareMCPLocalAuthority(dir)
		if err != nil {
			log.Fatalf("--mcp-local: %s", err)
		}
		log.Printf("  MCP local: authority directory %s", authority)
	}

	app, err := startServedApp(dir)
	if err != nil {
		log.Fatalf("Error loading app: %s", err)
	}
	app.MCPLocal, app.MCPLocalWrites = mcpLocal, hasFlag("mcp-writes")
	app.CronOff = hasFlag("no-cron")
	// app.Shutdown() does the WAL checkpoint + DB.Close pair, plus
	// signals every goroutine listening on app.Stop. A bare
	// app.DB.Close() here would skip the wal_checkpoint and leave torn
	// frames at risk of triggering auto-recovery on next boot. The
	// deferred call also runs on the StartServer-returning path, when
	// graceful shutdown took its full stop window.
	defer app.Shutdown()
	// Let a job or scheduled flow in progress finish when the process is
	// stopped; past serveJobDrainTimeout the database closes under it.
	app.jobDrainTimeout = serveJobDrainTimeout

	if err := StartServer(app, port, false); err != nil {
		log.Fatalf("Server error: %s", err)
	}
}
