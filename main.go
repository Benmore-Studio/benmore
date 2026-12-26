package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// version is the release version. It defaults to the value baked here and is
// overridden at release time via -ldflags "-X main.version=<tag>".
var version = "2.19.2"

type appMCPCLIUsageError string

func (err appMCPCLIUsageError) Error() string { return string(err) }

func main() {
	if appMCPPDFHelperMain() {
		return
	}
	// GIT_ASKPASS mode (GitHub sync): `git push` is run with GIT_ASKPASS
	// pointing back at this binary so the access token reaches git via
	// ENVIRONMENT, never argv
	// (/proc/<pid>/cmdline is world-readable; the environment is
	// uid-private). When invoked as askpass we print the token and exit
	// immediately - before any other init.
	if os.Getenv("BENMORE_GIT_ASKPASS") == "1" {
		fmt.Println(os.Getenv("BENMORE_GIT_TOKEN"))
		return
	}

	// Install JSON log formatter when BENMORE_LOG_FORMAT=json. No-op
	// otherwise. Must run before any log.Printf in the binary so every
	// init that logs lands in the configured format.
	InstallStructuredLogging()

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	// `benmore help all` prints every command; plain `benmore help` prints the
	// common workflows (printUsage).
	if (cmd == "help" || cmd == "--help" || cmd == "-h") && len(os.Args) == 3 && (os.Args[2] == "all" || os.Args[2] == "--all") {
		fmt.Print(usageText())
		return
	}
	// `benmore help <cmd>` is `benmore <cmd> --help`, not the whole
	// command list.
	if (cmd == "help" || cmd == "--help" || cmd == "-h") && len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
		if _, known := cliCommandFlagSpecs[os.Args[2]]; commandUsage(cliCanonicalCommand(os.Args[2])) == "" && !commandsWithOwnHelp[os.Args[2]] && !known {
			fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[2])
			printUsage()
			os.Exit(1)
		}
		os.Args = []string{os.Args[0], os.Args[2], "--help"}
		cmd = os.Args[1]
	}
	if cmd == "mcp" {
		if help := mcpOwnerHelp(os.Args[2:]); help != "" {
			fmt.Print(help)
			return
		}
	}
	// Operator host commands must not log in, install skills, emit telemetry,
	// or start an app. The implementations exist only in the platform edition.
	if isOperatorCommand(cmd) {
		if serverDispatch(cmd) {
			return
		}
		fmt.Fprintln(os.Stderr, cmd+" requires the platform edition")
		os.Exit(2)
	}
	if cmd == "api" && len(os.Args) > 2 && (os.Args[2] == "--help" || os.Args[2] == "-h") && dispatchPlatformCLI(cmd) {
		return
	}
	// `--help` anywhere prints the command's usage instead of running it, and
	// an undeclared flag stops the command before it authenticates or sends
	// anything (cli_flag_check.go): `create-app --help` must not create an
	// app named "--help", and a flag the command does not read must not be
	// dropped in silence.
	args, code, stop := cliPreflight(cmd, os.Args[2:], os.Stdout, os.Stderr)
	if stop {
		if code != 0 {
			os.Exit(code)
		}
		return
	}
	os.Args = append([]string{os.Args[0], cmd}, args...)
	// Local connector commands must never authenticate remotely, install skills,
	// emit telemetry, open app data or start workers. The owner switch verbs
	// (status|enable|disable) are the exception: they call the platform.
	if cmd == "mcp" && !isMCPConnectorSwitchCommand(os.Args[2:]) {
		// review/check/inspect build the app's routes from source to check
		// them; the runtime's registration log lines ("feedback: API
		// registered") are not their output. They answer in JSON on stdout
		// and errors below.
		log.SetOutput(io.Discard)
		if err := runAppMCPCLI(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "mcp: %s\n", err)
			code := 1
			if _, usage := err.(appMCPCLIUsageError); usage {
				code = 2
			}
			os.Exit(code)
		}
		return
	}
	// Source inspection must skip login, updates and usage sync.
	if cmd == "check" && hasFlag("local") {
		log.SetOutput(io.Discard)
		if !dispatchPlatformCLI(cmd) {
			// Framework edition has no hosted check handler.
			os.Exit(runLocalSourceCheck(args, os.Stdout, os.Stderr))
		}
		return
	}
	preflightPlatformCLIAuth(cmd)
	cliStartup(cmd, os.Args[2:])

	switch cmd {
	case "version", "--version", "-v", "-V":
		edition := editionName
		if hasFlag("json") {
			fmt.Printf(`{"version": %q, "edition": %q}`+"\n", version, edition)
		} else {
			fmt.Printf("benmore %s (%s)\n", version, edition)
		}
	case "docs":
		cmdDocs()
	case "help", "--help", "-h":
		printUsage()
	default:
		// `update` exists only in the hosted CLI.
		if dispatchHostedCLIOnly(cmd) {
			return
		}
		// Platform CLI commands - login/signup, the deployed-app
		// thin-clients (push/pull/sql/probe/…), publish, and the
		// hosted MCP surface - live behind the `platform` build tag. In the
		// open-source framework build dispatchPlatformCLI is a stub that
		// returns false, so those commands are simply absent.
		if dispatchPlatformCLI(cmd) {
			return
		}
		// Server-launch commands: `serve` in every build; host/router/
		// migrate-media in the platform build (main_server.go, behind !cli).
		if serverDispatch(cmd) {
			return
		}
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

// cliStartup runs the update hint and usage sync. Reference lookups are
// entirely offline. Skill writes belong to explicit setup commands only.
func cliStartup(cmd string, args []string) {
	if cmd == "docs" && docsReferenceLookup(args) {
		return
	}

	// One-line stderr hint when a newer CLI release exists (cloud
	// edition only; interactive terminals only; cached 24h; never
	// blocks or fails the command). See the update check.
	runCLIUpdateCheck(cmd, maybeWarnNewerCLI)
	if cmd != "update" {
		maybeSyncAgentUsageOnStartup(cmd)
	}
}

func runCLIUpdateCheck(cmd string, check func()) {
	switch cmd {
	case "bootstrap", "login", "signup", "update":
		// `update` is the updater itself, in the foreground or as the
		// detached process this check starts.
		return
	default:
		check()
	}
}

// printUsage prints the task-oriented overview; `benmore help all` prints
// usageText, the complete list.
func printUsage() {
	fmt.Print(workflowUsageText())
}

// commandUsage returns the usage lines for one command (with their wrapped
// continuation lines), or "" when the usage text doesn't list it.
func commandUsage(cmd string) string {
	var b strings.Builder
	inEntry := false
	for _, line := range strings.Split(usageText(), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "benmore "+cmd+" ") || trimmed == "benmore "+cmd:
			inEntry = true
		case inEntry && trimmed != "" && !strings.HasPrefix(trimmed, "benmore ") && strings.HasPrefix(line, "        "):
		default:
			inEntry = false
		}
		if inEntry {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func mcpOwnerHelp(args []string) string {
	if !isMCPConnectorSwitchCommand(args) {
		return ""
	}
	for _, arg := range args[1:] {
		if arg == "--help" || arg == "-h" {
			return commandUsage("mcp")
		}
	}
	return ""
}

// commandsWithOwnHelp print their own, longer help for --help in any
// position; every other command gets its usage-text lines from cliPreflight.
var commandsWithOwnHelp = map[string]bool{
	"api": true, "open": true, "logs": true, "env": true, "mcp": true, "promote": true,
	"login": true, "signup": true, "import": true, "verify": true, "qa": true,
}

// usageText is the command list; platformUsageText is empty in the
// open-source framework build and lists the hosted deployed-app / MCP
// commands in the platform build.
func usageText() string {
	return `benmore - turn Prisma + vanilla HTML/JS + YAML into web apps

  benmore new <dir> [--starter <key>]   Create a Notes web app or a tested API offline
  benmore new --list                    List starters and show a runnable example
  benmore serve [dir] [--port N] [--trace]
                                    Self-hosted runtime: run an app from a directory on one port
                                    (a hosted app is tested by pushing to its dev instance). Edits to flows,
                                    schema and config load on SIGHUP (kill -HUP <pid>) or a
                                    restart; files under static/ are served as edited. --trace
                                    logs each flow step: what it gave (types and sizes, never
                                    values), how long it took and what each if: decided.
  benmore serve [dir] --mcp-local [--mcp-writes]
                                    Also run its reviewed MCP connector at http://localhost:N/api/_mcp
  benmore serve [dir] --no-cron     Run it without its scheduled jobs (cron.yaml, on.schedule); queued jobs still run
  benmore check --local [dir] [--json]
                                    Check source offline without login, upload, database access or running the app.
  benmore test [dir] [--app|--framework] [--json] [--trace]
` + operatorUsageText() + `  benmore mcp inspect <appdir> --json   Inspect source connector candidates
  benmore mcp generate <appdir> --openapi <file> --out <file>
  benmore mcp check <appdir> [--summary]   Validate source connector bindings (JSON; --summary for a short text)
  benmore mcp review <appdir> --reviewed [--summary]   Bind reviewed manifest to current source
` + docsUsageLines + `  benmore version [--json]
  benmore help [all|<command>]      Common workflows; all = this list; <command> = one command
` + platformUsageText()
}

// getAppDir returns the app directory from args or defaults to current dir.
func getAppDir(argIndex int) string {
	if argIndex < len(os.Args) {
		dir := os.Args[argIndex]
		if !strings.HasPrefix(dir, "-") {
			abs, err := filepath.Abs(dir)
			if err == nil {
				return abs
			}
			return dir
		}
	}
	dir, _ := os.Getwd()
	return dir
}

func getFlag(name string, defaultVal string) string {
	for i, arg := range os.Args {
		if arg == "--"+name && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
		if strings.HasPrefix(arg, "--"+name+"=") {
			return strings.TrimPrefix(arg, "--"+name+"=")
		}
	}
	return defaultVal
}

func hasFlag(name string) bool {
	for _, arg := range os.Args {
		if arg == "--"+name {
			return true
		}
	}
	return false
}

// cliPositionalArgs returns the running command's positional arguments (the
// ones after the command name that are not flags or flag values), read with
// the command's flag spec. main has run the preflight, so every flag present
// is declared. Use it instead of indexing os.Args: an index reads a flag
// written before a positional as that positional (`media <app> --env prod`
// took --env for the action; `domain <app> --env prod <domain> --remove`
// removed every domain).
func cliPositionalArgs() []string {
	if len(os.Args) < 2 {
		return nil
	}
	return cliCommandFlagSpecs[os.Args[1]].positionals(os.Args[2:])
}

// cmdDocs prints documentation embedded in the binary: a bundled guide, or
// an answer from the app-builder reference (docs_reference.go).
func cmdDocs() {
	code, guide := docsRun(os.Args[2:], os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
	// A guide read here also counts as read on the platform, the same as
	// one read through the MCP help tool. Reporting it is non-fatal, and a
	// no-op in the open-source framework build. A reference lookup sends
	// nothing.
	if guide != "" {
		markDocsRead(guide)
	}
}
