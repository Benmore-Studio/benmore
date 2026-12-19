//go:build !cli

package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Embed only the app source and tests we run in CI. Never copy the checkout,
// its local databases, credentials or tool state into a new workspace.
//
//go:embed testdata/task-*/app.yaml testdata/task-*/schema.prisma testdata/task-*/workflows.yaml testdata/task-*/flows/*.yaml testdata/task-*/tests/*.yaml
var starterFiles embed.FS

type taskStarter struct {
	key, description, setup string
}

func (s taskStarter) fixture() string { return "task-" + strings.ReplaceAll(s.key, "_", "-") }

var taskRecipes = []taskStarter{
	{"private_contacts", "Contacts only their owner can read and edit", ""},
	{"multi_tenant", "Team projects with organisation roles", ""},
	{"owner_records", "Expense claims with manager access and private receipts", ""},
	{"public_form", "Public contact form with email notifications", "Set OWNER_EMAIL for notifications."},
	{"inbound_webhook", "Signed payment webhook with duplicate protection", "Set PAYMENTS_WEBHOOK_SECRET for signature checks."},
	{"scheduled_sync", "Hourly product import with pagination", "Replace the example URL in flows/sync-products.yaml before setting SUPPLIER_TOKEN."},
	{"status_workflow", "Purchase requests with approvals and history", ""},
}

func starterList() string {
	var b strings.Builder
	b.WriteString("Web app\n  notes             Notes with sign-in and a TSX interface (default)\n\nAPIs with tests (no UI)\n")
	for _, s := range taskRecipes {
		fmt.Fprintf(&b, "  %-17s %s\n", s.key, s.description)
	}
	b.WriteString("\nTry it offline\n  benmore new contacts --starter private_contacts\n  benmore test contacts --app\n")
	return b.String()
}

// cliPreflight expands --starter=KEY. Only the embedded catalogue supplies source paths.
func newAppArgs(args []string) (string, string, error) {
	var dir, key string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--starter" && key == "" && i+1 < len(args) && args[i+1] != "":
			i++
			key = args[i]
		case a != "" && !strings.HasPrefix(a, "-") && dir == "":
			dir = a
		default:
			return "", "", fmt.Errorf("expected one directory and at most one --starter")
		}
	}
	if dir == "" {
		return "", "", fmt.Errorf("choose a directory for the new app")
	}
	if key == "" {
		key = "notes"
	}
	return dir, key, nil
}

func createStarter(dir, key string) (string, error) {
	target, err := scaffoldTargetDir(dir)
	if err != nil {
		return "", err
	}
	if key == "notes" {
		if err := writeHTMLScaffoldFiles(target, "", editionName == "framework"); err != nil {
			return "", err
		}
		return scaffoldNextSteps(target), nil
	}
	for _, s := range taskRecipes {
		if s.key == key {
			return s.write(target)
		}
	}
	return "", fmt.Errorf("unknown starter %q. Run benmore new --list to see available starters", key)
}

func (s taskStarter) write(target string) (string, error) {
	source, err := fs.Sub(starterFiles, "testdata/"+s.fixture())
	if err != nil {
		return "", err
	}
	if err = os.CopyFS(target, source); err != nil {
		return "", err
	}
	if err = writeBareWorkspace(target, s.description); err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(target, ".gitignore"), []byte(gitignoreContents), 0644); err != nil {
		return "", err
	}
	next := fmt.Sprintf("Created %s\nAPI (no UI) • %s\n\nTry it offline\n  cd %s\n  benmore check --local .\n  benmore test . --app\n  benmore docs tasks.%s\n", target, s.description, scaffoldPath(target), s.key)
	if s.setup != "" {
		next += "\nBefore deployment or serving the app\n  " + s.setup + "\n"
	}
	if editionName == "framework" {
		return next + "\nSelf-host with benmore serve . --port 8080\n", nil
	}
	return next + "\nWhen ready, deploy with benmore deploy . --env dev\n", nil
}

// The printed path must stay literal when pasted into a shell.
func scaffoldPath(dir string) string {
	if strings.ContainsAny(dir, "$\x60!\\\"\n\r\t") {
		return "'" + strings.ReplaceAll(dir, "'", "'\\''") + "'"
	}
	return `"` + dir + `"`
}
