//go:build !cli

package main

import (
	"strings"
	"testing"
)

// The mail senders treat To as a comma list, so a value that brought its own
// commas would be several recipients: a public form's "email" field could
// make a one-recipient confirmation hook mail many addresses (each seeing
// the others), past the flow's own rate limit. A substituted value is one
// recipient; only the author's template, or a value the author marks
// `| recipients`, lists several.
func TestFlowEmailRecipientValueCannotAddRecipients(t *testing.T) {
	t.Parallel()
	app, cleanup := newTestApp(t)
	defer cleanup()
	SetAppEnv(app.Dir, "ADMIN_EMAILS", "ops@fixturemail.alt,oncall@fixturemail.alt")
	build := func(to string, data map[string]any) (string, error) {
		t.Helper()
		ctx := &FlowContext{App: app, Data: data, Params: map[string]string{}}
		for k, v := range data {
			if s, ok := v.(string); ok {
				ctx.Params[k] = s
			}
		}
		opts, _, err := buildEmailOpts(ctx, &FlowStep{Type: "email", Email: &FlowEmail{To: to, Subject: "s", Text: "body"}})
		return opts.To, err
	}
	injected := "lead@fixturemail.alt,victim1@fixturemail.alt,victim2@fixturemail.alt"

	for name, to := range map[string]string{
		"sole reference":       "{{email}}",
		"reference with pipe":  "{{ email | lower }}",
		"colon parameter":      ":email",
		"display name wrapper": "{{name}} <{{email}}>",
		"next to a literal":    "owner@fixturemail.alt, {{email}}",
	} {
		got, err := build(to, map[string]any{"email": injected, "name": "Lead"})
		if err == nil || !strings.Contains(err.Error(), "more than one address") {
			t.Errorf("%s: a comma in a recipient value produced To=%q err=%v", name, got, err)
		}
	}

	// One address per value renders as written, byte for byte.
	for to, want := range map[string]string{
		"{{email}}":                                    "lead@fixturemail.alt",
		"{{name}} <{{email}}>":                         "Lead <lead@fixturemail.alt>",
		"{{email}}, owner@fixturemail.alt":             "lead@fixturemail.alt, owner@fixturemail.alt",
		"{{email}},{{other}}":                          "lead@fixturemail.alt,second@fixturemail.alt",
		"owner@fixturemail.alt, staff@fixturemail.alt": "owner@fixturemail.alt, staff@fixturemail.alt",
		`"Desk, Front" <desk@fixturemail.alt>`:         `"Desk, Front" <desk@fixturemail.alt>`,
	} {
		got, err := build(to, map[string]any{"email": "lead@fixturemail.alt", "other": "second@fixturemail.alt", "name": "Lead"})
		if err != nil || got != want {
			t.Errorf("to=%q: got %q, %v; want %q", to, got, err, want)
		}
	}

	// A list is possible where the author says the value is one: env
	// (the author's own configuration) and a value marked `| recipients`.
	for to, want := range map[string]string{
		"{{env.ADMIN_EMAILS}}":                      "ops@fixturemail.alt,oncall@fixturemail.alt",
		"{{ team | recipients }}":                   "a@fixturemail.alt,b@fixturemail.alt",
		"{{team | lower | recipients}}, {{email}}":  "a@fixturemail.alt,b@fixturemail.alt, lead@fixturemail.alt",
		"owner@fixturemail.alt,{{team|recipients}}": "owner@fixturemail.alt,a@fixturemail.alt,b@fixturemail.alt",
	} {
		got, err := build(to, map[string]any{"email": "lead@fixturemail.alt", "team": "a@fixturemail.alt,b@fixturemail.alt"})
		if err != nil || got != want {
			t.Errorf("to=%q: got %q, %v; want %q", to, got, err, want)
		}
	}
}

func TestHookEmailRecipientValueCannotAddRecipients(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	SetAppEnv(dir, "ADMIN_EMAILS", "ops@fixturemail.alt,oncall@fixturemail.alt")
	row := map[string]any{
		"email": "lead@fixturemail.alt,victim1@fixturemail.alt,victim2@fixturemail.alt",
		"owner": "owner@fixturemail.alt",
		"team":  "a@fixturemail.alt,b@fixturemail.alt",
		"name":  "Lead",
	}
	for _, to := range []string{"{{email}}", "{{name}} <{{email}}>", "{{owner}}, {{email}}"} {
		got, err := hookEmailRecipients(to, row, dir)
		if err == nil || !strings.Contains(err.Error(), "more than one address") {
			t.Errorf("hook to=%q: a comma in a row value produced To=%q err=%v", to, got, err)
		}
	}
	for to, want := range map[string]string{
		"{{owner}}":                       "owner@fixturemail.alt",
		"{{owner}}, desk@fixturemail.alt": "owner@fixturemail.alt, desk@fixturemail.alt",
		"{{env.ADMIN_EMAILS}}":            "ops@fixturemail.alt,oncall@fixturemail.alt",
		"{{team | recipients}}":           "a@fixturemail.alt,b@fixturemail.alt",
		"{{team|recipients}},{{owner}}":   "a@fixturemail.alt,b@fixturemail.alt,owner@fixturemail.alt",
	} {
		got, err := hookEmailRecipients(to, row, dir)
		if err != nil || got != want {
			t.Errorf("hook to=%q: got %q, %v; want %q", to, got, err, want)
		}
	}
}
