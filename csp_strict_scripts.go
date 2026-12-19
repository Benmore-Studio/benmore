//go:build !cli

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
)

// The allowlist is computed entirely from framework bytes and app.yaml.
// Never hash a rendered page. It may already contain untrusted markup.
func scriptHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func configuredScriptHash(source string) bool {
	if !strings.HasPrefix(source, "'sha256-") || !strings.HasSuffix(source, "'") {
		return false
	}
	encoded := source[len("'sha256-") : len(source)-1]
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == sha256.Size && base64.StdEncoding.EncodeToString(decoded) == encoded
}

func strictScriptsProblem(raw map[string]any) error {
	csp, _ := raw["csp"].(map[string]any)
	v, present := csp["strict_scripts"]
	if !present {
		return nil
	}
	enabled, ok := v.(bool)
	if !ok {
		return fmt.Errorf("app.yaml: csp.strict_scripts must be true or false")
	}
	if !enabled {
		return nil
	}
	for _, section := range []string{"csp", "seo"} {
		fields, _ := raw[section].(map[string]any)
		for k, val := range fields {
			if !knownCSPKeys[k] {
				continue
			}
			if strings.ContainsAny(anyToString(val), ";,\r\n") {
				return fmt.Errorf("app.yaml: %s.%s cannot contain directive or policy separators with strict scripts", section, k)
			}
			if k == "script_src" {
				if len(anyToString(val)) > 2048 {
					return fmt.Errorf("app.yaml: strict %s.script_src exceeds 2048 bytes", section)
				}
				for _, source := range strings.Fields(anyToString(val)) {
					if !configuredScriptHash(source) {
						return fmt.Errorf("app.yaml: csp.strict_scripts allows same-origin scripts and quoted SHA-256 hashes only. Remove external origins and unsafe keywords from %s.script_src", section)
					}
				}
			}
		}
	}
	return nil
}

// Use only framework-generated blocks, never authored HTML. Hash
// only their literal inline bodies, including leading and trailing whitespace.
func fixedBlockHash(tag string) string {
	_, rest, found := strings.Cut(tag, "<script>")
	body, _, closed := strings.Cut(rest, "</script>")
	if !found || !closed || body == "" {
		return ""
	}
	return scriptHash(body)
}

var frameworkScripts = sync.OnceValue(func() string {
	imports := injectSDUIImport(versionBmInternal([]byte(bmDefaultImportMap)))
	return strings.Join([]string{"'self'", scriptHash(string(imports)), fixedBlockHash(htmxInitScript),
		scriptHash(TailwindConfig), scriptHash(DefaultJS), scriptHash(SSEClientScript), scriptHash(DefaultJS + SSEClientScript),
		fixedBlockHash(analyticsConsentPrintStub)}, " ")
})
var analyticsScripts = sync.OnceValue(func() string {
	return fixedBlockHash(AnalyticsBeaconJS()) + " " + fixedBlockHash(AnalyticsCookieNotice(&App{}))
})
var reloadScripts = sync.OnceValue(func() string {
	return strings.Join([]string{scriptHash(DevReloadClientScript), scriptHash(SSEClientScript + DevReloadClientScript), scriptHash(DefaultJS + SSEClientScript + DevReloadClientScript)}, " ")
})
var feedbackScripts = sync.OnceValue(func() string {
	return fixedBlockHash(FeedbackWidgetHTML(false)) + " " + fixedBlockHash(FeedbackWidgetHTML(true))
})

// The only variable bytes in this script are JSON-encoded dictionary
// values. Cache a digest per language, scoped to the published generation.
func (in *I18n) bootstrapHash(lang string) string {
	if in == nil {
		return ""
	}
	if _, ok := in.Translations[lang]; !ok || lang == "" {
		lang = in.DefaultLang
	}
	if hash, ok := in.bootstrapHashes.Load(lang); ok {
		return hash.(string)
	}
	hash := fixedBlockHash(in.bootstrap(lang))
	in.bootstrapHashes.Store(lang, hash)
	return hash
}

func strictScriptSources(app *App, configured string) string {
	sources := frameworkScripts()
	app.mu.RLock()
	in, design := app.I18n, app.Design
	app.mu.RUnlock()
	// RecorderScript is a fixed script with a boolean masking setting.
	if design != nil {
		if hash := in.bootstrapHash(design.SEO["lang"]); hash != "" {
			sources += " " + hash
		}
		if hash := fixedBlockHash(RecorderScript(&App{Design: design}, app.DevMode)); hash != "" {
			sources += " " + hash
		}
	}
	if app.FeatureEnabled("analytics") {
		sources += " " + analyticsScripts()
	}
	if devReloadClientEnabled(app) {
		sources += " " + reloadScripts()
	}
	if app.FeedbackWidgetEnabled() {
		sources += " " + feedbackScripts()
	}
	for _, source := range strings.Fields(configured) {
		if configuredScriptHash(source) {
			sources += " " + source
		}
	}
	return sources
}
