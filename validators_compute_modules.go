//go:build !cli

package main

// `run: compute` names a module under static/ that the server compiles the
// first time the step runs. This builds each one as that compile does, from
// the copy of static/ the browser bundle check builds against
// (bundle_check.go), and names what would fail then: no such file, an import
// the server cannot resolve (`bm` is a browser module), a function the module
// does not export.

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	esbuild "github.com/benmore-studio/benmore/third_party/esbuild/pkg/api"
)

// flowComputeUse is one module as a flow or cron job uses it.
type flowComputeUse struct {
	module    string
	functions []string
}

func flowComputeUses(steps []FlowStep) []flowComputeUse {
	byModule := map[string][]string{}
	walkFlowSteps(steps, func(s *FlowStep) {
		if s.Compute == nil || strings.TrimSpace(s.Compute.Module) == "" {
			return
		}
		functions := byModule[s.Compute.Module]
		if fn := s.Compute.Function; fn != "" && !slices.Contains(functions, fn) {
			functions = append(functions, fn)
		}
		byModule[s.Compute.Module] = functions
	})
	var out []flowComputeUse
	for _, module := range slices.Sorted(maps.Keys(byModule)) {
		out = append(out, flowComputeUse{module, byModule[module]})
	}
	return out
}

// computeModuleChecker builds the modules an app's steps name, each once.
type computeModuleChecker struct {
	dir   string
	tree  *bundleTree
	tried bool
	built map[string]computeModuleBuild
}

type computeModuleBuild struct {
	file     string // app-relative; "" when no file has the name
	problems []bundleProblem
	exports  []string
	// known is false when the exports cannot be told from the source (a
	// CommonJS file) or the build did not run.
	known bool
}

func newComputeModuleChecker(dir string) *computeModuleChecker {
	return &computeModuleChecker{dir: dir, built: map[string]computeModuleBuild{}}
}

func (c *computeModuleChecker) build(module string) (computeModuleBuild, bool) {
	if !c.tried {
		c.tried = true
		if t, ok := loadBundleTree(c.dir); ok && t.readContents() {
			c.tree = t
		}
	}
	// A path out of static/ is refused when the file is written.
	if c.tree == nil || strings.Contains(module, "..") || strings.HasPrefix(module, "/") {
		return computeModuleBuild{}, false
	}
	b, done := c.built[module]
	if !done {
		b = c.tree.buildComputeModule(module)
		c.built[module] = b
	}
	return b, true
}

func (t *bundleTree) buildComputeModule(module string) computeModuleBuild {
	var b computeModuleBuild
	for _, rel := range computeModuleFiles(module) {
		if t.names[t.abs(rel)] {
			b.file = rel
			break
		}
	}
	if b.file == "" {
		return b
	}
	ctx, cancel := context.WithTimeout(context.Background(), bundleCheckTimeout)
	defer cancel()
	release, err := acquireCompileSlot(ctx)
	if err != nil {
		return b
	}
	defer release()
	opts := computeBuildOptions(t.abs(b.file), staticContainmentPlugin(t.staticRoot))
	// The ES module output lists the exports; the errors are the same.
	opts.Format = esbuild.FormatESModule
	opts.InputFiles = t.inputFiles()
	result, err := buildAppSources(ctx, opts)
	if err != nil {
		return b
	}
	if len(result.Errors) > 0 {
		b.problems = t.problems(result.Errors)
		return b
	}
	var meta struct {
		Inputs map[string]struct {
			Format string `json:"format"`
		} `json:"inputs"`
		Outputs map[string]struct {
			Exports    []string `json:"exports"`
			EntryPoint string   `json:"entryPoint"`
		} `json:"outputs"`
	}
	if json.Unmarshal([]byte(result.Metafile), &meta) != nil {
		return b
	}
	for _, in := range meta.Inputs {
		if in.Format == "cjs" {
			return b
		}
	}
	for _, out := range meta.Outputs {
		if out.EntryPoint != "" {
			b.exports = out.Exports
			// A file with neither import nor export may still set
			// module.exports.
			b.known = len(out.Exports) > 0
		}
	}
	return b
}

// problemsOf names what a step's use of a module would fail with.
func (c *computeModuleChecker) problemsOf(use flowComputeUse) (file string, out []string) {
	b, ok := c.build(use.module)
	if !ok {
		return "", nil
	}
	const consequence = ", so the compute step fails every time"
	if b.file == "" {
		return "", []string{fmt.Sprintf("the module %q is not in static/ (looked for %s)%s", use.module, strings.Join(computeModuleFiles(use.module), ", "), consequence)}
	}
	if len(b.problems) > 0 {
		var own []bundleProblem
		browser := slices.Contains(bundleCheckEntryExts, path.Ext(b.file))
		for _, p := range b.problems {
			// What fails in the browser too is reported on the file itself
			// (bundleCheckFindings).
			if m := bundleUnresolvedRe.FindStringSubmatch(p.text); !browser || m != nil && slices.Contains(bundleCheckExternals, m[1]) {
				own = append(own, p)
			}
		}
		if len(own) == 0 {
			return b.file, nil
		}
		var text strings.Builder
		fmt.Fprintf(&text, "the module %q does not build on the server%s:\n", use.module, consequence)
		writeBundleProblems(&text, own)
		text.WriteString("A compute module may import only other files of static/ that need no browser: `bm` and `sdui` exist only in a page. Pass what it needs in `args:`.")
		return b.file, []string{text.String()}
	}
	if !b.known {
		return b.file, nil
	}
	for _, fn := range use.functions {
		if !slices.Contains(b.exports, fn) {
			out = append(out, fmt.Sprintf("the module %q (%s) exports no `%s`%s. It exports %s.", use.module, b.file, fn, consequence, strings.Join(b.exports, ", ")))
		}
	}
	return b.file, out
}
