//go:build !cli

package main

// Flow value interpolation, SQL binding, JSON values, and context flattening.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// interpolateJSONValues resolves {{var}} placeholders in JSON response values.
// If a value resolves to flow context data (e.g. a query result), it inlines the actual data.
//
// JSON-string inlining: when an interpolated value resolves
// to a string that itself parses as a JSON array or object, decode it
// and emit the structured value. This matches what agents expect when
// pairing SQL `json_group_array()` / `json_object()` with respond.json
// - otherwise the JSON-encoded TEXT comes back from SQLite verbatim and
// is double-quoted in the response.
func interpolateJSONValues(m map[string]any, ctx *FlowContext) map[string]any {
	result := make(map[string]any, len(m))
	for k, v := range m {
		result[k] = resolveJSONValue(v, ctx)
	}
	return result
}

// resolveJSONValue resolves one respond-body value (recursing into nested
// objects + arrays). A whole-value `{{ref}}` is emitted as its NATIVE Go
// value (so arrays/objects become real JSON), not fmt.Sprintf'd.
func resolveJSONValue(v any, ctx *FlowContext) any {
	switch val := v.(type) {
	case string:
		// Whole-value single-ref: `{{x}}` and nothing else around it.
		trimmed := strings.TrimSpace(val)
		if strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}") && strings.Count(trimmed, "{{") == 1 {
			key := strings.TrimSpace(trimmed[2 : len(trimmed)-2])
			// A string the caller sent stays a string; it is never
			// decoded into an object or array (flows_request_text.go).
			requestText := ctx.exprReadsRequestText(key, flatDataForCtx(ctx))
			// Raw ctx.Data covers top-level step values (`{{r}}`,
			// `{{r.outputs}}`).
			if ctxVal, ok := flowDataValue(ctx, key); ok {
				return keepRequestTextString(ctxVal, requestText)
			}
			// NESTED whole-refs (`{{r.years}}`, `{{r.obj}}`) only exist in
			// the FLATTENED view - ctx.Data has the parent map, not the
			// dotted key. A miss here would fall through to fmt.Sprintf,
			// and a slice would come out as "[2025 2026]" and a map as
			// "map[a:1 b:2]" (not even valid JSON). Look it up flat so
			// the native array/object/number is emitted. (Refs with pipes
			// or operators won't match either map and correctly fall
			// through to interpolateCtx below, which applies the pipe.)
			if ctxVal, ok := flowLookup(flatDataForCtx(ctx), key); ok {
				return keepRequestTextString(ctxVal, requestText)
			}
			// A whole-value expression (`${{ params.n > 3 }}`,
			// `${{ a && b || 'none' }}`) is emitted as its native result
			// too: a comparison is a JSON boolean, `&&`/`||` the operand's
			// own value.
			if flowValueExprUsesOperators(key) {
				if val, ok := resolveBindExpr(key, flatDataForCtx(ctx)); ok {
					return keepRequestTextString(val, requestText)
				}
			}
			// A `a || b` chain that picks a list or an object sends it as
			// one, like the bare ref; a scalar it picks stays text.
			if ctxVal, ok := fallbackChainContainer(key, flatDataForCtx(ctx)); ok {
				return ctxVal
			}
			// A ref whose last pipe yields a whole number (`| length`,
			// `| count`, `| cents`) is a JSON number, like a bare numeric
			// ref: every pipe returns text, so `n: ${{ rows | length }}`
			// would otherwise answer "20". interpolateCtx still renders it,
			// so missing refs and secret tracking behave as for any other
			// value.
			if wholeValuePipeYieldsInteger(key) {
				rendered := interpolateCtx(val, ctx)
				if n, err := strconv.ParseInt(strings.TrimSpace(rendered), 10, 64); err == nil {
					return n
				}
				return maybeDecodeJSONString(rendered)
			}
		}
		// A template that substitutes request text is decoded only when the
		// author wrote it as a JSON document, and then each value is written
		// whole (interpolateCtxJSON), so a value can't add keys or elements.
		// Any other such template stays the string it renders to.
		if ctx.readsRequestText(val, flatDataForCtx(ctx)) {
			if rendered, isJSON := interpolateCtxJSONDocument(val, ctx); isJSON {
				return maybeDecodeJSONString(rendered)
			}
			return interpolateCtx(val, ctx)
		}
		// Otherwise interpolate as string, then check if the rendered
		// result looks like JSON.
		return maybeDecodeJSONString(interpolateCtx(val, ctx))
	case map[string]any:
		return interpolateJSONValues(val, ctx)
	case []any:
		// Array literals in the body interpolate element-by-element.
		arr := make([]any, len(val))
		for i, item := range val {
			arr[i] = resolveJSONValue(item, ctx)
		}
		return arr
	default:
		return v
	}
}

// fallbackChainContainer returns the list or object that `a || b || []` picks
// from flat, chosen as resolveBindRef chooses it. ok is false when expr has no
// `||` or picks anything else (text included, so a string the caller sent is
// never decoded here). `[]` and `{}` written as the last operand are the empty
// list and object.
func fallbackChainContainer(expr string, flat map[string]any) (value any, ok bool) {
	operands := splitOutsideQuotes(expr, "||")
	if len(operands) < 2 {
		return nil, false
	}
	last := len(operands) - 1
	for i, operand := range operands {
		operand = strings.TrimSpace(operand)
		if i == last && operand == "[]" {
			return []any{}, true
		}
		if i == last && operand == "{}" {
			return map[string]any{}, true
		}
		v, found := resolveBindRef(operand, flat)
		if !found || i < last && isEmptyish(v) {
			continue
		}
		switch v.(type) {
		case []any, []map[string]any, map[string]any:
			return v, true
		}
		return nil, false
	}
	return nil, false
}

// wholeValuePipeYieldsInteger reports whether the text of a whole-value
// `{{ ref | ... }}` ends in a pipe whose result is a whole number. The other
// pipes return text on purpose (`number` and `currency` add separators and
// symbols, `digits` keeps leading zeros, `default:` passes its argument
// through), and a `||` fallback may pick text, so those stay strings.
func wholeValuePipeYieldsInteger(expr string) bool {
	if indexOutsideQuotes(expr, "||") >= 0 {
		return false
	}
	parts := splitOutsideQuotes(expr, "|")
	if len(parts) < 2 {
		return false
	}
	name, _, hasArg := splitPipeNameArg(parts[len(parts)-1])
	if hasArg {
		return false
	}
	switch name {
	case "length", "count", "cents":
		return true
	}
	return false
}

// maybeDecodeJSONString inlines a stringified JSON value (the typical
// output of SQLite's json_group_array() / json_object()) into the
// native Go value. Non-string inputs pass through. Strings that don't
// look like JSON pass through unchanged.
func maybeDecodeJSONString(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return v
	}
	first := trimmed[0]
	last := trimmed[len(trimmed)-1]
	if !((first == '[' && last == ']') || (first == '{' && last == '}')) {
		return v
	}
	var decoded any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return v
	}
	return decoded
}

// resolveBindExpr resolves the text of one `{{ ... }}` value template: a
// ref with pipes and `||` fallbacks (resolveBindRef), or an expression in
// the `if:` grammar - `&&`, `||`, `!`, comparisons and parentheses
// (resolveValueExpression). expr is always the author's template text, never
// a resolved value.
func resolveBindExpr(expr string, flatData map[string]any) (any, bool) {
	if flowValueExprUsesOperators(expr) {
		return resolveValueExpression(expr, flatData)
	}
	return resolveBindRef(expr, flatData)
}

// resolveBindRef splits a `{{ key | pipe1 | pipe2:arg }}` expression,
// looks up the base key in flatData, applies pipes left-to-right, and
// returns the final value + ok. The base key is whatever appears before
// the first pipe (or the whole expression if there are no pipes).
//
// Without pipes: returns the native value (slice / map / scalar) so the
// SQL driver can bind scalars and the caller can reject non-scalars
// with a useful error.
//
// With pipes: pipes are applied via ApplyPipe and the result is a
// string (every pipe stringifies, by design). This lets `{{ steps.X.
// outputs.rows | length }}` bind an integer-shaped string into a SQL
// `?` placeholder instead of trying to bind a slice (which the agent
// would otherwise hit as `sql: unrecognized token: "{"`).
func resolveBindRef(expr string, flatData map[string]any) (any, bool) {
	// JS/GHA-style `a || fallback`: try the left operand; if it's missing
	// OR empty, use the right (a quoted literal or another ref). Agents
	// reach for `||` intuitively (the `| default:` pipe also works). Handle
	// `||` BEFORE the single-pipe split so it isn't mistaken for two pipes.
	// A `||` inside a quoted pipe argument is text: the expression parser
	// keeps it in the ref (condLexer.pipeSegment), so taint analysis never
	// sees a ref behind it, and the runtime must not read one either.
	if i := indexOutsideQuotes(expr, "||"); i >= 0 {
		left := strings.TrimSpace(expr[:i])
		right := strings.TrimSpace(expr[i+2:])
		if v, ok := resolveBindRef(left, flatData); ok && !isEmptyish(v) {
			return v, true
		}
		return resolveFallbackOperand(right, flatData)
	}
	parts := splitOutsideQuotes(expr, "|")
	base := strings.TrimSpace(parts[0])
	val, ok := flowLookup(flatData, base)
	if !ok {
		// Base ref doesn't resolve in current scope. Returning
		// (nil, false) is escalated by the loud-fail logic to a
		// `template_unresolved` halt, which must not happen to a
		// genuinely optional ref the author defaulted
		// (`${{ params.optional_field | default:'' }}`, a field the
		// client may legitimately omit).
		//
		// So if ANY pipe in the chain is `default:<value>`, we
		// short-circuit the missing-ref escalation. The default value
		// becomes the resolved value, and any pipes AFTER `default:`
		// (e.g. `| default:'' | upper`) still get applied.
		for i, p := range parts[1:] {
			name, arg, hasArg := splitPipeNameArg(p)
			if name == "default" && hasArg {
				cur := any(arg)
				for _, later := range parts[1+i+1:] {
					cur = ApplyPipe(cur, strings.TrimSpace(later))
				}
				return cur, true
			}
		}
		return nil, false
	}
	if len(parts) == 1 {
		return val, true
	}
	cur := val
	for _, p := range parts[1:] {
		cur = ApplyPipe(cur, strings.TrimSpace(p))
	}
	return cur, true
}

// indexOutsideQuotes is strings.Index(s, sub) that skips '...' and "..."
// text, quoted the way the expression parser quotes (no escapes,
// condLexer.pipeSegment). Text after an unterminated quote counts as quoted.
func indexOutsideQuotes(s, sub string) int {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '\'' || c == '"' {
			end := strings.IndexByte(s[i+1:], c)
			if end < 0 {
				return -1
			}
			i += end + 1
			continue
		}
		if strings.HasPrefix(s[i:], sub) {
			return i
		}
	}
	return -1
}

// splitOutsideQuotes is strings.Split(s, sep) that never splits inside quoted
// text (indexOutsideQuotes), so a pipe argument like `default:"a|b"` stays
// whole, as the expression parser reads it.
func splitOutsideQuotes(s, sep string) []string {
	var out []string
	for {
		i := indexOutsideQuotes(s, sep)
		if i < 0 {
			return append(out, s)
		}
		out = append(out, s[:i])
		s = s[i+len(sep):]
	}
}

// isEmptyish reports whether a resolved value should trigger an `||`
// fallback - nil, blank string, or an empty collection.
func isEmptyish(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case []map[string]any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

// resolveFallbackOperand resolves the right side of an `a || b`: a quoted
// literal ('x' / "x") strips to its contents; otherwise it's resolved as a
// ref (allowing `a || b || c` chains), falling back to the bare text so
// `${{ x || none }}` yields "none" rather than an unresolved-ref halt.
func resolveFallbackOperand(s string, flatData map[string]any) (any, bool) {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1], true
	}
	if v, ok := resolveBindRef(s, flatData); ok {
		return v, true
	}
	return s, true
}

// splitPipeNameArg splits a pipe expression like `default:”` into
// ("default", "", true) or `length` into ("length", "", false). The
// arg can be quoted with single or double quotes; quotes are stripped.
// Used by resolveBindExpr to detect `default:` short-circuits.
func splitPipeNameArg(pipeExpr string) (name, arg string, hasArg bool) {
	pipeExpr = strings.TrimSpace(pipeExpr)
	colon := strings.Index(pipeExpr, ":")
	if colon < 0 {
		return pipeExpr, "", false
	}
	name = strings.TrimSpace(pipeExpr[:colon])
	arg = strings.TrimSpace(pipeExpr[colon+1:])
	// Strip surrounding quotes if present.
	if len(arg) >= 2 {
		if (arg[0] == '\'' && arg[len(arg)-1] == '\'') ||
			(arg[0] == '"' && arg[len(arg)-1] == '"') {
			arg = arg[1 : len(arg)-1]
		}
	}
	return name, arg, true
}

// sqlBindValue converts a string param to int64/float64 when - and only
// when - the numeric form round-trips back to the EXACT same string.
//
// Why: ctx.Params is map[string]string, so every :param would otherwise
// bind as TEXT. SQLite compares a TEXT value as GREATER than any number
// when neither operand picks up column affinity - which is exactly the
// shape of a flow guard like `WHERE :amt >= (SELECT SUM(...))`: a bound
// '5000' silently beats 10515 and the guard NEVER fires. No error, no
// warning - the worst failure class. Comparisons against real columns
// are saved by column affinity; only expression comparisons are
// affected.
//
// The canonical round-trip requirement is the safety valve: '01234',
// '5e3', '1.50' and '+1' all keep binding as TEXT (their numeric form
// prints differently), so zip codes and phone numbers still compare
// byte-for-byte against TEXT columns. A value that DOES round-trip
// ('5000', '6.5') is indistinguishable from its number even against a
// TEXT-affinity column - SQLite converts the number back to the same
// string - so the conversion is observable only where a TEXT bind would
// compare wrongly.
//
// Sibling: hooks.go's coerceNumericBind handles the same trap for hook
// SQL with a more permissive rule (regex; coerces '1.50' → 1.5). Flow
// params come from URLs/JSON where identifier-shaped strings are
// common, so the stricter round-trip rule is deliberate here - don't
// "unify" them without weighing that trade-off.
func sqlBindValue(s string) any {
	if s == "" {
		return s
	}
	if c := s[0]; c != '-' && (c < '0' || c > '9') {
		return s
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		if strconv.FormatInt(i, 10) == s {
			return i
		}
		return s
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if strconv.FormatFloat(f, 'f', -1, 64) == s {
			return f
		}
	}
	return s
}

// interpolateCtxSafe replaces {{var}} and :name with ? placeholders for SQL
// parameterization, left to right so that arguments line up with them. Only a
// reference in code becomes one (sqlTemplateKinds): in a string literal the
// value is written escaped, `:name` there is text, and nothing in a comment is
// touched. A reference in a quoted name stays as written, and
// flowSQLNameRefError stops the step.
func interpolateCtxSafe(template string, ctx *FlowContext) (string, []any) {
	// First pass: replace :param with ? placeholders (path params are user
	// input, must be parameterized). Scan the TEMPLATE for `:identifier`
	// tokens and look each one up exactly. Searching the template for every
	// request key instead would let a key that is not an identifier (it may
	// contain spaces, operators or another `:name`) match and consume a
	// span of the author's SQL. Only identifier-shaped names can match, and
	// the token boundary is the identifier's own end.
	var paramResult strings.Builder
	var paramArgs []any
	var paramNames []string
	pi := 0
	for pi < len(template) {
		c := template[pi]
		if c != ':' || pi+1 >= len(template) || !isSQLIdentStart(template[pi+1]) || (pi > 0 && (template[pi-1] == ':' || isSQLIdentChar(template[pi-1]))) {
			paramResult.WriteByte(c)
			pi++
			continue
		}
		j := pi + 1
		for j < len(template) && isSQLIdentChar(template[j]) {
			j++
		}
		name := template[pi+1 : j]
		val, ok := ctx.Params[name]
		if !ok {
			paramResult.WriteString(template[pi:j])
			pi = j
			continue
		}
		// A numbered marker, not '?': the second pass binds ALL arguments
		// strictly left to right, so a `:name` after a `{{ }}` ref does
		// not bind in the ref's slot. (\x00 cannot occur in YAML SQL.)
		fmt.Fprintf(&paramResult, "\x00%d\x00", len(paramArgs))
		paramNames = append(paramNames, name)
		// NullParams sidecar: a source expression that resolved to Go nil
		// binds SQL NULL rather than the empty string.
		if ctx.NullParams != nil && ctx.NullParams[name] {
			paramArgs = append(paramArgs, nil)
		} else {
			paramArgs = append(paramArgs, sqlBindValue(val))
		}
		pi = j
	}

	result := interpolateEnvValues(paramResult.String(), flowEnvSnapshot(ctx))

	flatData := flatDataForCtx(ctx)

	// Second pass LEFT-TO-RIGHT: scan for {{ }}, resolve each one in order
	// Args are appended in the order their placeholders appear: `:name`
	// markers from the first pass and `{{ }}` refs interleave correctly.
	args := make([]any, 0, len(paramArgs))
	var output strings.Builder
	kinds := sqlTemplateKinds(result, nil)
	i := 0
	for i < len(result) {
		if result[i] == 0 {
			if end := strings.IndexByte(result[i+1:], 0); end >= 0 {
				if n, err := strconv.Atoi(result[i+1 : i+1+end]); err == nil && n >= 0 && n < len(paramArgs) {
					next := i + 1 + end + 1
					if kinds[i] == sqlCode {
						writeSQLParam(&output, result[next:])
						args = append(args, paramArgs[n])
					} else {
						output.WriteString(":" + paramNames[n])
					}
					i = next
					continue
				}
			}
		}
		n := 0
		if kinds[i] == sqlCode || kinds[i] == sqlInSingleQuote {
			n = sqlTemplateRefLen(result, i)
		}
		if n > 0 {
			expr := strings.TrimSpace(result[i+2 : i+n-2])
			if kinds[i] == sqlInSingleQuote {
				if val, ok := resolveBindExpr(expr, flatData); ok {
					// The author's quotes stay; the value cannot end them.
					output.WriteString(strings.ReplaceAll(valueText(val), "'", "''"))
					i += n
					continue
				}
			} else if val, ok := resolveSQLBindExpr(expr, flatData); ok {
				writeSQLParam(&output, result[i+n:])
				// Pipe results stringify by design (resolveBindExpr), so
				// `{{ rows | length }}` arrives here as "3" - give it the
				// same canonical-numeric treatment as :params so it
				// compares numerically too.
				if s, isStr := val.(string); isStr {
					val = sqlBindValue(s)
				} else {
					val = sqlNativeBindValue(val)
				}
				args = append(args, val)
				i += n
				continue
			}
			// Note the unresolved ref so the step dispatcher can halt with a
			// clear error instead of sending the literal `{{ws.id}}` text to
			// the database, where the row would land with a malformed foreign
			// key and fail three steps later with no obvious connection to it.
			ctx.noteMissingRef(expr)
		}
		output.WriteByte(result[i])
		i++
	}

	return output.String(), args
}

// interpolateCtx replaces {{var}} and {{var | pipe}} with context data.
// Mirrors interpolateCtxSafe's scan-based parser so pipe expressions
// behave identically across SQL (param-bound) and non-SQL (string
// substitution) contexts. Used by respond:, headers:, run: api, etc.
func interpolateCtx(template string, ctx *FlowContext) string {
	// ONE left-to-right pass over the author's template resolves both
	// `:param` tokens and `{{ref}}` expressions (env included, through the
	// env.* overlay in flatDataForCtx). A substituted value is written out
	// and never scanned again: running the env or `{{ }}` pass over text
	// that already held request, row or step values would let a caller
	// submit `{{env.SECRET}}` and receive the secret back.
	result := template
	flatData := flatDataForCtx(ctx)

	var output strings.Builder
	i := 0
	for i < len(result) {
		if n, val, ok := colonParamAt(result, i, ctx.Params); ok {
			output.WriteString(val)
			i += n
			continue
		}
		if i+2 < len(result) && result[i] == '{' && result[i+1] == '{' {
			end := strings.Index(result[i+2:], "}}")
			if end >= 0 {
				expr := strings.TrimSpace(result[i+2 : i+2+end])
				if val, ok := resolveBindExpr(expr, flatData); ok {
					// Render nil as empty string instead of Go's default
					// "<nil>" - that literal would leak into UI columns,
					// JSON responses, and SQL inserts (where it would
					// land as literal text). For SQL bind, the
					// proper NULL handling lives in interpolateCtxSafe
					// via ctx.NullParams; this branch covers all the
					// non-SQL string-substitution callers (respond:,
					// headers:, run: api URLs).
					if val == nil {
						i = i + 2 + end + 2
						continue
					}
					output.WriteString(valueText(val))
					i = i + 2 + end + 2
					continue
				}
				// Unresolved reference - record it so the step
				// dispatcher can halt with a clear error. Emitted into
				// the surrounding string, the literal `{{first_name}}`
				// text would leak into HTTP responses (where the client
				// sees raw `{{ws.name}}` placeholders), SQL queries
				// (where it parses as an identifier or is bound as a
				// literal string), and webhook bodies.
				ctx.noteMissingRef(expr)
			}
		}
		output.WriteByte(result[i])
		i++
	}
	return output.String()
}

// flattenData walks ctx.Data and produces a flat key→value map keyed
// by dotted paths. Supports nested maps AND slices uniformly:
//
//	ctx.Data = { "stories": [{"id":1,"title":"X"}, {"id":2,"title":"Y"}] }
//
// produces (among others):
//
//	"stories"             → the whole slice
//	"stories.0"           → the first row (map)
//	"stories.0.title"     → "X"
//	"stories.0.id"        → 1
//	"stories.1.title"     → "Y"
//
// AND a single-element-slice promotes its element to the slice key
// itself, so `{{user}}` resolves to `{...}` when the SQL returned
// exactly one row. This keeps the "1-row → object" template
// ergonomics while making `outputs.*` always work as an array.
// flatDataForCtx is the canonical lookup table for `{{ ... }}`
// references in flow templating. It returns flattenData(ctx.Data)
// PLUS every env var the app can see, surfaced under the `env.<key>`
// namespace.
//
// Why the env overlay: a pipe-form ref like
// `{{env.X | default:'fallback'}}` is resolved by the main scanner
// through resolveBindExpr, which without the overlay would find
// nothing in flatData and fall back to the default (masking the
// real env value with the fallback). By overlaying env vars into
// flatData, the pipe-form resolves correctly: present env wins,
// missing env triggers the default-pipe short-circuit.
//
// The overlay is read-only: we don't mutate the per-app store from
// here, just copy the snapshot at template-resolution time.
//
// The result is cached on ctx until ctx.Data or the env snapshot changes
// (flows_flat_cache.go). It is shared: callers must not modify it.
func flatDataForCtx(ctx *FlowContext) map[string]any {
	if ctx == nil {
		return buildFlatDataForCtx(nil, nil)
	}
	env := flowEnvSnapshot(ctx)
	ctx.flatCache.mu.Lock()
	defer ctx.flatCache.mu.Unlock()
	flat, ok := ctx.flatCache.lookup(ctx.Data, env)
	if !ok {
		flat = buildFlatDataForCtx(ctx, env)
		ctx.flatCache.store(ctx.Data, env, flat)
	}
	return ctx.flowResponseFlat(flat)
}

func buildFlatDataForCtx(ctx *FlowContext, env map[string]string) map[string]any {
	var data map[string]any
	if ctx != nil {
		data = ctx.Data
	}
	flat := flattenData(data)
	overlayIdentityStepOutputs(flat)
	overlayRequestOnlyParams(flat, ctx)
	// env.* names the app's environment only. A request body key `env`
	// (or a form key `env.X`) flattens to the same paths and would
	// otherwise stand in for any variable the app hasn't set.
	for k := range flat {
		if k == "env" || strings.HasPrefix(k, "env.") {
			delete(flat, k)
		}
	}
	if ctx == nil || ctx.App == nil {
		return flat
	}
	for k, v := range env {
		flat["env."+k] = v
	}
	return flat
}

// Private reads retain the environment selected with their flow generation.
// Ordinary flow runs read the live per-app environment.
func flowEnvSnapshot(ctx *FlowContext) map[string]string {
	if ctx == nil || ctx.App == nil {
		return nil
	}
	if ctx.Request != nil {
		if identity, private := ctx.Request.Context().Value(appMCPPrivateFlowKey{}).(*appMCPPrivateFlow); private {
			if identity == nil || identity.app != ctx.App || identity.request != ctx.Request {
				return nil
			}
			return appVisibleEnvironment(identity.environment)
		}
	}
	return AppEnvSnapshot(ctx.App.Dir)
}

func flattenData(data map[string]any) map[string]any {
	flat := make(map[string]any)
	for k, v := range data {
		flattenInto(flat, k, v)
		// Single-element slice → also expose the element under the
		// step's key directly (e.g. `{{user.email}}` works after a
		// `SELECT * FROM users WHERE id = :id`).
		if slice, ok := v.([]map[string]any); ok && len(slice) == 1 {
			for mk, mv := range slice[0] {
				key := k + "." + mk
				if _, exists := flat[key]; !exists {
					flat[key] = mv
				}
			}
		} else if slice, ok := v.([]any); ok && len(slice) == 1 {
			if m, ok := slice[0].(map[string]any); ok {
				for mk, mv := range m {
					key := k + "." + mk
					if _, exists := flat[key]; !exists {
						flat[key] = mv
					}
				}
			}
		}
		// `.first` sugar - always exposes row 0 from a slice result,
		// regardless of how many rows came back. Lets multi-row SELECTs
		// use object access for the top hit (e.g.
		// `${{ steps.recent_posts.outputs.first.title }}`) without
		// resorting to `.0.title` index notation. Distinct from the
		// auto-collapse above: that triggers only on len==1; this one
		// is always-on, and `.first` is the explicit ask.
		firstKey := k + ".first"
		if slice, ok := v.([]map[string]any); ok && len(slice) > 0 {
			flat[firstKey] = map[string]any(slice[0])
			for mk, mv := range slice[0] {
				key := firstKey + "." + mk
				if _, exists := flat[key]; !exists {
					flat[key] = mv
				}
			}
		} else if slice, ok := v.([]any); ok && len(slice) > 0 {
			if m, ok := slice[0].(map[string]any); ok {
				flat[firstKey] = m
				for mk, mv := range m {
					key := firstKey + "." + mk
					if _, exists := flat[key]; !exists {
						flat[key] = mv
					}
				}
			}
		}
	}
	return flat
}

// flattenInto recurses through maps + slices, keyed by dotted path.
func flattenInto(flat map[string]any, prefix string, v any) {
	flat[prefix] = v
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			flattenInto(flat, prefix+"."+k, child)
		}
	case []map[string]any:
		for i, row := range t {
			flattenInto(flat, fmt.Sprintf("%s.%d", prefix, i), map[string]any(row))
		}
	case []any:
		for i, child := range t {
			flattenInto(flat, fmt.Sprintf("%s.%d", prefix, i), child)
		}
	}
}

func isSQLIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isSQLIdentChar(c byte) bool {
	return isSQLIdentStart(c) || (c >= '0' && c <= '9')
}

// colonParamAt reports whether template[i:] starts a `:identifier` token
// naming a known param, returning the token's length and the value. A
// colon directly after an identifier character or another colon
// (`host:8080`, `a:b`, `::cast`) never starts a token.
func colonParamAt(template string, i int, params map[string]string) (int, string, bool) {
	if len(params) == 0 || template[i] != ':' || i+1 >= len(template) || !isSQLIdentStart(template[i+1]) {
		return 0, "", false
	}
	if i > 0 && (template[i-1] == ':' || isSQLIdentChar(template[i-1])) {
		return 0, "", false
	}
	j := i + 1
	for j < len(template) && isSQLIdentChar(template[j]) {
		j++
	}
	v, ok := params[template[i+1:j]]
	if !ok {
		return 0, "", false
	}
	return j - i, v, true
}

// flowStepNamedParamsKey holds request fields whose name is also a step id
// in the flow. They are moved off the top level of ctx.Data at entry
// (shadowStepNamedRequestKeys), so `${{ steps.<id>.outputs }}` only ever
// reads what the step wrote, and `${{ params.<id> }}` still reads the
// request value. Request input can never set this key.
const flowStepNamedParamsKey = "__benmore_step_named_params"

// flowRequestOnlyParamsFlatKey marks, in a flattened view only (never in
// ctx.Data), the names `${{ params.<name> }}` must not read from the top
// level because a step writes there (overlayRequestOnlyParams).
const flowRequestOnlyParamsFlatKey = "__benmore_request_only_params"

// flowLookup resolves a translated ref in a flattened view. `params.X`
// reads the request field X: from the step-named store when X is also a
// step id, set key or loop variable, otherwise from the top level.
// When X is named like one of those and the request did not send it, it is
// missing: the top level holds what the step wrote, not a request field.
func flowLookup(flat map[string]any, key string) (any, bool) {
	if rest, ok := strings.CutPrefix(key, "params."); ok {
		if v, ok := flat[flowStepNamedParamsKey+"."+rest]; ok {
			return v, true
		}
		head, _, _ := strings.Cut(rest, ".")
		if flat[flowRequestOnlyParamsFlatKey+"."+rest] == true || flat[flowRequestOnlyParamsFlatKey+"."+head] == true {
			return nil, false
		}
		key = rest
	}
	v, ok := flat[key]
	return v, ok
}

// flowDataValue is flowLookup for a top-level ctx.Data key.
func flowDataValue(ctx *FlowContext, key string) (any, bool) {
	if rest, ok := strings.CutPrefix(key, "params."); ok {
		if m, ok := ctx.Data[flowStepNamedParamsKey].(map[string]any); ok {
			if v, ok := m[rest]; ok {
				return v, true
			}
		}
		if ctx.paramIsRequestOnly(rest) {
			return nil, false
		}
		key = rest
	}
	v, ok := ctx.Data[key]
	return v, ok
}

// paramIsRequestOnly reports whether a `params.` name reads like one of the
// flow's step ids, set keys or loop variables, with the same rule that
// shadows request fields (flowRequestKeyNamed).
func (ctx *FlowContext) paramIsRequestOnly(name string) bool {
	if ctx == nil || len(ctx.requestOnlyParams) == 0 {
		return false
	}
	return flowRequestKeyNamed(name, ctx.requestOnlyParams, flowNamePrefixes(ctx.requestOnlyParams))
}

// overlayRequestOnlyParams marks the flow's step ids, set keys and loop
// variables (and their dotted prefixes) in a flattened view for flowLookup,
// after dropping any data key that claims the marker's name.
func overlayRequestOnlyParams(flat map[string]any, ctx *FlowContext) {
	for k := range flat {
		if k == flowRequestOnlyParamsFlatKey || strings.HasPrefix(k, flowRequestOnlyParamsFlatKey+".") {
			delete(flat, k)
		}
	}
	if ctx == nil {
		return
	}
	for name := range ctx.requestOnlyParams {
		flat[flowRequestOnlyParamsFlatKey+"."+name] = true
	}
	for prefix := range flowNamePrefixes(ctx.requestOnlyParams) {
		flat[flowRequestOnlyParamsFlatKey+"."+prefix] = true
	}
}
