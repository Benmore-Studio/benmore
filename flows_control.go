//go:build !cli

package main

// Branching, iteration, value transformation, body parsing, and compute steps.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
)

func execStepIf(ctx *FlowContext, step *FlowStep) error {
	// The condition reads request fields as they are; the branch not taken
	// is decided here, so what it would have defined is shadowed now
	// (shadowReachedSteps). The taken branch's steps shadow as each is
	// reached.
	met := evaluateFlowCondition(step.Condition, ctx)
	traceFlowCondition(ctx, step, met)
	if met {
		shadowReachedSteps(ctx, step.ElseSteps, true)
		executeSteps(ctx, step.Steps)
	} else {
		shadowReachedSteps(ctx, step.Steps, true)
		if len(step.ElseSteps) > 0 {
			executeSteps(ctx, step.ElseSteps)
		}
	}
	return ctx.Error
}

func execStepForEach(ctx *FlowContext, step *FlowStep) error {
	// The loop variable is written into the flow's values, and its elements
	// can come from the request. Under a name the runtime owns for the
	// caller's identity or the app's environment (`as: user`), each element
	// would replace `${{ user.* }}` for the rest of the flow. Such a loop does
	// not run (the write gate refuses the name, flowLoopNameProblem).
	if flowLoopNameReplacesIdentity(step.ForAs) {
		return fmt.Errorf("for_each: the loop variable `as: %s` is a name the runtime owns (the signed-in caller's identity, or the app's environment), so the loop was not run. Rename the loop variable", step.ForAs)
	}
	items, ok := flowDataValue(ctx, step.ForEach)
	if !ok {
		// Compute and nested request values need not have pre-flattened keys
		// in Data. Resolve their native arrays just like compute arguments and
		// response values, while retaining the existing direct-key precedence.
		items, ok = resolveBindExpr(step.ForEach, flatDataForCtx(ctx))
	}
	// The loop is reached: its variable and everything its body defines
	// are shadowed now, before the first iteration and for zero
	// iterations alike (shadowReachedSteps).
	shadowReachedSteps(ctx, []FlowStep{{Type: "for_each", ForAs: step.ForAs, Steps: step.Steps}}, true)
	if !ok {
		return nil
	}

	// Every element is an iteration: a row (an object) or a scalar (a string,
	// number, boolean or nested list). A scalar is not skipped: a loop over
	// `["a@example.com", "b@example.com"]` or `[1, 2, 3]` runs once per
	// element.
	rows, err := forEachItems(ctx, step, items)
	if err != nil {
		return err
	}

	as := step.ForAs
	if as == "" {
		as = "item"
	}
	// Iterating request input (a JSON-body array, a tainted set output)
	// makes every loop variable request input too; iterating a
	// secret-derived value makes it secret-derived.
	if ctx.taintedRef("{{"+step.ForEach+"}}") != "" {
		ctx.markTainted(as)
		ctx.copyRequestStepSource(as, "{{"+step.ForEach+"}}")
	}
	if ctx.secretRef("{{"+step.ForEach+"}}") != "" {
		ctx.markSecret(as)
	}
	if ctx.sqlTextRef("{{"+step.ForEach+"}}") != "" {
		ctx.markSQLText(as)
	}
	// The loop variable holds the request's own values when the loop
	// iterates request input, and computed data otherwise (a SQL step's
	// rows, even one keyed by request input): flows_request_text.go.
	if ctx.exprReadsRequestKey(step.ForEach) {
		ctx.unmarkComputed(as)
	} else {
		ctx.markComputed(as)
	}

	if len(rows) > flowForEachMaxItems {
		return fmt.Errorf("for_each: %d items is over the %d a loop may iterate; page the source (LIMIT/OFFSET) or enqueue the work in batches", len(rows), flowForEachMaxItems)
	}
	var bodyIDs map[string]bool
	if len(rows) > 1 {
		bodyIDs = flowStepIDs(step.Steps)
	}
	// written holds the keys the previous iteration flattened in, and size
	// the data's size after that write. While the body adds no top-level
	// key, the reset deletes just those keys; otherwise it scans the whole
	// map once (the body may have written under as.*). A full scan on every
	// iteration would make a loop quadratic in the data.
	var written []string
	size := -1
	for i, row := range rows {
		// Replace the whole loop value, including flattened descendants.
		// Otherwise fields absent from this row (or a shorter nested array)
		// still resolve to the previous row's value in templates and SQL binds.
		ctx.DataMu.Lock()
		if i > 0 {
			// An iteration owns its named results, even when an if skips
			// a nested step. Bare set variables can still accumulate.
			for id := range bodyIDs {
				ctx.clearStepOutputLocked(id)
			}
		}
		if size == len(ctx.Data) {
			for _, key := range written {
				delete(ctx.Data, key)
			}
		} else {
			for key := range ctx.Data {
				if strings.HasPrefix(key, as+".") {
					delete(ctx.Data, key)
				}
			}
		}
		written = written[:0]
		ctx.Data[as] = row
		if m, ok := row.(map[string]any); ok {
			flat := map[string]any{}
			flattenIntoCtx(flat, as, m)
			for k, v := range flat {
				ctx.Data[k] = v
				written = append(written, k)
			}
		}
		size = len(ctx.Data)
		ctx.DataMu.Unlock()
		ctx.markParallelOutput(as)
		executeSteps(ctx, step.Steps)
		if ctx.Stopped || ctx.Error != nil {
			return ctx.Error
		}
	}
	return nil
}

// flowForEachMaxItems bounds one for_each: each iteration runs the body's
// steps (queries, calls), so an unbounded request array or result set would
// hold a request (or the single job worker, for an async flow) for as long as
// it ran.
const flowForEachMaxItems = 10000

// forEachItems returns the elements a for_each iterates. A list is iterated as
// it is; JSON text of an array (a json_group_array() column, a step's JSON-text
// output) is decoded the way a respond body decodes it (keepRequestTextString),
// so the loop sees the list respond shows. A string the caller sent is never
// decoded. An empty, null or missing source runs zero times. Any other value
// (other text, an object, a number, a boolean) fails the step: a loop that ran
// zero times over it would leave the flow answering 200 having done nothing.
func forEachItems(ctx *FlowContext, step *FlowStep, items any) ([]any, error) {
	if b, ok := items.([]byte); ok {
		items = string(b)
	}
	requestText := false
	if s, ok := items.(string); ok && strings.TrimSpace(s) != "" {
		requestText = ctx.exprReadsRequestText(step.ForEach, flatDataForCtx(ctx))
		items = keepRequestTextString(s, requestText)
	}
	switch v := items.(type) {
	case []any:
		return v, nil
	case []map[string]any:
		rows := make([]any, len(v))
		for i, m := range v {
			rows[i] = m
		}
		return rows, nil
	}
	if isEmptyish(items) {
		return nil, nil
	}
	if rv := reflect.ValueOf(items); rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		rows := make([]any, rv.Len())
		for i := range rows {
			rows[i] = rv.Index(i).Interface()
		}
		return rows, nil
	}
	source := step.ForEachSource
	if source == "" {
		source = step.ForEach
	}
	kind := "a " + strings.TrimPrefix(fmt.Sprintf("%T", items), "*")
	hint := ""
	switch v := items.(type) {
	case string:
		kind = "text"
		switch {
		case requestText && jsonContainerText(v):
			kind = "text the caller sent"
			hint = " Text a request sends is never decoded into a list: send the list as a JSON array in a JSON body."
		case requestText:
			kind = "text the caller sent"
			hint = " Send the list as a JSON array in a JSON body."
		case jsonContainerText(v):
			hint = " It is not a JSON array; check the value the step produces."
		}
	case map[string]any:
		kind = "an object"
		hint = " To loop over a list inside it, name the list (for example `${{ steps.call.outputs.json.results }}`)."
	case bool:
		kind = "a boolean"
	case int, int64, int32, float64, float32, uint, uint64, uint32:
		kind = "a number"
	}
	return nil, fmt.Errorf("for_each: the source %s is %s, not a list, so the loop cannot run over it.%s A loop runs once per element of a list (a JSON array, a SQL step's rows, or JSON text of an array such as a json_group_array() column); an empty, null or missing source runs zero times", source, kind, hint)
}

// flattenIntoCtx recursively flattens a map into dot-notation keys in ctx.Data.
// e.g. flattenIntoCtx(data, "geo", {"results": [{"geometry": {"location": {"lat": 39.9}}}]})
// produces data["geo.results"] = [...], and for arrays: data["geo.results.0.geometry.location.lat"] = 39.9
func flattenIntoCtx(data map[string]any, prefix string, m map[string]any) {
	visitFlowFields(prefix, m, func(key string, v any) { data[key] = v })
}

// Walk the same keys for publication and removal. Scanning the entire
// request for each result makes large loops quadratic in the input size.
func visitFlowFields(prefix string, m map[string]any, visit func(string, any)) {
	for k, v := range m {
		key := prefix + "." + k
		visit(key, v)
		switch val := v.(type) {
		case map[string]any:
			visitFlowFields(key, val, visit)
		case []any:
			for i, item := range val {
				iKey := fmt.Sprintf("%s.%d", key, i)
				visit(iKey, item)
				if im, ok := item.(map[string]any); ok {
					visitFlowFields(iKey, im, visit)
				}
			}
		}
	}
}

func execStepSet(ctx *FlowContext, step *FlowStep) error {
	// Interpolate all values once, then expose them two ways:
	//   - At ctx.Data[step.Name] = {k: v, ...} so GHA-style references
	//     `${{ steps.<id>.outputs.<k> }}` (translated to `{{<id>.<k>}}`)
	//     resolve correctly. This matches what sql/api/email steps do
	//     and is what the build doc promises.
	//   - At ctx.Data[k] directly, for backwards compat with flows that
	//     reference `{{k}}` without a step name prefix.
	// A request field with the name of one of this set's keys was shadowed
	// at flow start so it can't stand in for the set if the set is skipped
	// (shadowStepNamedRequestKeys). This set is running and overwrites the
	// key below, so its own values may read the request field again: that
	// is the `page: "${{ page | default:'1' }}"` normalization idiom.
	ctx.DataMu.Lock()
	if shadowed, ok := ctx.Data[flowStepNamedParamsKey].(map[string]any); ok {
		for k := range step.Set {
			if _, present := ctx.Data[k]; present {
				continue
			}
			if v, ok := shadowed[k]; ok {
				ctx.Data[k] = v
			}
		}
	}
	ctx.DataMu.Unlock()
	resolved := make(map[string]any, len(step.Set))
	var tainted, secret, sqlText, text, computed []string
	flat := flatDataForCtx(ctx)
	for k, v := range step.Set {
		val := interpolateCtx(v, ctx)
		resolved[k] = val
		// A value rendered from a string the caller sent is request text
		// under its new names; JSON bodies never decode it
		// (flows_request_text.go).
		names := []string{k}
		if step.Name != "" {
			names = append(names, step.Name+"."+k)
		}
		if ctx.readsRequestText(v, flat) {
			text = append(text, names...)
		} else {
			computed = append(computed, names...)
		}
		// A value computed from request input stays request input under its
		// new names (`{{k}}` and `steps.<id>.outputs.k`), or sql_dynamic
		// would see it as a trusted step output. A value computed from env
		// stays secret-derived the same way (flows_taint.go).
		if ctx.taintedRef(v) != "" {
			tainted = append(tainted, k)
			if step.Name != "" {
				tainted = append(tainted, step.Name+"."+k)
			}
		}
		if ctx.readsSecret(v) {
			secret = append(secret, k)
			if step.Name != "" {
				secret = append(secret, step.Name+"."+k)
			}
		}
		if ctx.sqlTextRef(v) != "" {
			sqlText = append(sqlText, names...)
		}
	}
	ctx.markTainted(tainted...)
	ctx.markSecret(secret...)
	ctx.markSQLText(sqlText...)
	ctx.unmarkComputed(text...)
	ctx.markComputed(computed...)
	ctx.DataMu.Lock()
	for k, val := range resolved {
		ctx.Data[k] = val
	}
	if step.Name != "" {
		ctx.Data[step.Name] = resolved
	}
	ctx.DataMu.Unlock()
	return nil
}

func execStepParse(ctx *FlowContext, step *FlowStep) error {
	if step.Parse == "headers" && ctx.Request != nil {
		name := step.Name
		if name == "" {
			name = "headers"
		}
		data := make(map[string]any, len(ctx.Request.Header))
		for key, values := range ctx.Request.Header {
			canonical := http.CanonicalHeaderKey(key)
			if canonical == "" {
				continue
			}
			all, _ := data[canonical].([]string)
			data[canonical] = append(append([]string{}, all...), values...)
		}
		ctx.Data[name] = data
		for key, value := range data {
			ctx.Data[name+"."+key] = value
		}
		ctx.markTainted(name) // request headers are untrusted caller input
		ctx.unmarkComputed(name)
		return nil
	}
	if step.Parse != "body" {
		return nil
	}
	var parsed *flowParsedBody
	switch {
	case ctx.Request != nil:
		var err error
		limit := flowJSONBodyDefaultBytes
		if ctx.App != nil {
			limit = flowJSONBodyLimit(ctx.App.Dir)
		}
		if parsed, err = readFlowParseBody(ctx.Request, ctx.mcpReadConn != nil, ctx.verifiedRequest, limit); err != nil {
			return err
		}
	case ctx.queuedBody != nil:
		// An async flow's worker has no request; it reads the body the
		// request carried, parsed when the flow was queued.
		if ctx.queuedBody.Error != "" {
			return fmt.Errorf("%s", ctx.queuedBody.Error)
		}
		parsed = ctx.queuedBody
	default:
		return nil
	}
	bindFlowParsedBody(ctx, step.Name, parsed)
	return nil
}

// flowParsedBody is a request body as a `run: parse` body step reads it: the
// form fields (first value of each) or the decoded JSON value. An async flow
// queues it with its job (flowRequestBodyPayloadField) so the parse step can
// run in the worker, where there is no request; Error then carries a decode
// failure for the step to report when it runs, as it would inline.
type flowParsedBody struct {
	Form  bool   `json:"form,omitempty"`
	Value any    `json:"value"`
	Error string `json:"error,omitempty"`
}

// readFlowParseBody reads the request body the way a `run: parse` body step
// does. Form and multipart bodies give their fields; anything else decodes as
// JSON of at most limit bytes. A body over the cap is an
// errRequestBodyTooLarge (the flow answers 413); invalid JSON is an
// errInvalidRequestJSON (400).
// bodyOnly (a `verify:` flow) keeps form fields to the body: no verifier
// signs the query string, so it must not add or replace a field.
func readFlowParseBody(r *http.Request, useNumber, bodyOnly bool, limit int64) (*flowParsedBody, error) {
	// Try form data first (Content-Type: application/x-www-form-urlencoded)
	if flowParsesForm(r) {
		// An oversized form would parse as no fields; fail the step (the
		// flow answers 413) instead of running on with empty input.
		if err := parseFormBody(r); err != nil {
			if limit, tooLarge := requestBodyTooLarge(err); tooLarge {
				return nil, &errRequestBodyTooLarge{limit: limit}
			}
		}
		formData := make(map[string]any)
		fields := r.Form
		if bodyOnly {
			fields = r.PostForm // the query is unsigned
		}
		for k, v := range fields {
			if len(v) > 0 {
				formData[k] = v[0]
			}
		}
		return &flowParsedBody{Form: true, Value: formData}, nil
	}

	// Fall back to JSON. Read one byte past the limit so an oversized
	// body fails as too large (413) instead of as JSON cut mid-value.
	var body []byte
	if r.Body != nil {
		read, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			if limit, tooLarge := requestBodyTooLarge(err); tooLarge {
				return nil, &errRequestBodyTooLarge{limit: limit}
			}
			return nil, err
		}
		body = read
	}
	if int64(len(body)) > limit {
		return nil, &errRequestBodyTooLarge{limit: limit}
	}
	var data any
	decode := func() error {
		if !useNumber {
			return json.Unmarshal(body, &data)
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.UseNumber()
		return decoder.Decode(&data)
	}
	if err := decode(); err != nil {
		return nil, &errInvalidRequestJSON{err}
	}
	return &flowParsedBody{Value: data}, nil
}

// flowParsesForm reports a body a parse step reads as form fields.
func flowParsesForm(r *http.Request) bool {
	contentType := r.Header.Get("Content-Type")
	return strings.Contains(contentType, "form-urlencoded") || strings.Contains(contentType, "multipart")
}

// bindFlowParsedBody stores a parsed body under the step's id (or `form` /
// `body` without one), flattens its fields, and marks it request input.
func bindFlowParsedBody(ctx *FlowContext, stepName string, parsed *flowParsedBody) {
	name := stepName
	if parsed.Form {
		if name == "" {
			name = "form"
		}
		formData, _ := parsed.Value.(map[string]any)
		if formData == nil {
			formData = map[string]any{}
		}
		for k, v := range formData {
			ctx.Data[name+"."+k] = v
		}
		ctx.Data[name] = formData
		ctx.markTainted(name) // the parsed body IS request input
		ctx.unmarkComputed(name)
		return
	}
	if name == "" {
		name = "body"
	}
	data := parsed.Value
	ctx.Data[name] = data
	ctx.markTainted(name) // the parsed body IS request input
	ctx.unmarkComputed(name)
	if m, ok := data.(map[string]any); ok {
		for k, v := range m {
			ctx.Data[name+"."+k] = v
		}
		// Also flatten into data.object pattern for Stripe-style webhooks
		if obj, ok := m["data"]; ok {
			if om, ok := obj.(map[string]any); ok {
				for k, v := range om {
					ctx.Data[name+".data."+k] = v
				}
				if inner, ok := om["object"]; ok {
					if im, ok := inner.(map[string]any); ok {
						for k, v := range im {
							ctx.Data[name+".data.object."+k] = v
						}
					}
				}
			}
		}
	}
}

// flowReadsRequestBody reports whether any step of the flow, nested ones
// included, is a `run: parse` of the request body.
func flowReadsRequestBody(steps []FlowStep) bool {
	for _, s := range steps {
		if s.Type == "parse" && s.Parse == "body" {
			return true
		}
		if flowReadsRequestBody(s.Steps) || flowReadsRequestBody(s.ElseSteps) || flowReadsRequestBody(s.OnError) {
			return true
		}
	}
	return false
}

// queueFlowParseBody reads the body an async flow's parse step will need, so
// the job carries it to the worker. Only a body over the cap is refused here
// (it could never be queued); a body that does not decode is queued as its
// error, which the parse step reports if and when the flow reaches it, as it
// would inline.
func queueFlowParseBody(r *http.Request, bodyOnly bool) (*flowParsedBody, error) {
	parsed, err := readFlowParseBody(r, false, bodyOnly, flowJSONBodyDefaultBytes)
	if err != nil {
		if limit, tooLarge := requestBodyTooLarge(err); tooLarge {
			return nil, &errRequestBodyTooLarge{limit: limit, queued: !flowParsesForm(r)}
		}
		return &flowParsedBody{Error: err.Error()}, nil
	}
	return parsed, nil
}

// takeFlowQueuedBody removes the reserved body field from a job payload and
// returns the body it carried, or nil when it carried none or is malformed.
func takeFlowQueuedBody(data map[string]any) *flowParsedBody {
	raw, ok := data[flowRequestBodyPayloadField]
	if !ok {
		return nil
	}
	delete(data, flowRequestBodyPayloadField)
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	parsed := &flowParsedBody{Value: m["value"]}
	parsed.Form, _ = m["form"].(bool)
	parsed.Error, _ = m["error"].(string)
	return parsed
}

// execStepCompute runs a `run: compute` step - server-side
// JS execution of a function in a static/ TS/JS module via goja. See
// compute.go for the runtime + sandbox details. The pattern:
//
//   - id: lead
//     run: sql
//     with: SELECT * FROM leads WHERE id = :id
//
//   - id: score
//     run: compute
//     module: scoring-model
//     function: scoreLead
//     args: ${{ steps.lead.outputs.first }}
//     timeout: 10s
//
// The function's return value lands at ctx.Data[step.Name] (and a
// `.outputs` alias under the same name) so downstream steps reference
// it via `${{ steps.<id>.outputs }}` - same shape as sql / api steps.
// resolveComputeArgsValue turns a `run: compute` args spec into a native Go
// value for goja. Strings that are a SINGLE whole ref (`${{ x }}` / `{{ x }}`)
// resolve to the native context value (object/array/scalar); maps and slices
// recurse leaf-by-leaf (so `args: {a: ${{...}}, b: ${{...}}}` builds a real
// object); other strings are interpolated; numbers/bools pass through.
func resolveComputeArgsValue(raw any, ctx *FlowContext) any {
	switch v := raw.(type) {
	case nil:
		return nil
	case string:
		return resolveComputeArgString(v, ctx)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, vv := range v {
			out[k] = resolveComputeArgsValue(vv, ctx)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, vv := range v {
			out[i] = resolveComputeArgsValue(vv, ctx)
		}
		return out
	default:
		return v // number, bool, etc.
	}
}

func resolveComputeArgString(s string, ctx *FlowContext) any {
	// Normalize with the SAME translator the rest of the framework uses
	// (translateGHAExpr via normalizeGHARefs): strips `steps.`, collapses
	// `.outputs.rows`/`.outputs.*`/`.outputs.<field>`, and turns `[N]` into
	// `.N`. So `${{ steps.lead.outputs.rows }}` → {{lead}} (the array)
	// and `${{ steps.lead.outputs.rows[0].col }}` → {{lead.0.col}}.
	// Without this the raw ref would never match the flattened context keys
	// and whole-object/array refs would resolve to null.
	//
	// The lookup table is flatDataForCtx, not flattenData: a whole-string
	// `${{ env.X }}` (or `{{env.X}}`, which this branch catches before
	// InterpolateEnv ever sees it) must resolve the app's env like every
	// other template path. With the bare step data, env refs would come
	// through as nil - or silently as their `default:` - and a compute
	// module could never receive a configured secret (e.g. a key it signs
	// with).
	norm := normalizeGHARefs(strings.TrimSpace(s))
	if inner := wholeTemplateRef(norm); inner != "" {
		if val, ok := resolveBindExpr(inner, flatDataForCtx(ctx)); ok {
			// goja writes through Go maps and slices, so the module gets a
			// copy: an earlier step's output, a request field or the user
			// row stays what it was when its own step finished (taint and
			// `if:` checks already ran on it).
			return cloneComputeArg(val)
		}
		// A ref into a step the flow has reached is optional data: a query
		// that matched no row, a step its `if:` skipped, a key the module
		// did not return. Those arrive as null.
		// Anything else (a step id that is not in the flow, an unset env
		// value, a request field the caller did not send) stops the flow.
		if !flowValueExprUsesOperators(inner) && ctx.stepReached(flowRefRoot(inner)) {
			return nil
		}
		ctx.noteMissingRef(inner)
		return nil
	}
	// Literal or text with embedded refs. Interpolate the GHA-normalized
	// form: interpolateCtx only understands `{{ ... }}`, so `k=${{ env.X }}`
	// as written would render as `k=$value` (the `$` survives). Normalize
	// the untrimmed string so a literal's surrounding whitespace is kept.
	return interpolateCtx(normalizeGHARefs(s), ctx)
}

// markStepsReached records step and, for an if block or a loop, every step
// nested in it: reaching the block decides those steps, whether they then
// run, are skipped or loop zero times. A parallel block's branches record
// their own steps in their own contexts.
func (ctx *FlowContext) markStepsReached(step *FlowStep) {
	if ctx == nil || step == nil {
		return
	}
	if ctx.reachedSteps == nil {
		ctx.reachedSteps = make(map[string]bool)
	}
	var mark func(s *FlowStep, deep bool)
	mark = func(s *FlowStep, deep bool) {
		if s.Name != "" {
			ctx.reachedSteps[s.Name] = true
		}
		if !deep {
			return
		}
		for i := range s.Steps {
			mark(&s.Steps[i], true)
		}
		for i := range s.ElseSteps {
			mark(&s.ElseSteps[i], true)
		}
	}
	mark(step, step.Type == "if" || step.Type == "for_each")
}

func (ctx *FlowContext) stepReached(name string) bool {
	return ctx != nil && name != "" && ctx.reachedSteps[name]
}

// flowRefRoot is the first path segment of a normalized reference, which
// names a step for a step output (`lookup.amount` from
// `steps.lookup.outputs.amount`).
func flowRefRoot(expr string) string {
	if i := strings.Index(expr, "||"); i >= 0 {
		expr = expr[:i]
	}
	base := strings.TrimPrefix(ghaRefBase(expr), "steps.")
	root, _, _ := strings.Cut(base, ".")
	return strings.TrimSpace(root)
}

// cloneComputeArg deep-copies the maps and slices of a flow value, keeping
// every container's type, so goja sees the same shapes as the originals.
func cloneComputeArg(v any) any {
	switch x := v.(type) {
	case nil, string, bool, int, int64, float64:
		return v
	case map[string]any:
		if x == nil {
			return x
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = cloneComputeArg(e)
		}
		return out
	case []any:
		if x == nil {
			return x
		}
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = cloneComputeArg(e)
		}
		return out
	case []map[string]any:
		if x == nil {
			return x
		}
		out := make([]map[string]any, len(x))
		for i, e := range x {
			out[i], _ = cloneComputeArg(e).(map[string]any)
		}
		return out
	}
	return cloneComputeReflect(reflect.ValueOf(v)).Interface()
}

func cloneComputeReflect(rv reflect.Value) reflect.Value {
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return rv
		}
		out := reflect.New(rv.Type()).Elem()
		out.Set(cloneComputeReflect(rv.Elem()))
		return out
	case reflect.Map:
		if rv.IsNil() {
			return rv
		}
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		for it := rv.MapRange(); it.Next(); {
			out.SetMapIndex(it.Key(), cloneComputeReflect(it.Value()))
		}
		return out
	case reflect.Slice:
		if rv.IsNil() {
			return rv
		}
		out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out.Index(i).Set(cloneComputeReflect(rv.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(rv.Type()).Elem()
		for i := 0; i < rv.Len(); i++ {
			out.Index(i).Set(cloneComputeReflect(rv.Index(i)))
		}
		return out
	case reflect.Pointer:
		if rv.IsNil() {
			return rv
		}
		out := reflect.New(rv.Type().Elem())
		out.Elem().Set(cloneComputeReflect(rv.Elem()))
		return out
	}
	return rv
}

// wholeTemplateRef returns the inner expression if the ENTIRE string is one
// `${{ ... }}` or `{{ ... }}` ref (no surrounding text, no second ref), else "".
func wholeTemplateRef(s string) string {
	for _, p := range [][2]string{{"${{", "}}"}, {"{{", "}}"}} {
		if strings.HasPrefix(s, p[0]) && strings.HasSuffix(s, p[1]) && len(s) > len(p[0])+len(p[1]) {
			inner := strings.TrimSpace(s[len(p[0]) : len(s)-len(p[1])])
			if !strings.Contains(inner, "{{") && !strings.Contains(inner, "}}") {
				return inner
			}
		}
	}
	return ""
}

func execStepCompute(ctx *FlowContext, step *FlowStep) error {
	if step.Compute == nil {
		return fmt.Errorf("compute step missing compute config - required keys: module, function")
	}
	if step.Compute.Module == "" {
		return fmt.Errorf("compute step missing `module:` - point at a TS/JS file in static/ (without extension)")
	}
	if step.Compute.Function == "" {
		return fmt.Errorf("compute step missing `function:` - name of the exported function to invoke")
	}
	if ctx.App == nil {
		return fmt.Errorf("compute step requires an app context (current ctx has none - running outside the request path?)")
	}
	// Resolve args to a NATIVE value so goja receives real objects, not a
	// stringified "map[...]". A single whole-string ref (`${{ steps.X.outputs }}`)
	// resolves to that step's actual value; a MAP of refs assembles a real
	// object field-by-field; literals/embedded-text fall back to string
	// interpolation. (interpolateCtx alone would mangle any object.)
	argsValue := resolveComputeArgsValue(step.Compute.Args, ctx)
	if missing := ctx.takeMissingRefs(); len(missing) > 0 {
		return fmt.Errorf("compute: unresolved template reference(s) in args: %s", strings.Join(missing, ", "))
	}
	// `with.timeout`, or the step-level `timeout:`, which wins as it does on
	// an api step.
	timeout := step.Compute.Timeout
	if step.Timeout > 0 {
		timeout = step.Timeout
	}
	var result any
	var err error
	if ctx.mcpReadConn != nil {
		argsValue, err = appMCPComputeArgs(argsValue)
		if err != nil {
			return err
		}
		result, err = RunComputeContext(ctx.Request.Context(), ctx.App, step.Compute.Module, step.Compute.Function, argsValue, timeout)
	} else {
		// Bounded by a synchronous run's time limit too (flows_time_limit.go).
		result, err = RunComputeContext(ctx.execContext(), ctx.App, step.Compute.Module, step.Compute.Function, argsValue, timeout)
	}
	// argsValue holds copies (cloneComputeArg), so the function cannot
	// have edited ctx.Data; the cache is dropped anyway.
	ctx.flatCache.invalidate()
	if err != nil {
		return err
	}
	// Land the result the same way sql/api steps do - at the step
	// name AND under a `.outputs` alias so `steps.<id>.outputs`
	// references in downstream YAML resolve cleanly.
	if step.Name != "" {
		ctx.DataMu.Lock()
		ctx.Data[step.Name] = result
		ctx.Data[step.Name+".outputs"] = result
		ctx.DataMu.Unlock()
	}
	return nil
}
