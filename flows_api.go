//go:build !cli

package main

// Outbound API and webhook steps, pagination, and response envelopes.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	neturl "net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// An answer is held in memory and in the run's values, so a call reads
// apiResponseDefaultBytes unless the step raises it with `with.max_bytes`.
const (
	apiResponseDefaultBytes = 1 << 20
	apiResponseMaxBytes     = 8 << 20
)

func (api *FlowAPICall) responseLimit() int64 {
	if api.MaxBytes > 0 {
		return api.MaxBytes
	}
	return apiResponseDefaultBytes
}

func execStepAPI(ctx *FlowContext, step *FlowStep) error {
	return execStepAPIWithClient(ctx, step, ctx.outboundClient())
}

func execStepAPIWithClient(ctx *FlowContext, step *FlowStep, client *http.Client) error {
	api := step.API
	if api == nil {
		return fmt.Errorf("api step has no config")
	}
	// Pagination wrapper: loops the single-shot path until the upstream
	// runs out of pages, accumulates items, sets the step output to
	// { items: [...], pages_fetched: N }. Without this, every flow with
	// a hardcoded `?limit=500` would silently drop data past the cap.
	if api.Paginate != nil {
		return execStepAPIPaginatedWithClient(ctx, step, client)
	}
	return execAPIRequestWithClient(ctx, step, api, nil, client)
}

// apiRequestURL renders an api step's URL plus its `with.query:` params.
// Keys and values are percent-encoded; template values resolve through
// interpolateCtx, so `${{ user.customer_id }}` and `${{ env.X }}` work.
// interpolateCtx resolves env refs in the author's template itself; its
// output holds request values and is never run through InterpolateEnv.
// literalQuery carries runtime values (a pagination cursor or page number
// taken from an upstream response): they replace the template entry of
// the same key and are sent as-is, never read as templates.
//
// The URL template itself goes through interpolateURLCtx, which encodes
// each substituted value for the part of the URL it lands in, so a value
// can't add path segments or query parameters (flows_api_url.go).
func apiRequestURL(ctx *FlowContext, api *FlowAPICall, literalQuery map[string]string) string {
	url, _ := buildAPIRequestURL(ctx, api, literalQuery)
	return url
}

func buildAPIRequestURL(ctx *FlowContext, api *FlowAPICall, literalQuery map[string]string) (string, error) {
	if api.nextPageURL != "" {
		return api.nextPageURL, nil // from an answer: whole, and never a template
	}
	secrets, derived := apiCallCarriesSecrets(api), ""
	if !secrets {
		derived = ctx.apiCallSecretRef(api)
	}
	url, err := interpolateOutboundURL(api.URL, ctx, secrets, derived)
	if err != nil {
		return "", err
	}
	if len(api.Query) == 0 && len(literalQuery) == 0 {
		return url, nil
	}
	var parts []string
	for k, v := range api.Query {
		if _, ok := literalQuery[k]; ok {
			continue
		}
		if flowResponseDropsKey(ctx, k) {
			continue
		}
		parts = append(parts, neturl.QueryEscape(k)+"="+neturl.QueryEscape(interpolateCtx(v, ctx)))
	}
	for k, v := range literalQuery {
		parts = append(parts, neturl.QueryEscape(k)+"="+neturl.QueryEscape(v))
	}
	// Sorted so a request (and its signature, for signers that cover the
	// query) does not depend on map order.
	sort.Strings(parts)
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	return url + sep + strings.Join(parts, "&"), nil
}

// apiFormBody encodes a `form:` body. Keys and values are form-encoded, so
// a value such as `x&amount=1&customer=cus_other` stays one value instead
// of adding or overriding parameters on a request that carries the app's
// secret key. url.Values.Encode sorts by key, so the body is deterministic.
func apiFormBody(ctx *FlowContext, form map[string]string) []byte {
	values := make(neturl.Values, len(form))
	for k, v := range form {
		if flowResponseDropsKey(ctx, k) {
			continue
		}
		val := interpolateCtx(v, ctx)
		// A value written as one `{{x | urlencode}}` is already encoded by
		// the author; decode it so the body carries x, not its encoding.
		if expr, ok := soleFlowExpr(v); ok && flowExprEndsInURLEncode(expr) {
			if decoded, err := neturl.QueryUnescape(val); err == nil {
				val = decoded
			}
		}
		values.Set(k, val)
	}
	return []byte(values.Encode())
}

// apiTextBody renders a text `body:`. A body that is one `${{ }}` reference
// to an object or list sends it as JSON, never as Go's %v text
// ("map[text:hi]"), which no upstream can read. A body written as a JSON
// document keeps each value whole (interpolateCtxJSON), as a webhook body
// does, so a request value cannot add or override keys of the call.
func apiTextBody(ctx *FlowContext, template string) []byte {
	if expr, ok := soleFlowExpr(template); ok {
		v, found := flowDataValue(ctx, expr)
		if !found {
			v, found = flowLookup(flatDataForCtx(ctx), expr)
		}
		switch v.(type) {
		case map[string]any, []any, []map[string]any:
			if b, err := json.Marshal(flowResponseValue(ctx, v)); found && err == nil {
				return b
			}
		}
	}
	return []byte(interpolateCtxJSON(template, ctx))
}

// soleFlowExpr returns the expression of a template that is exactly one
// `{{ ... }}` reference (surrounding whitespace allowed).
func soleFlowExpr(template string) (string, bool) {
	t := strings.TrimSpace(template)
	if !strings.HasPrefix(t, "{{") || !strings.HasSuffix(t, "}}") {
		return "", false
	}
	inner := t[2 : len(t)-2]
	if strings.Contains(inner, "{{") || strings.Contains(inner, "}}") {
		return "", false
	}
	return strings.TrimSpace(inner), true
}

// execAPIRequestWithClient keeps the production path on the strict SSRF client
// while allowing native tests to route an already-public URL through a local
// test server. The caller supplies this client per invocation; there is no
// app/YAML/global client override.
func execAPIRequestWithClient(ctx *FlowContext, step *FlowStep, api *FlowAPICall, literalQuery map[string]string, client *http.Client) error {
	allowance := flowAPIDefaultTimeout
	if step.Timeout > 0 {
		allowance = step.Timeout
	}
	// A synchronous run's call ends at the run's time limit
	// (flows_time_limit.go).
	if ctx.boundStepTimeout(allowance) <= 0 {
		return ctx.timeLimitError(quoteForHint(step.Name))
	}
	// The call also ends when the caller goes away. Neither of those counts
	// against the host's circuit; the step's own allowance does
	// (flows_outbound_call.go).
	call, cancel := ctx.startOutboundCall(allowance, true)
	defer cancel()
	requestContext := call.ctx
	if err := requestContext.Err(); err != nil {
		return err
	}
	// The request leaves out the app's declared blind-index columns, from
	// its URL to its signature; the response is stored and judged as it
	// arrives (flows_respond_blind_index.go).
	requestBuilt := beginFlowResponse(ctx)
	defer requestBuilt()
	url, err := buildAPIRequestURL(ctx, api, literalQuery)
	if err != nil {
		return err
	}

	// SSRF protection: block requests to private/internal IPs.
	if err := flowOutboundURLError(ctx, "api", "API request", url); err != nil {
		return err
	}
	if err := requestContext.Err(); err != nil {
		return fmt.Errorf("api %s: %w", url, err)
	}

	// bodyBytes is captured for signers that hash the payload (AWS sigv4 etc.).
	bodyBytes, hasBody, contentType, err := apiRequestBody(ctx, requestContext, api)
	if err != nil {
		return fmt.Errorf("api %s: %w", url, err)
	}
	var body io.Reader
	if hasBody {
		body = bytes.NewReader(bodyBytes)
	}

	method := api.Method
	if method == "" {
		method = "GET"
	}

	// Circuit breaker: skip if endpoint is known-dead
	host := circuitKey(ctx.App, url)
	if err := CheckCircuit(host); err != nil {
		return flowTransientError{fmt.Errorf("api %s: %s", url, err)}
	}

	req, err := http.NewRequestWithContext(requestContext, method, url, body)
	if err != nil {
		return fmt.Errorf("api: %w", err)
	}
	req.Header.Set("Content-Type", contentType)

	if api.Auth != "" {
		auth := interpolateCtx(api.Auth, ctx)
		req.Header.Set("Authorization", ctx.oauthTokens.reveal(auth))
	}
	for k, v := range api.Headers {
		if apiMethodOverrideHeader(k) {
			if key := ctx.taintedRef(v); key != "" {
				return fmt.Errorf("api %s: header %s would let request input %q pick the upstream method; a method-override header must be a literal or env value (write the method in `method:`)", url, k, key)
			}
		}
		req.Header.Set(k, ctx.oauthTokens.reveal(interpolateCtx(v, ctx)))
	}

	// Pluggable outbound signing - interpolates bindings against the
	// flow context + env, then runs the recipe (named built-in or
	// inline). The recipe mutates req headers / query before send.
	// bodyBytes is the source-of-truth payload for hashing.
	if api.Sign != nil {
		if err := requestContext.Err(); err != nil {
			return fmt.Errorf("api %s: %w", url, err)
		}
		signCfg := *api.Sign // shallow copy
		taintedBinding := ""
		if api.Sign.Bindings != nil {
			interpolated := make(map[string]string, len(api.Sign.Bindings))
			for k, v := range api.Sign.Bindings {
				interpolated[k] = interpolateCtx(v, ctx)
				if key := ctx.taintedRef(v); key != "" && (taintedBinding == "" || key < taintedBinding) {
					taintedBinding = key
				}
			}
			// A recipe with a token exchange posts the app's credentials to
			// a URL built from bindings. Request input may not choose that
			// URL's scheme or host, exactly as for the API URL above.
			exchangeParams, soleRef := signExchangeURLParams(api.Sign)
			for _, name := range exchangeParams {
				tmpl := api.Sign.Bindings[name]
				key := ctx.taintedRef(tmpl)
				if key == "" {
					continue
				}
				if !soleRef {
					return fmt.Errorf("api %s: sign: request input %q may not be part of the token exchange URL, which receives the app's credentials; keep that URL literal or in env", url, key)
				}
				exchangeURL, err := interpolateOutboundURL(tmpl, ctx, true, "")
				if err != nil {
					return fmt.Errorf("api %s: sign token exchange url: %w", url, err)
				}
				interpolated[name] = exchangeURL
			}
			signCfg.Bindings = interpolated
		}
		overrides := apiMethodOverrideValues(req.Header)
		// Signing can itself send a token-exchange request. Validate every
		// rendered field, including the bindings, before that first effect.
		if err := flowOutboundMissingRefs(ctx, "api"); err != nil {
			return err
		}
		if err := applySigner(req, bodyBytes, &signCfg, ctx.App); err != nil {
			return fmt.Errorf("api %s: %w", url, err)
		}
		// A recipe whose header name or value comes from bindings (bearer_token
		// `header:`) is the other way to set one.
		if taintedBinding != "" && !maps.Equal(overrides, apiMethodOverrideValues(req.Header)) {
			return fmt.Errorf("api %s: sign would let request input %q pick the upstream method through a method-override header; a method-override header must be a literal or env value (write the method in `method:`)", url, taintedBinding)
		}
	}

	if err := flowOutboundMissingRefs(ctx, "api"); err != nil {
		return err
	}
	requestBuilt()
	if client == nil {
		// The client's own limit is the step's allowance, so it never ends
		// a call before the run's time limit would (that cut is not the
		// host's).
		client = safeHTTPClientStrict(allowance)
	}
	if err := requestContext.Err(); err != nil {
		return fmt.Errorf("api %s: %w", url, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		call.recordFailure(host)
		return flowOutboundTransportError(fmt.Errorf("api %s: %w", url, err))
	}
	defer resp.Body.Close()

	maxBody := api.responseLimit()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if resp.StatusCode >= 500 {
		RecordFailure(host)
	} else {
		RecordSuccess(host)
	}
	if err != nil {
		return flowOutboundTransportError(fmt.Errorf("api %s response read: %w", url, err))
	}
	if int64(len(respBody)) > maxBody {
		return fmt.Errorf("api %s response exceeds the %d-byte limit (`with.max_bytes` raises it, up to %d)", url, maxBody, apiResponseMaxBytes)
	}
	if err := requestContext.Err(); err != nil {
		return fmt.Errorf("api %s: %w", url, err)
	}

	respBody = ctx.oauthTokens.conceal(respBody)
	if resp.StatusCode >= 400 && !apiHandlesStatus(api, resp.StatusCode) {
		return flowOutboundStatusError(resp.StatusCode, fmt.Errorf("api %s returned %d: %s", url, resp.StatusCode, string(respBody[:min(len(respBody), 200)])))
	}

	if step.Name != "" {
		envelope := buildAPIResponseEnvelope(resp.StatusCode, resp.Header, respBody)
		ctx.setStepOutput(step.Name, envelope)
	}

	// success_when: predicate evaluated against the just-stored
	// response envelope. Catches the "API returned 200 + error
	// envelope" shape where the HTTP status alone lies: without the
	// predicate the step claims success and the error envelope is
	// ingested as data.
	if step.API != nil && step.API.SuccessWhen != "" {
		if !evaluateFlowCondition(step.API.SuccessWhen, ctx) {
			return fmt.Errorf(
				"api: success_when failed (%s) - response was %d but the predicate evaluated false; check the response body via steps.%s.outputs.body",
				step.API.SuccessWhen, resp.StatusCode, step.Name,
			)
		}
	}

	return nil
}

// apiRequestBody renders an outbound call's body: `json:` (a map, a list or
// one reference), `body_upload:`, `form:` or a text `body:`, in that order. hasBody is false
// when the call declares none; contentType is the default the call sends
// (an author's Content-Type header replaces it). Shared by `run: api` and
// `run: proxy`.
func apiRequestBody(ctx *FlowContext, requestContext context.Context, api *FlowAPICall) (body []byte, hasBody bool, contentType string, err error) {
	contentType = "application/json"
	switch {
	case api.JSON != nil:
		// Recursively resolve string leaves (ctx interpolation) while keeping
		// nested arrays/objects intact, then marshal the whole structure.
		// interpolateJSONValues is the same resolver respond bodies use.
		body, _ = json.Marshal(flowResponseValue(ctx, interpolateJSONValues(api.JSON, ctx)))
	case api.JSONArray != nil:
		// A list body (`json:` or `body:` written as a list), resolved the
		// same way element by element.
		body, _ = json.Marshal(flowResponseValue(ctx, resolveJSONValue(api.JSONArray, ctx)))
	case api.JSONRef != "":
		// The referenced value itself, as JSON: a step's object or list, or
		// JSON text, which is sent as the value it encodes. An unresolved
		// reference fails the step before anything is sent.
		if body, err = json.Marshal(flowResponseValue(ctx, resolveJSONValue(api.JSONRef, ctx))); err != nil {
			return nil, false, "", fmt.Errorf("json body: %w", err)
		}
	case api.BodyUpload != nil:
		if body, contentType, err = apiUploadBody(ctx, requestContext, api.BodyUpload); err != nil {
			return nil, false, "", fmt.Errorf("body_upload: %w", err)
		}
	case api.Form != nil:
		body = apiFormBody(ctx, api.Form)
		contentType = "application/x-www-form-urlencoded"
	case api.Body != "":
		body = apiTextBody(ctx, api.Body)
	default:
		return nil, false, contentType, nil
	}
	return body, true, contentType, nil
}

// apiBodyUploadMaxBytes bounds the file one call sends; it is held in memory
// and hashed by a signer.
const apiBodyUploadMaxBytes = 10 << 20

// apiUploadBody reads the private upload a call sends as its body, with its
// content type. The bytes leave the app, so the rules are the strict ones of
// the steps that read a private file (flows_upload_owner.go): the named row
// must reference the file and vouch for its uploader, and when request input
// chose the file or the row, the caller must be able to read that row.
func apiUploadBody(ctx *FlowContext, requestContext context.Context, upload *FlowBodyUpload) ([]byte, string, error) {
	path := strings.TrimSpace(interpolateCtx(upload.Path, ctx))
	if upload.Record == nil {
		return nil, "", errors.New("needs `record:` naming the row that owns the file")
	}
	id := strings.TrimSpace(interpolateCtx(upload.Record.ID, ctx))
	if err := flowOutboundMissingRefs(ctx, "api"); err != nil {
		return nil, "", err
	}
	if why := pdfStepUploadRefusal(ctx, "api", upload.Record, path); why != "" {
		return nil, "", fmt.Errorf("refused: %s", why)
	}
	if (ctx.taintedRef(upload.Path) != "" || ctx.taintedRef(upload.Record.ID) != "") && !flowCallerCanReadRecord(ctx, upload.Record.Table, id) {
		return nil, "", errors.New("refused: the caller cannot read the record that owns the file")
	}
	data, logical, err := readAppPrivateStorageContext(ctx, requestContext, path, apiBodyUploadMaxBytes)
	if err != nil {
		return nil, "", err
	}
	return data, cmp.Or(mime.TypeByExtension(filepath.Ext(logical)), "application/octet-stream"), nil
}

// apiMethodOverrideHeaders make many servers (Express method-override,
// Google APIs, OData) run the request as another method. The flow fixes
// the method in `method:`, so request input may not set one.
var apiMethodOverrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

func apiMethodOverrideHeader(name string) bool {
	canonical := http.CanonicalHeaderKey(strings.TrimSpace(name))
	for _, h := range apiMethodOverrideHeaders {
		if canonical == h {
			return true
		}
	}
	return false
}

// apiMethodOverrideValues returns the method-override headers h holds.
func apiMethodOverrideValues(h http.Header) map[string]string {
	out := map[string]string{}
	for _, name := range apiMethodOverrideHeaders {
		if v, ok := h[name]; ok {
			out[name] = strings.Join(v, "\x00")
		}
	}
	return out
}

func apiHandlesStatus(api *FlowAPICall, status int) bool {
	if status < 400 || status > 499 {
		return false
	}
	for _, handled := range api.HandledStatuses {
		if handled == status {
			return true
		}
	}
	return false
}

// execStepAPIPaginatedWithClient repeats the step's call until the upstream
// has no more pages and collects one list. `complete` says whether it got
// there: false when max_pages ended the loop while there was, or may have
// been, another page, and when a page answered a handled status.
func execStepAPIPaginatedWithClient(ctx *FlowContext, step *FlowStep, client *http.Client) error {
	pag := step.API.Paginate
	strategy := pag.Strategy
	if strategy == "" {
		strategy = "cursor"
	}
	// Out-of-range values are refused at write time (paginateValueProblems);
	// a deployed step keeps the default, or the cap.
	maxPages := pag.MaxPages
	if maxPages <= 0 {
		maxPages = flowPaginateDefaultPages
	}
	if maxPages > flowPaginateMaxPages {
		maxPages = flowPaginateMaxPages
	}
	itemsField := stringOr(pag.ItemsField, "$.items")

	// Each page is sent from this copy with Paginate cleared, so the
	// single-shot path runs and step.API itself is never written.
	iterAPI := *step.API
	iterAPI.Paginate = nil

	// Pages count from 1 unless the step says where its upstream starts;
	// an explicit `page_start: 0` is a start like any other, so a
	// zero-based upstream keeps its first page.
	page := 1
	if pag.PageStartSet && pag.PageStart >= 0 {
		page = pag.PageStart
	}
	// next is what the last answer said comes after it: a cursor or a URL.
	next, nextField, firstURL := "", "", ""
	switch strategy {
	case "page", "offset":
	case "cursor":
		// Without a cursor_field there is nowhere to read the next cursor: the
		// step would read one page and report success as if that were
		// everything, so it fails instead.
		if nextField = strings.TrimSpace(pag.CursorField); nextField == "" {
			return fmt.Errorf("paginate: the cursor strategy needs `cursor_field`, the dotted path of the next cursor in each answer (for example `cursor_field: $.next_cursor`); without it only the first page could be read. For numbered pages set `strategy: page`")
		}
	case "next_url":
		if nextField = strings.TrimSpace(pag.NextField); nextField == "" {
			return fmt.Errorf("paginate: the next_url strategy needs `next_field`, the dotted path of the next page's URL in each answer (for example `next_field: $.links.next`)")
		}
		firstURL = apiRequestURL(ctx, step.API, nil)
	default:
		return fmt.Errorf("paginate: unknown strategy %q (use 'cursor', 'page', 'offset' or 'next_url')", strategy)
	}

	accum := []any{}
	var first, last map[string]any
	lastStatus, pagesFetched, complete := 0, 0, false
	for i := 0; i < maxPages && !complete; i++ {
		// The cursor comes from the upstream's response: it is sent as a
		// literal value, never interpolated as a template.
		literal := map[string]string{}
		switch strategy {
		case "cursor":
			if next != "" {
				literal[stringOr(pag.CursorParam, "cursor")] = next
			}
		case "page":
			literal[stringOr(pag.PageParam, "page")] = strconv.Itoa(page)
		case "offset":
			// What has been received, not pages times a size: an upstream
			// that caps its pages below the asked size is still read whole.
			literal[stringOr(pag.OffsetParam, "offset")] = strconv.Itoa(len(accum))
		case "next_url":
			if next != "" {
				url, err := paginateNextURL(firstURL, next)
				if err != nil {
					return err
				}
				iterAPI.nextPageURL = url
			}
		}

		// One single-shot request per page, on a copy of the call so the
		// shared flow definition is never mutated mid-request.
		if err := execAPIRequestWithClient(ctx, step, &iterAPI, literal, client); err != nil {
			return err
		}
		pagesFetched++

		// Pull the envelope back from ctx.Data, extract items + cursor.
		ctx.DataMu.Lock()
		var envelope any
		if step.Name != "" {
			envelope = ctx.Data[step.Name]
		}
		ctx.DataMu.Unlock()

		body, status := apiEnvelopeJSON(envelope)
		lastStatus = status
		last = withoutJSONPath(body, itemsField)
		if first == nil {
			first = last
		}
		if apiHandlesStatus(step.API, status) {
			break // an answer about the request, not a page of the list
		}
		items, _ := lookupJSONPath(body, itemsField).([]any)
		next = ""
		if nextField != "" {
			if v := lookupJSONPath(body, nextField); v != nil {
				next = valueText(v)
			}
		}
		if len(items) == 0 || nextField != "" && next == "" {
			complete = true
		}
		accum = append(accum, items...)
		page++
	}

	// Set the accumulated output. Overwrites the single-shot envelope.
	if step.Name != "" {
		ctx.setStepOutput(step.Name, map[string]any{
			"items":         accum,
			"pages_fetched": pagesFetched,
			"item_count":    len(accum),
			"last_status":   lastStatus,
			"complete":      complete,
			"first":         first,
			"last":          last,
		})
	}
	return nil
}

func stringOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// paginateNextURL is the next page's address as the upstream's answer names
// it, absolute or relative to the first request. The call carries the app's
// credentials, so it must stay on the first request's scheme and host; the
// request itself is checked against private addresses again like every other
// (execAPIRequestWithClient).
func paginateNextURL(first, next string) (string, error) {
	base, err := neturl.Parse(first)
	if err != nil {
		return "", fmt.Errorf("paginate: %w", err)
	}
	u, err := base.Parse(strings.TrimSpace(next))
	if err != nil {
		return "", fmt.Errorf("paginate: the next page's URL in the answer cannot be read: %w", err)
	}
	if !strings.EqualFold(u.Scheme, base.Scheme) || !strings.EqualFold(u.Host, base.Host) || u.User != nil {
		return "", fmt.Errorf("paginate: the answer names a next page on another scheme or host (%s://%s); it is not requested, because the call carries this app's headers", u.Scheme, u.Host)
	}
	u.Fragment = ""
	return u.String(), nil
}

// apiEnvelopeJSON is the decoded JSON body and the status of one call's
// stored answer.
func apiEnvelopeJSON(envelope any) (body any, status int) {
	envMap, _ := envelope.(map[string]any)
	status, _ = envMap["status"].(int)
	return envMap["json"], status
}

// withoutJSONPath copies a JSON object without the value at path, so what an
// answer says beside its list (a total, the next cursor, an error) can be kept
// without holding the list twice. An answer that is not an object has none.
func withoutJSONPath(body any, path string) map[string]any {
	m, ok := body.(map[string]any)
	if !ok {
		return map[string]any{}
	}
	head, rest, nested := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(path, "$"), "."), ".")
	out := maps.Clone(m)
	if child, ok := m[head].(map[string]any); ok && nested {
		out[head] = withoutJSONPath(child, rest)
	} else {
		delete(out, head)
	}
	return out
}

// lookupJSONPath is a tiny dotted-path resolver: "$.foo.bar" reads
// body.foo.bar. Supports the leading "$." or bare-dotted form. No array
// indexing - agents who need that should use json_extract() in SQL
// instead.
func lookupJSONPath(body any, path string) any {
	if body == nil || path == "" {
		return nil
	}
	path = strings.TrimPrefix(path, "$.")
	path = strings.TrimPrefix(path, "$")
	cur := body
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[seg]
	}
	return cur
}

func buildAPIResponseEnvelope(statusCode int, header http.Header, respBody []byte) map[string]any {
	hdrs := make(map[string]any, len(header))
	for k, v := range header {
		if len(v) == 1 {
			hdrs[k] = v[0]
		} else {
			hdrs[k] = v
		}
	}
	envelope := map[string]any{
		"status":  statusCode,
		"body":    string(respBody),
		"headers": hdrs,
	}
	var parsed any
	if err := unmarshalJSONExact(respBody, &parsed); err == nil {
		envelope["json"] = parsed
		if len(respBody) > apiResponseDefaultBytes {
			delete(envelope, "body") // `json` holds it; not twice in memory
		}
		if m, ok := parsed.(map[string]any); ok {
			for k, v := range m {
				if _, taken := envelope[k]; !taken {
					envelope[k] = v
				}
			}
		}
	}
	return envelope
}

// webhookCallerMayChooseContextURL reports a caller trusted with the whole
// flow context at a URL of its choosing: the app's own global admin acting
// as itself (a service account asking for a delivery callback, with a
// session or an API token of any scope), never an impersonated, act-as or
// connector session.
func webhookCallerMayChooseContextURL(s *Session) bool {
	return s != nil && s.IsAdmin() && !s.connectorGrant && s.ImpersonatorUserID == 0 && s.ActingAsGroup == ""
}

// dataWithoutSecrets is the flow context as a whole-context webhook body
// sends it: a copy without the values derived from env (contextSecretFilter:
// a secret-taint key and its dotted descendants, and any string holding an
// env value or a secret-derived value). An author who means to send one
// names it in `body:` or `payload:`.
func (ctx *FlowContext) dataWithoutSecrets() map[string]any {
	values := flowSecretValues(ctx, true)
	ctx.DataMu.Lock()
	defer ctx.DataMu.Unlock()
	filter := contextSecretFilter{secretKeys: ctx.SecretKeys, values: values}
	out := make(map[string]any, len(ctx.Data))
	for k, v := range ctx.Data {
		if kept, ok := filter.keep(k, v); ok {
			out[k] = kept
		}
	}
	return out
}

func execStepWebhook(ctx *FlowContext, step *FlowStep) error {
	// What the step posts leaves out the app's declared blind-index columns
	// (flows_respond_blind_index.go).
	defer beginFlowResponse(ctx)()
	// The body may carry env secrets, written in or derived through an
	// earlier step; that decides whether request input may choose the host
	// (flows_api_url.go). A JSON payload counts leaf by leaf.
	secrets, derived := strings.Contains(step.Webhook, "env.") || strings.Contains(step.WebhookBody, "env.") || jsonTemplateRefsEnv(step.WebhookJSON), ""
	if !secrets {
		for _, template := range appendJSONTemplateStrings([]string{step.Webhook, step.WebhookBody}, step.WebhookJSON) {
			if derived = ctx.secretRef(template); derived != "" {
				break
			}
		}
	}
	url, err := interpolateOutboundURL(step.Webhook, ctx, secrets, derived)
	if err != nil {
		return err
	}

	// A declared payload (`with.payload`, or `body:` as a map or list) is
	// the JSON body, each value resolved like an api `json:` value; the
	// step never posts the whole flow context in its place. A value that
	// does not resolve stops the step before anything is sent.
	var body string
	if step.WebhookJSON != nil {
		data, err := json.Marshal(flowResponseValue(ctx, resolveJSONValue(step.WebhookJSON, ctx)))
		if err != nil {
			return fmt.Errorf("webhook: payload: %w", err)
		}
		body = string(data)
	} else {
		body = interpolateCtxJSON(step.WebhookBody, ctx)
	}
	if err := flowOutboundMissingRefs(ctx, "webhook"); err != nil {
		return err
	}
	// With no body the step sends the whole flow context: every request
	// field and step output, but never a value derived from env
	// (dataWithoutSecrets), so a `run: set` of `${{ env.X }}` or a SQL
	// step binding one does not go to the endpoint unasked. The default
	// is kept only for a URL the author fixed; a request- or row-chosen
	// URL must say what it receives. A declared payload never reaches
	// here.
	if body == "" {
		if key := ctx.taintedRef(step.Webhook); key != "" {
			// A global admin of the app (a service account calling a
			// delivery callback) may still choose where the context goes;
			// anyone else must say what it sends.
			if !webhookCallerMayChooseContextURL(ctx.Session) {
				return fmt.Errorf("webhook: the URL takes request input %q, so the step must set `body:`; with no body it would send the whole flow context there", key)
			}
		}
		data, _ := json.Marshal(flowResponseContext(ctx, ctx.dataWithoutSecrets()))
		body = string(data)
	}

	// SSRF protection: block requests to private/internal IPs
	if err := flowOutboundURLError(ctx, "webhook", "webhook", url); err != nil {
		return err
	}

	// The breaker run: api uses, keyed by app and host: a dead endpoint is not
	// called again for the cooldown after cbFailureThreshold failures in a row.
	host := circuitKey(ctx.App, url)
	if err := CheckCircuit(host); err != nil {
		return flowTransientError{fmt.Errorf("webhook: %w", err)}
	}
	// A delivery may take flowWebhookTimeout; a synchronous run's also ends
	// at the run's time limit (flows_time_limit.go), which does not count
	// against the host. It does not end when the caller goes away.
	call, cancel := ctx.startOutboundCall(flowWebhookTimeout, false)
	defer cancel()
	req, err := http.NewRequestWithContext(call.ctx, "POST", url, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	// Only a test run has a client of its own; nil is the strict SSRF-guarded
	// one. The private-URL check above stays.
	client := ctx.outboundClient()
	if client == nil {
		client = safeHTTPClientStrict(flowWebhookTimeout)
	}
	resp, err := client.Do(req)
	if err != nil {
		call.recordFailure(host)
		return flowOutboundTransportError(err)
	}
	resp.Body.Close()
	// As for run: api, only a transport failure or a 5xx counts against the
	// host; a 4xx is the endpoint answering.
	if resp.StatusCode >= 500 {
		RecordFailure(host)
	} else {
		RecordSuccess(host)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return flowOutboundStatusError(resp.StatusCode, fmt.Errorf("webhook: delivery returned HTTP %d", resp.StatusCode))
	}
	return nil
}

// flowOutboundURLError refuses a URL that is not proved public
// (outboundURLCheck) and says why: a value it is built from is missing, it is
// no absolute address, its host does not resolve, or it names a private
// address. Every one of them fails closed; only the message differs.
func flowOutboundURLError(ctx *FlowContext, kind, call, url string) error {
	refused := ctx.App.outboundRefusal(url)
	if refused == nil {
		return nil
	}
	if err := flowOutboundMissingRefs(ctx, kind); err != nil {
		return err
	}
	if strings.TrimSpace(url) == "" {
		return fmt.Errorf("%s: the url is empty, so nothing was sent; the value it is built from is not set", kind)
	}
	u, err := neturl.Parse(url)
	if err != nil || !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("SECURITY: blocked %s: %s is not an absolute http(s) URL; nothing was sent", call, url)
	}
	if errors.Is(refused, errOutboundUnresolved) {
		return fmt.Errorf("%s: the host %s did not resolve; nothing was sent", kind, u.Hostname())
	}
	return fmt.Errorf("SECURITY: blocked %s to private URL: %s", call, url)
}

// The dispatcher's post-step check cannot undo an external effect. Call this
// after rendering all inputs, before signing/token exchange or delivery.
func flowOutboundMissingRefs(ctx *FlowContext, kind string) error {
	if missing := ctx.takeMissingRefs(); len(missing) > 0 {
		return fmt.Errorf("%s: nothing was sent: %s "+flowNoValueText, kind, strings.Join(missing, ", "))
	}
	return nil
}
