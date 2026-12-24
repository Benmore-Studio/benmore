//go:build !cli

package main

// Flow loading, route registration, event dispatch, and HTTP execution lifecycle.
// Step implementations and parsing live in flows_*.go; persistent scheduling lives in cron.go.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// flowParallelHasSQL reports whether a `parallel` step has any SQL
// (sql / sql_dynamic) step nested anywhere beneath it. Used to reject
// SQL inside a parallel-in-transaction block, where the children would
// otherwise share one non-concurrency-safe *sql.Tx.
func flowParallelHasSQL(parallel *FlowStep) bool {
	var walk func(steps []FlowStep) bool
	walk = func(steps []FlowStep) bool {
		for i := range steps {
			s := &steps[i]
			if s.Type == "sql" || s.Type == "sql_dynamic" {
				return true
			}
			if walk(s.Steps) || walk(s.ElseSteps) || walk(s.OnError) {
				return true
			}
		}
		return false
	}
	return walk(parallel.Steps)
}

// flowValidateParallelTx checks a transactional flow's parallel blocks: in
// a transaction:true flow, parallel children all run against the same
// ctx.Tx, but database/sql's *sql.Tx is explicitly NOT safe for concurrent
// use. Reject any sql/sql_dynamic step nested inside a parallel block of a
// transactional flow at validation time so the author fixes it before it
// ships, instead of hitting a nondeterministic data race at runtime.
// Returns a descriptive error naming the flow, or nil when the flow is
// safe. The write gate refuses the same shape with the same reason
// (flowParallelSQLInTransactionProblems); RegisterFlows logs this error for
// a deployed file and leaves the flow unregistered.
func flowValidateParallelTx(flow *Flow) error {
	if err := flowValidateParallelHTTP(flow); err != nil {
		return err
	}
	if flow == nil || !flow.Transaction {
		return nil
	}
	var walk func(steps []FlowStep) error
	walk = func(steps []FlowStep) error {
		for i := range steps {
			s := &steps[i]
			if s.Type == "parallel" && flowParallelHasSQL(s) {
				return fmt.Errorf("flow %q: a parallel block contains SQL steps but the flow is `transaction: true`. The steps of a parallel block run at the same time and one transaction cannot be shared between them. Move the SQL steps out of the parallel block, or remove `transaction: true`", flow.Name)
			}
			if err := walk(s.Steps); err != nil {
				return err
			}
			if err := walk(s.ElseSteps); err != nil {
				return err
			}
			if err := walk(s.OnError); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(flow.Steps)
}

// RegisterFlows sets up HTTP handlers and cron jobs for all flows.
//
// HTTP-flow patterns may collide with auto-CRUD routes (RegisterCRUD
// runs first in server.go and mounts /api/<table> for every Prisma
// model). http.ServeMux.HandleFunc panics on a duplicate registration,
// which would crash the per-app process on every reload. We guard with
// a recover() per flow so one bad flow can't take the whole app down,
// log a loud error, and continue registering the rest. The write-time
// validator catches the same case prescriptively so agents fix it
// before saving - this is just the runtime safety net for any flows
// that bypassed validation (files already on disk, etc.).
func RegisterFlows(mux appRouteRegistrar, app *App, flows []Flow) map[string]string {
	registered := make(map[string]string)
	registeredSource := make(map[string]string)
	recorder, _ := mux.(*appRouteMux)
	quiet := recorder != nil && recorder.preflight
	listRoutes := !quiet && (app == nil || !app.flowRoutesLogged.Load())
	httpRoutes, cronFlows := 0, 0
	defer func() {
		if quiet {
			return
		}
		if listRoutes {
			if app != nil {
				app.flowRoutesLogged.Store(true)
			}
			return
		}
		log.Printf("  flows: %d HTTP routes and %d cron flows registered", httpRoutes, cronFlows)
	}()
	// An event flow on a name the app serves no table under never starts.
	if !quiet {
		warnFlowEventTables(app, flows)
	}
	for _, flow := range flows {
		f := flow
		if f.Command != nil || f.Trigger.Type == "command" {
			continue
		}
		if err := flowValidateTransactionalResponse(&f); err != nil {
			log.Printf("ERROR: %s - skipping flow registration", err)
			continue
		}
		// Reject SQL-in-parallel-in-transaction at registration time.
		// Skip registering the offending flow (rather than crash the app)
		// and log loudly so the author fixes the unsafe shared-*sql.Tx
		// pattern before it can race.
		if err := flowValidateParallelTx(&f); err != nil {
			log.Printf("ERROR: %s - skipping flow registration", err)
			continue
		}
		switch f.Trigger.Type {
		case "http":
			// Convert :param to {param} for Go 1.22 ServeMux pattern matching
			pattern := flowMuxPattern(f.Trigger.Method, f.Trigger.Path)
			func() {
				defer func() {
					if r := recover(); r != nil {
						// buildAppRouteMux registers flows after every
						// framework route, so a collision lands here and
						// never in framework registration (route_collisions.go).
						collision := flowRouteCollision{Flow: f.Name, File: f.Source, Route: f.Trigger.Method + " " + f.Trigger.Path, Pattern: pattern}
						if recorder != nil {
							collision.Conflict, collision.Source = recorder.conflictingRoute(pattern)
							for name, other := range registered {
								if other == collision.Conflict {
									collision.Source = "flow " + name
									collision.SameFile = f.Source != "" && registeredSource[name] == f.Source
								}
							}
							recorder.flowCollisions = append(recorder.flowCollisions, collision)
						}
						if quiet {
							return
						}
						if recorder == nil {
							log.Printf("ERROR: flow %q at %s collides with an existing route - skipping flow registration. Move the flow to a different path. mux.HandleFunc panicked: %v", f.Name, pattern, r)
							return
						}
						log.Printf("ERROR: %s - skipping flow registration; the app loads without it. %s mux.HandleFunc panicked: %v", collision.summary(true), collision.loadHint(), r)
					}
				}()
				mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
					executeFlowHTTP(app, &f, w, r)
				})
				registered[f.Name] = pattern
				registeredSource[f.Name] = f.Source
				httpRoutes++
				if listRoutes {
					log.Printf("  flow: %s %s → %s", f.Trigger.Method, f.Trigger.Path, f.Name)
				}
			}()

		case "cron":
			// Cron flows are scheduled via the persistent
			// StartCronScheduler path (see mergeFlowCronsIntoConfig in
			// cron.go), not by a sleeping goroutine started here: a
			// goroutine has no persistence, so every reload would
			// restart the schedule window from now. The persistent
			// scheduler uses _benmore_cron_state as the source of
			// truth so edits never reset the timer.
			cronFlows++
			if listRoutes {
				log.Printf("  flow: cron %s → %s (via persistent scheduler)", f.Trigger.Cron, f.Name)
			}
		}
	}
	return registered
}

// FireFlowsForEvent triggers all data-event flows for a given table/event.
//
// Each flow runs on a goroutine of its own, up to flowsEventFanoutLimit at a
// time in the process. Past that a flow runs on the caller's goroutine, the
// request that wrote the row: the write waits for its own flow, which is the
// backpressure that keeps a burst of writes from starting an unbounded number
// of runs.
//
// A flow that holds a document step (flowHoldsFileWorkStep) takes neither
// path: it is queued in its app's document lane (flows_event_documents.go),
// and the write neither runs it nor waits for it.
func FireFlowsForEvent(app *App, event, table string, row map[string]any) {
	app.mu.RLock()
	flows := append([]Flow(nil), app.Flows...)
	app.mu.RUnlock()
	for _, flow := range flows {
		if flow.Trigger.Type != event || flow.Trigger.Table != table {
			continue
		}
		f := flow
		if flowHoldsFileWorkStep(f.Steps) {
			enqueueFlowDocEvent(app, f, table, row)
			continue
		}
		select {
		case flowsEventSem <- struct{}{}:
			safeGo("flows.event:"+f.Name, func() {
				defer func() { <-flowsEventSem }()
				runFlowEvent(app, f, row)
			})
		default:
			runFlowEvent(app, f, row)
		}
	}
}

const flowsEventFanoutLimit = 32

var flowsEventSem = make(chan struct{}, flowsEventFanoutLimit)

// flowHoldsFileWorkStep reports a step, at any depth, that waits for the app's
// file-work slot and then runs a parser or a worker child: `run:
// extract_text`, `run: convert_to_pdf`, `run: export_docx`, `run:
// inspect_private_upload`, `run: render_pdf_signatures`.
func flowHoldsFileWorkStep(steps []FlowStep) bool {
	for i := range steps {
		step := &steps[i]
		switch step.Type {
		case "extract_text", "convert_to_pdf", "export_docx", "inspect_private_upload", "render_pdf_signatures":
			return true
		}
		if flowHoldsFileWorkStep(step.Steps) || flowHoldsFileWorkStep(step.ElseSteps) || flowHoldsFileWorkStep(step.OnError) {
			return true
		}
	}
	return false
}

// flowEventNotStarted records a data-event flow with a document step whose
// run was refused because its app's backlog of such runs was full
// (enqueueFlowDocEvent): a counter, a log line and an error report naming the
// flow, the table and the row, never the row's values.
func flowEventNotStarted(app *App, f Flow, table string, row map[string]any, waiting, waitingBytes int) {
	total := flowDocEventsNotStarted.Add(1)
	id := ""
	if v, ok := row["id"]; ok && v != nil {
		id = valueText(v)
	}
	message := fmt.Sprintf("data-event flow %q was not started for %s row %q: the backlog of event flows with a document step is full (%d runs and %d bytes of rows are waiting for this app; at most %d runs and %d bytes wait per app, %d bytes in the process). These flows run one at a time per app, in the order the rows were written. Enqueue an async flow from the event flow, or pick up unprocessed rows on a schedule.", f.Name, table, id, waiting, waitingBytes, flowDocEventBacklogEntries, flowDocEventBacklogBytes, flowDocEventProcessBytes)
	log.Printf("FLOW ERROR [%s] %s (%d not started since this process started)", f.Name, message, total)
	reportError(app, errorEvent{Source: "server", Kind: "flow", Level: "error", Type: "event_flow_not_started", Message: message, Handled: true,
		Tags: map[string]string{"flow": f.Name, "table": table, "row_id": id}})
}

func runFlowEvent(app *App, f Flow, row map[string]any) {
	runFlowEventWith(app, f, row, nil)
}

// runFlowEventWith is runFlowEvent with a hook that sees the finished
// context (tests).
func runFlowEventWith(app *App, f Flow, row map[string]any, done func(*FlowContext)) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("FLOW EVENT PANIC [%s]: %v", f.Name, r)
		}
	}()
	ctx := &FlowContext{
		App:           app,
		Data:          make(map[string]any),
		Params:        make(map[string]string),
		Writes:        newFlowWriteLog(),
		RequestKeys:   flowEventRowTaint(app, f.Trigger.Table, row),
		backgroundRun: true,
		runLog:        &flowRunLog{flow: f.Name},
	}
	// The row's columns are stored data, not request text: a JSON column
	// still decodes in a JSON body (flows_request_text.go).
	ctx.computedKeys = maps.Clone(ctx.RequestKeys)
	if done != nil {
		defer done(ctx)
	}
	// Seed context with row data. The columns bind as `:name` too, like a
	// request body's fields and an async job's payload: SQLite binds an
	// unknown `:name` as NULL, so with the columns in ctx.Data alone `:title`
	// in an event flow's SQL would silently write NULL while `${{ title }}`
	// worked.
	for k, v := range row {
		ctx.Data[k] = v
		switch val := v.(type) {
		case nil:
			if ctx.NullParams == nil {
				ctx.NullParams = map[string]bool{}
			}
			ctx.Params[k] = ""
			ctx.NullParams[k] = true
		case string:
			ctx.Params[k] = val
		case []byte:
			ctx.Params[k] = string(val)
		case bool, float64, float32, int, int64, json.Number:
			ctx.Params[k] = valueText(val)
		default:
			if b, err := json.Marshal(v); err == nil {
				ctx.Params[k] = string(b)
			}
		}
	}
	committed := runFlowEventTransaction(ctx, f, func(ctx *FlowContext) {
		executeSteps(ctx, f.Steps)
	})
	announceFlowWrites(ctx, committed)
	if ctx.Error != nil {
		log.Printf("FLOW ERROR [%s] %s", f.Name, serverErrorText(flowFailureText(ctx, ctx.Error)))
	}
}

// runFlowEventTransaction owns the transaction lifecycle around a data-event
// flow. The deferred guard is registered immediately after Begin so a panic
// in executeSteps rolls back before runFlowEventWith's outer recover logs it.
func runFlowEventTransaction(ctx *FlowContext, f Flow, execute func(*FlowContext)) bool {
	if f.Transaction {
		tx, err := ctx.App.DB.BeginTx(withWriteTxLabel(context.Background(), "flow:"+f.Name), nil)
		if err != nil {
			log.Printf("FLOW ERROR [%s] begin tx: %s", f.Name, err)
			return false
		}
		ctx.Tx = tx
	}

	var guard *txCommitGuard
	if ctx.Tx != nil {
		guard = &txCommitGuard{tx: ctx.Tx}
		defer guard.rollbackUnlessHandled()
	}

	execute(ctx)
	sealFlowTxReadAudit(ctx)
	committed := false
	if ctx.Tx != nil {
		if ctx.Error != nil {
			ctx.Tx.Rollback()
			guard.MarkHandled()
		} else if err := ctx.Tx.Commit(); err != nil {
			guard.MarkHandled()
			ctx.Error = fmt.Errorf("commit: %w", err)
		} else {
			guard.MarkHandled()
			committed = true
		}
	}
	return committed
}

// flowEventRowTaint is the request-taint set of a data-event flow. The row is
// what the caller just wrote, so its columns are request input for the
// sql_dynamic and enqueue guards, as they were on the write itself. The
// columns the framework sets (the id, owner, tenant, timestamps and session
// keys, and their old_* copies) are trusted: realtime scoping reads the owner
// and tenant from them (sessionlessWriteScope).
//
// The session keys are written over the row only when a session made the
// write (injectSessionContext). When the table has a column of the same name,
// a sessionless write leaves the caller's value there, so that key stays
// request input.
func flowEventRowTaint(app *App, table string, row map[string]any) map[string]bool {
	trusted := map[string]bool{
		"id": true, "user_id": true, "created_at": true, "updated_at": true, "deleted_at": true,
		"user_email": true, "user_role": true, "user_roles": true, "user_group_id": true,
		"_group_id": true, "_group_key": true,
	}
	if group := app.groupConfig(); group != nil && group.Key != "" {
		trusted[group.Key] = true
	}
	if app != nil {
		for _, key := range []string{"user_email", "user_role", "user_roles", "user_group_id"} {
			if hasColumn(app, table, key) {
				delete(trusted, key)
			}
		}
	}
	keys := make(map[string]bool, len(row))
	for k := range row {
		if trusted[k] || trusted[strings.TrimPrefix(k, "old_")] {
			continue
		}
		keys[k] = true
	}
	return keys
}

// The returned error lets internal dispatchers observe failures after a respond
// step (in particular a failed transaction commit), even if headers were sent.
func executeFlowHTTP(app *App, flow *Flow, w http.ResponseWriter, r *http.Request) error {
	return executeFlowHTTPAs(app, flow, w, r, nil)
}

// scheduledActor is supplied only by the scheduler after owner/permission checks.
// It never comes from an HTTP header or body and cannot mint a login session.
func executeFlowHTTPAs(app *App, flow *Flow, w http.ResponseWriter, r *http.Request, scheduledActor *Session) (executionErr error) {
	return executeFlowHTTPAsWithAPIClient(app, flow, w, r, scheduledActor, nil)
}

// executeFlowHTTPAsWithAPIClient is the package-private native-test seam for
// running a parsed HTTP flow against a controlled transport. Production callers
// use executeFlowHTTPAs, which always leaves the client nil and uses the strict
// SSRF-guarded client. URL validation in execAPIRequest remains unconditional.
func executeFlowHTTPAsWithAPIClient(app *App, flow *Flow, w http.ResponseWriter, r *http.Request, scheduledActor *Session, apiClient *http.Client) (executionErr error) {
	if flow != nil && (flow.Command != nil || flow.Trigger.Type == "command") {
		return fmt.Errorf("command declarations cannot execute as ordinary HTTP flows")
	}
	if err := flowValidateTransactionalResponse(flow); err != nil {
		serverError(w, r, app, "flow "+flow.Name, err, "Invalid flow configuration")
		return err
	}
	if err := flowValidateParallelHTTP(flow); err != nil {
		serverError(w, r, app, "flow "+flow.Name, err, "Invalid flow configuration")
		return err
	}
	// Check the browser before a sign-in step can consume a code.
	if err := checkSessionResponseRequest(app, flow, r, scheduledActor); err != nil {
		httpError(w, err.Error(), http.StatusForbidden)
		return err
	}
	var strictJSONBody map[string]any
	if flow.Trigger.StrictJSON {
		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaErr != nil || !strings.EqualFold(mediaType, "application/json") {
			httpError(w, "Invalid JSON request", http.StatusBadRequest)
			return errInvalidStrictJSONRequest
		}
		rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, flowStrictJSONMaxBytes+1))
		if readErr != nil || len(rawBody) > flowStrictJSONMaxBytes {
			httpError(w, "Invalid JSON request", http.StatusBadRequest)
			return errInvalidStrictJSONRequest
		}
		var decodeErr error
		strictJSONBody, decodeErr = decodeStrictFlowJSON(rawBody)
		if decodeErr != nil {
			httpError(w, "Invalid JSON request", http.StatusBadRequest)
			return errInvalidStrictJSONRequest
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
	}
	privateFlow, connectorRead := r.Context().Value(appMCPPrivateFlowKey{}).(*appMCPPrivateFlow)
	if connectorRead && (privateFlow == nil || privateFlow.flow != flow || appMCPReadFlowPolicy(flow) != nil || getSession(app, r) == nil) {
		httpError(w, "Connector grant denied", 403)
		return errAppMCPGrantDenied
	}
	// Declarative rate limiting (opt-in via `rate_limit:` on on.request).
	// Reject over-limit requests with 429 + Retry-After BEFORE any work runs.
	if flow.RateLimit != nil {
		limit := flow.RateLimit.inApp(app)
		key := rateLimitKey(app, limit.Scope, r)
		if scheduledActor != nil {
			key = rateLimitKeyForSession(scheduledActor, limit.Scope, r)
		} else if connectorRead && limit.Scope == "ip" {
			// A connector call is in-process and has no client address; an
			// ip bucket would be one bucket shared by every connected user.
			key = "mcp:u:" + strconv.FormatInt(privateFlow.actor.UserID, 10)
		}
		if ok, retry, _ := flowLimiterFor(app, flow, limit).Check(key); !ok {
			refuseFlowRateLimited(w, limit, key, retry)
			if scheduledActor != nil {
				return errScheduledFlowRateLimited
			}
			return
		}
	}
	if flow.asksStepUp() && (scheduledActor != nil || connectorRead) {
		httpError(w, errFlowStepUpUnattended.Error(), http.StatusForbidden)
		return errFlowStepUpUnattended
	}
	// Taken out before anything below binds the body.
	var proof flowProof
	if flow.ConfirmPassword {
		var err error
		if proof, err = takeFlowProof(app, r); err != nil {
			if !answerIfRequestBodyTooLarge(w, err) {
				httpError(w, err.Error(), http.StatusBadRequest)
			}
			return
		}
		for _, field := range flowProofFields {
			delete(strictJSONBody, field)
		}
	}
	ctx := &FlowContext{
		App:       app,
		flowName:  flow.Name,
		Request:   r,
		Writer:    w,
		apiClient: apiClient,
		Data:      make(map[string]any),
		Params:    make(map[string]string),
		// Taint set: every key written below originates from the inbound
		// request, so sql_dynamic must treat it as untrusted (see
		// flowDynamicGuardRequestRefs).
		RequestKeys: make(map[string]bool),
		Writes:      newFlowWriteLog(),
		// A scheduled or connector run has no caller to stream to.
		liveResponse:  scheduledActor == nil && !connectorRead,
		backgroundRun: scheduledActor != nil,
		runLog:        &flowRunLog{flow: flow.Name},
	}
	if ctx.liveResponse && !flow.Async {
		ctx.oauthTokens = &oauthTokenVault{}
	}
	defer func() { executionErr = ctx.Error }()
	// A proxy step that failed after writing part of its answer: abort the
	// connection (net/http then never ends the chunked body or sends a short
	// Content-Length as complete), after every other deferred cleanup ran.
	// Only a request a net/http server is serving; an in-process recorder
	// (probe_route) keeps the truncated body instead of a panic.
	defer func() {
		if ctx.responseAborted && r.Context().Value(http.ServerContextKey) != nil {
			panic(http.ErrAbortHandler)
		}
	}()

	// Transactional responses stay private until COMMIT succeeds.
	var responseBuffer *flowResponseBuffer
	if flow.Transaction {
		responseBuffer = newFlowResponseBuffer()
		ctx.Writer = responseBuffer
	}

	// Extract path params from the original :param definitions
	pathParts := strings.Split(flow.Trigger.Path, "/")
	reqParts := strings.Split(r.URL.Path, "/")
	for i, part := range pathParts {
		if strings.HasPrefix(part, ":") && i < len(reqParts) {
			paramName := strings.TrimPrefix(part, ":")
			ctx.Params[paramName] = reqParts[i]
			ctx.Data[paramName] = reqParts[i]
			ctx.RequestKeys[paramName] = true
		}
	}
	// Also try Go 1.22 PathValue for {param} patterns
	for _, part := range pathParts {
		if strings.HasPrefix(part, ":") {
			paramName := strings.TrimPrefix(part, ":")
			if val := r.PathValue(paramName); val != "" {
				ctx.Params[paramName] = val
				ctx.Data[paramName] = val
				ctx.RequestKeys[paramName] = true
			}
		}
	}

	// The route's :param segments select the resource. A query or form value
	// of the same name may repeat a path value but not replace it: anything
	// that judges the URL path (logs, upstream path rules, a reader of
	// /x/5) would see another resource than the flow acts on. JSON body
	// values of a path name are ignored below (path wins), not refused.
	pathParams := make(map[string]string, len(ctx.Params))
	for name, value := range ctx.Params {
		pathParams[name] = value
	}
	rejectPathConflict := func(name string, values []string) bool {
		pathValue, exists := pathParams[name]
		if !exists {
			return false
		}
		for _, value := range values {
			if value != pathValue {
				httpError(w, "Conflicting flow path parameter", http.StatusBadRequest)
				return true
			}
		}
		return false
	}

	// Extract query params, except on a verified flow. No verifier signs
	// the query string (body verifiers sign the body, the shared-secret
	// header forms sign nothing, hmac_sha256_path_bearer signs one path
	// segment), so on a `verify:` route the query is input anyone who
	// replays one signed request can rewrite: `?id=evt_forged` on a
	// replayed Stripe event would replace the signed `id`, and a name the
	// body leaves unset could be added. Such a flow binds nothing from it
	// (`run: parse` reads only the body's form fields, verifiedRequest).
	// A recipe that signs the full URL would be the one exception; none
	// exists. The route's own path parameters still bind above. Its query
	// is not checked against them either, so a bad signature stays a 401.
	verifiedFlow := flow.VerifyConfig != nil || flow.Verify != ""
	ctx.verifiedRequest = verifiedFlow
	queryKeys := make(map[string]bool)
	for k, v := range r.URL.Query() {
		if len(v) > 0 && !verifiedFlow {
			if rejectPathConflict(k, v) {
				return
			}
			ctx.Params[k] = v[0]
			ctx.Data[k] = v[0]
			ctx.RequestKeys[k] = true
			queryKeys[k] = true
		}
	}
	// hmac_sha256_path_bearer authenticates one path segment and nothing
	// else; an unsigned body field of the same name must not replace it.
	signedPathParam := ""
	if flow.VerifyConfig != nil && flow.VerifyConfig.Recipe == "hmac_sha256_path_bearer" {
		signedPathParam = flow.VerifyConfig.PathParam
	}

	// Verify inbound webhooks against the untouched request body. This must
	// stay before ParseForm and JSON binding: both consume r.Body, and an HMAC
	// over reconstructed or truncated bytes is not the provider's signature.
	// Path params are already available above for path-bound bearer recipes.
	// Rich recipe form takes precedence over the legacy string form so flows
	// can migrate without an ambiguous verification order.
	if flow.VerifyConfig != nil {
		if err := runVerifyRecipe(flow.VerifyConfig, r, app.Dir); err != nil {
			log.Printf("FLOW VERIFY REJECT [%s]: %s", flow.Name, err)
			if errors.Is(err, errVerifyBodyTooLarge) {
				httpError(w, "Request body too large", http.StatusRequestEntityTooLarge)
			} else {
				httpError(w, "Invalid signature", http.StatusUnauthorized)
			}
			return
		}
	} else if flow.Verify != "" {
		// The provider verifiers read the whole body; buffer it under the
		// same cap as the recipe form first, so an unauthenticated caller
		// cannot make the process hold an arbitrarily large body.
		if _, err := readVerifyBody(r, flowJSONBodyLimit(app.Dir)); err != nil {
			if errors.Is(err, errVerifyBodyTooLarge) {
				httpError(w, "Request body too large", http.StatusRequestEntityTooLarge)
			} else {
				httpError(w, "Invalid signature", http.StatusUnauthorized)
			}
			return
		}
		if !verifyWebhookSignature(flow, r, app.Dir) {
			log.Printf("FLOW VERIFY REJECT [%s]: `verify: %s`: %s", flow.Name, flow.Verify, headerVerifyRejection(flow, r))
			httpError(w, "Invalid signature", http.StatusUnauthorized)
			return
		}
	} else if strings.TrimSpace(flow.Secret) != "" {
		// `secret:` says the route expects signed requests, and with no
		// `verify:` nothing names how to check one. Running the flow would
		// treat every caller as the signer, so the route refuses them all.
		log.Printf("FLOW VERIFY REJECT [%s]: `secret:` is set with no `verify:`, so no signature can be checked; add `verify:` (api(at:\"verify\"))", flow.Name)
		httpError(w, "Invalid signature", http.StatusUnauthorized)
		return
	}

	// Extract POST form data (application/x-www-form-urlencoded or multipart)
	if r.Method == "POST" {
		// A body over the cap would bind no fields and run the flow with
		// empty input; answer 413 instead. After any other parse error the
		// fields that parsed are bound.
		if err := parseFormBody(r); answerIfRequestBodyTooLarge(w, err) {
			return
		}
		for k, v := range r.PostForm {
			if len(v) > 0 && k != "csrf_token" && (signedPathParam == "" || k != signedPathParam) {
				if rejectPathConflict(k, v) {
					return
				}
				ctx.Params[k] = v[0]
				ctx.Data[k] = v[0]
				ctx.RequestKeys[k] = true
			}
		}
	}

	// Extract JSON body fields into ctx.Params, as path params, the
	// query string and form-encoded bodies populate it - so `POST
	// /api/foo` with {"customer_id":"abc"} binds `:customer_id` in
	// subsequent SQL steps. Any object-shaped JSON body lands the same
	// way as a form body. Body is restored on r.Body so downstream
	// `parse:` steps still see it.
	if connectorRead || scheduledActor != nil || r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.Contains(ct, "application/json") && r.Body != nil {
			limit := flowJSONBodyLimit(app.Dir)
			if flow.Async {
				limit = flowJSONBodyDefaultBytes // stored in the job row
			}
			rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, limit+1))
			// An oversized body cut at the limit would bind nothing (the
			// cut JSON does not decode) and run the flow with every field
			// empty. It answers 413 with the limit instead, and a body
			// that could not be read answers 400: neither runs a step.
			if readErr == nil && int64(len(rawBody)) > limit {
				readErr = &errRequestBodyTooLarge{limit: limit, queued: flow.Async}
			}
			if readErr != nil {
				if !answerIfRequestBodyTooLarge(w, readErr) {
					httpError(w, "Invalid flow request body", http.StatusBadRequest)
				}
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(rawBody))
			var data map[string]any
			decode := func() error {
				if flow.Trigger.StrictJSON {
					data = strictJSONBody
					if flowCodeResponse(flow.Steps) != "" {
						// Keep proofs out of the SQL/template bindings.
						data = maps.Clone(strictJSONBody)
						for _, key := range []string{"code", "challenge", "mfa_code"} {
							delete(data, key)
						}
					}
					return nil
				}
				if !connectorRead {
					return unmarshalJSONExact(rawBody, &data)
				}
				decoder := json.NewDecoder(bytes.NewReader(rawBody))
				decoder.UseNumber()
				return decoder.Decode(&data)
			}
			if err := decode(); len(flow.Trigger.Inputs) > 0 && (err != nil || data == nil) {
				httpError(w, "Flow request body must be a JSON object", http.StatusBadRequest)
				return
			} else if err == nil {
				// strict_json promises one unambiguous object: a query field
				// that names a body key would be a second value for it (a
				// verified flow binds no query field, so has none).
				if flow.Trigger.StrictJSON {
					for k := range data {
						if queryKeys[k] {
							httpError(w, "Invalid JSON request", http.StatusBadRequest)
							return
						}
					}
				}
				// A later parse step can consume body values even when query/path
				// binding wins. Validate every declared body value before skipping it.
				bodyInputs := make(map[string]FlowInput)
				for name := range data {
					if input, ok := flow.Trigger.Inputs[name]; ok {
						bodyInputs[name] = input
					}
				}
				if err := validateFlowInputValues(bodyInputs, data); err != nil {
					httpRefusal(w, err.Error(), http.StatusUnprocessableEntity, refusalFlowInput)
					return
				}
				for k, v := range data {
					// A path, form or query value keeps its name (a verified
					// flow bound no query value, so its signed body is never
					// displaced by one).
					if _, taken := ctx.Params[k]; taken {
						continue
					}
					// JSON null → bind SQL NULL via NullParams sidecar.
					// The default arm would json.Marshal nil to the
					// literal "null" string.
					if v == nil {
						ctx.Params[k] = ""
						if ctx.NullParams == nil {
							ctx.NullParams = map[string]bool{}
						}
						ctx.NullParams[k] = true
						ctx.Data[k] = nil
						ctx.RequestKeys[k] = true
						continue
					}
					switch val := v.(type) {
					case string:
						ctx.Params[k] = val
					case bool, float64, int, int64:
						ctx.Params[k] = valueText(val)
					default:
						// Slices/maps: store as JSON string so SQL
						// json_each(:name) consumes them naturally.
						if b, err := json.Marshal(v); err == nil {
							ctx.Params[k] = string(b)
						}
					}
					ctx.Data[k] = v
					ctx.RequestKeys[k] = true
				}
			}
		}
	}

	// CSRF + Bearer gate for state-changing HTTP-triggered flows. Mirrors
	// the CRUD/workflow/webhook handlers: a cookie-authenticated, mutating
	// request must carry a valid CSRF token; Bearer-token (API) callers are
	// exempt because they don't ride on ambient cookies. Without this,
	// HTTP flows would be a mutation surface a cross-site form could
	// drive using the victim's session cookie.
	//
	// The check is scoped to requests that actually carry the session
	// cookie: CSRF is an ambient-credential attack, so a request with no
	// session cookie has no victim session to ride and is not a
	// CSRF vector (this also preserves cookieless API/webhook callers).
	// GET/HEAD/OPTIONS are nullipotent by convention and skip the check.
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		// A flow reads nothing from a multipart body. validateCSRF looks for
		// its token with r.FormValue, which parses a multipart body unless
		// the form is already parsed, and only a POST has parsed it (above).
		// Left to FormValue, a cookie request to a PUT, PATCH or DELETE flow
		// would hand that body's text fields to a later `run: parse` step and
		// have its `_csrf` field accepted, where a POST and a Bearer request
		// read neither. ParseForm reads the query and an urlencoded body only.
		if r.Form == nil {
			_ = r.ParseForm()
		}
		// Connector dispatch (connectorRead) is an in-process call whose request
		// carries no cookie; it is recognized only through an unexported context
		// value no HTTP request can supply.
		if c, _ := requestSessionCookie(r); c != nil && !connectorRead && !isBearerAuth(r) && !validateCSRF(r) {
			writeCSRFRefused(w, "Invalid CSRF token")
			return
		}
	}

	// Identity keys are server-owned in EVERY flow. Strip any request-supplied
	// value first: an auth-required flow re-populates them from the session
	// below, and a public flow must never bind a caller-claimed user id or
	// tenant (it gets the real identity only if the caller is signed in).
	stripRequestIdentityKeys(ctx)
	if flow.Trigger.CallerIP && ctx.liveResponse {
		ctx.Data[flowRequestIPKey] = clientIP(r)
		ctx.RequestKeys[flowRequestIPKey] = true
	}
	// Step outputs can shadow request names; retain the declared input values
	// before that move so both optional and required inputs remain checked.
	inputValues := make(map[string]any, len(flow.Trigger.Inputs))
	for name := range flow.Trigger.Inputs {
		if value, present := ctx.Data[name]; present {
			inputValues[name] = value
		}
	}
	// An optional input the caller left out takes its declared default, bound
	// like a request value (before the step-name shadowing below, so it moves
	// with the request values). Validation still checks only what the caller
	// sent, so a required input is still refused when missing.
	bindFlowInputDefaults(ctx, flow.Trigger.Inputs, inputValues)
	shadowStepNamedRequestKeys(ctx, flow.Steps)
	// `auth: optional`: a signed-in caller gets everything an auth-required
	// flow binds (user.*, user_group_id, the tenant key); an anonymous caller
	// is let through with null identity, as on a public flow.
	//
	// A scoped credential acts as its user only through declared
	// permissions:, which this branch excludes. When the switch in
	// flows_scoped_credentials.go is set it is treated here like a caller
	// with no credential; otherwise it keeps its session and the app log
	// names the flow (below).
	var optionalSession *Session
	if scheduledActor == nil && flow.Auth == "optional" && flow.Role == "" && len(flow.Permissions) == 0 {
		optionalSession = getSession(app, r)
		if scopedFlowUnpermitted(flow, optionalSession) && scopedFlowsRequirePermissions() {
			optionalSession = nil
		}
	}
	if scheduledActor == nil && optionalSession == nil && flow.Auth != "required" && flow.Role == "" && len(flow.Permissions) == 0 {
		// Anonymous default: identity placeholders bind SQL NULL.
		if ctx.NullParams == nil {
			ctx.NullParams = map[string]bool{}
		}
		for _, key := range []string{"user_id", "user_email", "_group_id", "_group_key"} {
			ctx.Params[key] = ""
			ctx.NullParams[key] = true
		}
		if flow.Auth == "optional" && scheduledActor == nil {
			// Request `user` fields were stripped above (flowIdentityKeys).
			ctx.Data["user"] = AnonymousUserFields(app.DB)
			ctx.Data["user_id"] = nil
			ctx.Data["user_email"] = nil
		}
		if session := getSession(app, r); session != nil {
			ctx.privateResponse = true
			bind := true
			if scopedFlowUnpermitted(flow, session) {
				if scopedFlowsRequirePermissions() {
					bind = false
				} else {
					logScopedFlowWithoutPermissions(app, flow, session, true)
				}
			}
			if bind {
				delete(ctx.NullParams, "user_id")
				delete(ctx.NullParams, "user_email")
				ctx.Data["user_id"] = session.UserID
				ctx.Data["user_email"] = session.Email
				ctx.Params["user_id"] = fmt.Sprint(session.UserID)
				ctx.Params["user_email"] = session.Email
			}
		}
	}

	// Auth enforcement for HTTP-triggered flows
	if scheduledActor != nil || optionalSession != nil || flow.Auth == "required" || flow.Role != "" || len(flow.Permissions) > 0 {
		session := scheduledActor
		if session == nil {
			session = optionalSession
		}
		if session == nil {
			session = getSession(app, r)
		}
		if session == nil {
			// RFC 9728 pointer so MCP clients hitting an auth-required
			// flow discover the app's OAuth provider and start the flow.
			SetAppOAuthChallenge(w, r)
			if presentedCredentialAwaitsVerification(app, r) {
				httpJSON(w, http.StatusUnauthorized, unverifiedCredentialBody(app))
				return
			}
			httpError(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		// Each role the gate names is matched against every role the
		// session holds (the primary column, grants in _benmore_user_roles,
		// the tenant membership role), and one match admits the caller;
		// `admin` admits only a global admin (flowRoleAllowed,
		// flows_role_gate.go).
		if flow.Role != "" && !flowRoleAllowed(session, flow.Role) {
			httpError(w, "Forbidden", http.StatusForbidden)
			return
		}
		// A scoped credential (an API token or Bearer session minted with
		// explicit scopes, a connector grant) is narrowed by auto-CRUD table
		// by table. A flow has no table of its own, so its only scope is the
		// permissions: it declares. A scoped credential reaching a flow that
		// declares none is refused (403) when the switch in
		// flows_scoped_credentials.go is set; otherwise the call runs and the
		// app log names the flow. Unscoped credentials and ordinary sign-ins
		// are unaffected.
		if scopedFlowUnpermitted(flow, session) {
			if scopedFlowsRequirePermissions() {
				httpError(w, scopedCredentialFlowRefusal, http.StatusForbidden)
				return
			}
			logScopedFlowWithoutPermissions(app, flow, session, flow.Auth == "optional" && flow.Role == "")
		}
		if len(flow.Permissions) > 0 && !scopesWithin(session.Scopes, strings.Join(flow.Permissions, " ")) {
			httpError(w, "Forbidden", http.StatusForbidden)
			return
		}
		// Inject session context. The flat keys (user_id / user_email /
		// user_role) stay for flows that read them. The `user` object
		// is the supported form - it carries every non-sensitive column
		// on _benmore_users (first_name, last_name, plan, verified,
		// custom signup_fields, …), so `${{ user.first_name }}` /
		// `${{ user.plan }}` resolve the same way `{{user.field}}` does
		// in templates.
		for key := range ctx.Data {
			if strings.HasPrefix(key, "user.") {
				delete(ctx.Data, key)
				delete(ctx.Params, key)
				delete(ctx.RequestKeys, key)
				delete(ctx.NullParams, key)
			}
		}

		ctx.Data["user_id"] = session.UserID
		ctx.Data["user_email"] = session.Email
		ctx.Data["user_role"] = session.Role
		ctx.Session = session
		if userRow := LoadUserFields(app.DB, session.UserID); userRow != nil {
			if scheduledActor != nil {
				userRow["role"] = session.Role
			}
			ctx.Data["user"] = userRow
		} else {
			// Fall back to the session-only fields so `${{ user.id }}` /
			// `${{ user.email }}` / `${{ user.role }}` still resolve even
			// if the user row is unreachable (rare - would mean the row
			// was deleted between session lookup and field load).
			ctx.Data["user"] = map[string]any{
				"id":    session.UserID,
				"email": session.Email,
				"role":  session.Role,
			}
		}

		for _, key := range flowIdentityKeys {
			delete(ctx.Params, key)
			delete(ctx.NullParams, key)
			delete(ctx.RequestKeys, key)
		}
		// `${{ user.group_id }}` / `${{ user.org_id }}` translate to
		// user_group_id: the caller's current tenant (an admin's act-as
		// tenant), as in hooks. It is set here from the session, so a
		// same-named request field never supplies it.
		delete(ctx.Data, "user_group_id")
		if gid := session.EffectiveGroupID(); gid != "" {
			ctx.Data["user_group_id"] = gid
			ctx.Params["user_group_id"] = gid
		}
		ctx.Params["user_id"] = fmt.Sprint(session.UserID)
		ctx.Params["user_email"] = session.Email
		ctx.Params["user_role"] = session.Role
		ctx.Data["_group_id"] = ""
		ctx.Data["_group_key"] = ""
		ctx.Params["_group_id"] = ""
		ctx.Params["_group_key"] = ""

		// Tenant row-scoping affordance for flow SQL. When this app is
		// multi-tenant (groups configured) and the session is bound to a
		// tenant (and is not an admin bypassing scope), expose the
		// server-resolved effective tenant key so authored SQL can scope
		// rows with a TRUSTED value (e.g. `WHERE <group_key> = :_group_id`)
		// instead of trusting a request-supplied group id. This is bound,
		// never request-tainted, so it stays usable even from sql_dynamic.
		if group := app.groupConfig(); group != nil && group.Key != "" && session.EffectiveHasGroup() && !session.IsAdminBypass() {
			gid := session.EffectiveGroupID()
			ctx.Params["_group_id"] = gid
			ctx.Data["_group_id"] = gid
			ctx.Data["_group_key"] = group.Key
			ctx.Params["_group_key"] = group.Key
		}
	}

	// Profile values under `user` (first_name, signup_fields, ...) are text
	// the caller wrote: request input for sql_dynamic and the outbound-host
	// checks, like a request field (flows_user_taint.go).
	markFlowUserProfileInput(ctx)

	if err := validateFlowInputValues(flow.Trigger.Inputs, inputValues); err != nil {
		httpRefusal(w, err.Error(), http.StatusUnprocessableEntity, refusalFlowInput)
		return
	}
	// After the inputs, so that a mistyped field does not cost an attempt or
	// a one-time code.
	if !flowStepUpPassed(w, r, app, flow, ctx.Session, proof) {
		return
	}

	var codeRequest flowCodeRequest
	var codeUser int64
	if flowCodeResponse(flow.Steps) != "" {
		var verify bool
		codeRequest, verify = prepareFlowCode(ctx, flow, strictJSONBody, w)
		if !verify {
			return
		}
		defer lockAttempt(codeRequest.lockKey())()
		if isAccountLocked(app.DB, codeRequest.lockKey()) || authIsIPLocked(app.DB, clientIP(r)) {
			httpError(w, "Too many sign-in attempts", 429)
			return
		}
	}
	if connectorRead {
		closeConn, err := startAppMCPReadFlow(ctx)
		if err != nil {
			serverError(w, r, app, "flow "+flow.Name, err, "Connector read unavailable")
			ctx.Error = err
			return
		}
		defer closeConn()
	}

	// Async flow: enqueue + respond {job_id, status_url} immediately.
	// The background worker (StartJobWorker) picks the job up and runs
	// runFlowJob with the captured ctx.Data. A flow that fans out
	// across slow upstream APIs is then not bound by a gateway's request
	// timeout - clients poll status_url instead of holding a connection
	// open. Steps that depend on http.ResponseWriter (respond, redirect)
	// silently no-op in the worker - the HTTP response was already sent.
	if flow.Async {
		payload := make(map[string]any, len(ctx.Data))
		for k, v := range ctx.Data {
			payload[k] = v
		}
		// The request-taint set must survive the async boundary, or the
		// worker runs sql_dynamic with no taint and its guard never fires.
		// Written after the copy so a request field of the same name cannot
		// forge or clear it.
		if len(ctx.RequestKeys) > 0 {
			keys := make([]string, 0, len(ctx.RequestKeys))
			for k := range ctx.RequestKeys {
				keys = append(keys, k)
			}
			payload[flowRequestKeysPayloadField] = keys
		} else {
			delete(payload, flowRequestKeysPayloadField)
		}
		// Nothing has run yet, so nothing is secret-derived or computed; a
		// request field of a reserved name must not reach the worker as
		// either set.
		delete(payload, flowSecretKeysPayloadField)
		delete(payload, flowComputedKeysPayloadField)
		delete(payload, flowSQLTextKeysPayloadField)
		// Except the caller's profile values, which are stored data
		// (markFlowUserProfileInput): they keep decoding in the worker's
		// JSON bodies, as in a synchronous run.
		if keys := flowUserProfileKeys(ctx); len(keys) > 0 {
			payload[flowComputedKeysPayloadField] = keys
		}
		// The signed-in caller the job runs for, so the worker can re-check
		// the account before it acts for them (flowJobActorLive). Written
		// after the copy, like the taint set, so a request can't set it.
		if ctx.Session != nil && ctx.Session.UserID > 0 {
			payload[flowJobActorPayloadField] = snapshotFlowJobActor(ctx.Session)
		} else {
			delete(payload, flowJobActorPayloadField)
		}
		// The worker has no request, so a `run: parse` body step would read
		// nothing there. Carry the body (already verified and size-capped
		// above) as that step reads it. Written after the copy, like the
		// fields above, so a request field of the same name cannot forge it.
		delete(payload, flowRequestBodyPayloadField)
		if flowReadsRequestBody(flow.Steps) {
			body, err := queueFlowParseBody(r, ctx.verifiedRequest)
			if err != nil {
				if !answerIfRequestBodyTooLarge(w, err) {
					httpError(w, "Invalid flow request body", http.StatusBadRequest)
				}
				return
			}
			payload[flowRequestBodyPayloadField] = body
		}
		jobID, jobToken, err := enqueueFlowJob(app.DB, "", flow.Name, payload, nil, flowJobMaxAttempts(flow))
		if err != nil {
			// Nothing was queued; the same request can be sent again.
			if respondDatabaseBusy(w, r, "flow "+flow.Name+" enqueue", err) {
				return
			}
			id := recordRequestError(r, serverErrorDetail("flow "+flow.Name+" enqueue", err))
			log.Printf("FLOW ASYNC ENQUEUE ERROR [%s]: %s (request %s)", flow.Name, err, id)
			answerServerError(w, app, http.StatusInternalServerError, id, err, "Internal error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]any{
			"job_id": jobID,
			"status": "pending",
			// status_url carries the capability token - the submitter polls
			// with it; without it the job id alone can't read status/error.
			"status_url": fmt.Sprintf("/api/_jobs/%d/status?token=%s", jobID, jobToken),
			"flow":       flow.Name,
		})
		return
	}

	// A synchronous run has a time limit (flows_time_limit.go); its context
	// carries the deadline into the transaction and the steps. Scheduled and
	// connector runs keep their own bounds.
	if scheduledActor == nil && !connectorRead {
		defer startFlowTimeLimit(ctx, flow, w, r)()
	}

	// Start transaction if flow requires it
	var guard *txCommitGuard
	if flow.Transaction && connectorRead {
		if err := appMCPReadFlowTransaction(ctx, "BEGIN"); err != nil {
			ctx.Error = err
			return
		}
		defer appMCPReadFlowTransaction(ctx, "ROLLBACK")
	} else if flow.Transaction {
		tx, err := app.DB.BeginTx(withWriteTxLabel(ctx.execContext(), "flow:"+flow.Name), nil)
		if err != nil {
			// A busy database gets its one journal line with the answer.
			if !isDatabaseBusyError(err) {
				log.Printf("FLOW ERROR [%s] begin tx: %s", flow.Name, err)
			}
			ctx.Error = err
		} else {
			ctx.Tx = tx
			// guard (txCommitGuard, jobs.go) finalizes the *sql.Tx exactly once even
			// if executeSteps PANICS. recoverMiddleware (the server)
			// is the OUTERMOST defer and swallows the panic, so without this the stack
			// unwinds straight past the commit/rollback below and the *sql.Tx is never
			// finalized: its connection never returns to the pool, and under SQLite WAL
			// an unreturned write-tx holds the app's write lock UNTIL RESTART, so
			// every later write fails with "database is locked". cron.go and
			// jobs.go guard their tx paths the same way; this is the HTTP flow route.
			guard = &txCommitGuard{tx: tx}
			defer guard.rollbackUnlessHandled()
		}
	}

	if ctx.Error == nil {
		if codeRequest.purpose != "" {
			var err error
			codeUser, err = codeRequest.run(ctx, flow)
			if err != nil && ctx.Error == nil {
				ctx.Error = err
				ctx.Stopped = true
				ctx.errorResponse = true
				status := http.StatusServiceUnavailable
				if errors.Is(err, sql.ErrNoRows) || errors.Is(err, errFlowCodeGuess) {
					status = http.StatusUnauthorized
				}
				httpJSON(ctx.Writer, status, map[string]string{"error": "Sign-in expired or refused"})
			}
		} else {
			executeSteps(ctx, flow.Steps)
		}
	}
	if responseBuffer != nil && responseBuffer.err != nil && ctx.Error == nil {
		ctx.Error = responseBuffer.err
	}
	// The answer is part of the transaction. A respond step that could not
	// produce its own (a reference with no value) has put the
	// template_unresolved envelope in the buffer and stopped the run with no
	// step error; committing here would keep every write, queued job and
	// notification of a request the caller is told failed, and a retry would
	// write them twice. Fail the run so it rolls back, and keep the buffered
	// envelope as the answer, as for an on_error handler's response.
	if ctx.Tx != nil && ctx.Error == nil && ctx.respondFailure != nil {
		ctx.Error = fmt.Errorf("%w (the respond step could not produce its answer, so the transaction was rolled back)", ctx.respondFailure)
		ctx.FailedStep, ctx.FailedType = ctx.respondFailureStep, "respond"
		ctx.errorResponse = true
	}
	// compliance: hipaa - the run's read events commit with its writes, or
	// the run rolls back.
	sealFlowTxReadAudit(ctx)

	// Commit or rollback transaction
	committed := false
	if ctx.Tx != nil {
		if ctx.Error != nil {
			ctx.Tx.Rollback()
		} else {
			if err := ctx.Tx.Commit(); err != nil {
				if !isDatabaseBusyError(err) {
					log.Printf("FLOW ERROR [%s] commit: %s", flow.Name, err)
				}
				ctx.Error = err
			} else {
				committed = true
			}
		}
		guard.MarkHandled()
	}
	if codeRequest.purpose != "" {
		if committed {
			invalidateRequestSession(r)
			recordLoginAttempt(app.DB, codeRequest.lockKey(), true)
			if codeRequest.purpose == codeSignup {
				FireUserHooks(app, "insert", codeUser)
			}
		} else if errors.Is(ctx.Error, errFlowCodeGuess) {
			if errors.Is(ctx.Error, errFlowMFAGuess) {
				recordLoginAttempt(app.DB, mfaLockKey(codeUser), false)
			}
			recordLoginAttempt(app.DB, codeRequest.lockKey(), false)
			recordLoginAttempt(app.DB, authIPLockKey(clientIP(r)), false)
			auditSignInRefused(app, "otp", "invalid_code", 0, codeRequest.identifier)
		}
	}
	if connectorRead && flow.Transaction {
		statement := "COMMIT"
		if ctx.Error != nil {
			statement = "ROLLBACK"
		}
		if err := appMCPReadFlowTransaction(ctx, statement); err != nil {
			ctx.Error = err
		}
	}
	// The cause, for the server-side record: a connector read's result
	// replaces it with a fixed failure code below.
	failure := ctx.Error
	if connectorRead && ctx.Error != nil {
		ctx.Error = appMCPResultFailure("incomplete_result")
	}
	// Whether a failed run left a write behind decides if its caller may be
	// told to send the request again (the busy answer below).
	wroteDurably := committed || ctx.Writes.keptOutsideTransaction()
	announceFlowWrites(ctx, committed)
	// compliance: hipaa - rows whose read could not be audited are never
	// released: the buffered answer is discarded and the caller gets a 5xx.
	if ctx.readAuditErr != nil && ctx.Error == nil {
		ctx.Error = ctx.readAuditErr
		failure = ctx.Error
	}
	if responseBuffer != nil {
		// An error handler may deliberately answer after the failed transaction
		// rolls back. Keep the original failure, and never release an incomplete
		// buffer or a failed connector read's result.
		canRespond := ctx.readAuditErr == nil && (ctx.Error == nil || ctx.errorResponse && !connectorRead)
		if canRespond && responseBuffer.err == nil && responseBuffer.status != 0 {
			responseBuffer.flushTo(w)
		} else if ctx.Error != nil {
			// Discard output produced before a rollback or failed commit.
			ctx.Writer = w
			ctx.Stopped = false
		}
	}

	// A failed flow's request log row carries what broke (failing step, its
	// type, the error and the step hint), under the request id its answer
	// carries; the journal keeps the FLOW ERROR lines.
	requestID := ""
	if ctx.Error != nil {
		// A step (or the begin or commit) the database was too busy to run is
		// load, not a fault of the flow: 503 with Retry-After and one
		// DATABASE BUSY line, in place of flow_no_response and the FLOW ERROR
		// lines (database_busy.go). The answer invites the caller to send the
		// request again, so it is given only when nothing the run wrote was
		// kept: its transaction rolled back, or it has none and no statement
		// before the busy one wrote. A flow without a transaction that had
		// already written keeps flow_no_response, as does a run its own
		// handler answered or a time limit ended.
		if !ctx.Stopped && !wroteDurably && isDatabaseBusyError(ctx.Error) && !(ctx.execCtx != nil && flowStoppedByTimeLimit(ctx)) {
			writeDatabaseBusy(w, noteDatabaseBusy(r, "flow "+flow.Name, flowFailureDetail(flow, ctx, failure)))
			return
		}
		requestID = recordRequestError(r, flowFailureDetail(flow, ctx, failure))
		noteFlowFailure(r, flow.Name, ctx.FailedStep, failure, ctx.Stopped)
		if requestEndedError(r, failure) {
			noteRequestEnded(r)
		}
		// One line, credential-shaped text redacted: the request log row's
		// form of the same error, findable with `benmore tail --grep <id>`.
		log.Printf("FLOW ERROR [%s] %s (request %s)", flow.Name, serverErrorText(flowFailureText(ctx, failure)), requestID)
		if !ctx.Stopped {
			if answerPDFRefusal(w, ctx.Error, requestID) {
				return
			}
			// A time limit ended the run: the outcome is known, so say it.
			if ctx.execCtx != nil && flowStoppedByTimeLimit(ctx) {
				writeFlowTimeLimit(w, flow, ctx, flow.Transaction && !committed, requestID)
				return
			}
			// A write past the app's storage limit is a capacity condition the
			// caller can act on, not a server fault.
			if respondStorageFull(w, app, ctx.Error) {
				return
			}
			// So is a body over the limit a parse step reads.
			w.Header().Set(requestIDHeader, requestID)
			if answerIfRequestBodyTooLarge(w, ctx.Error) {
				return
			}
			// And a body a parse step could not read as JSON.
			if answerIfInvalidRequestJSON(w, ctx.Error) {
				return
			}
			// A refused account purge (wrong confirmation, a credential that
			// may not erase the account) is the caller's to fix: 400/403 with
			// the reason, the transaction already rolled back.
			if answerIfStepRefused(w, ctx.Error, requestID) {
				return
			}
			detail := !connectorRead && scheduledActor == nil && flowFailureDetailVisible(app, r, ctx.Session)
			writeFlowFailure(w, app, flow, ctx, failure, requestID, detail)
			return
		}
	}

	// A scheduled job does not need an HTTP respond step. Keep that contract
	// while retaining HTTP input taint, identity and policy gates.
	if scheduledActor != nil && ctx.Error == nil && !ctx.Stopped {
		return
	}

	// Default response if nothing responded: 500 with a diagnostic, so
	// the route's bad state is visible at the network layer. A flat
	// 200 + `{"status":"ok"}` would be disastrous for debugging: a flow
	// whose steps ran but never reached a respond step would return a
	// success-looking body, browsers would parse it as if it were data,
	// and .filter() / .map() calls downstream would crash without
	// anyone knowing the flow was broken.
	if !ctx.Stopped {
		requestID = recordRequestError(r, fmt.Sprintf("[flow %s] flow_no_response: %d of %d steps ran without erroring and none responded", flow.Name, ctx.StepsRun, len(flow.Steps)))
		noteFlowFailure(r, flow.Name, "", nil, false)
		w.Header().Set(requestIDHeader, requestID)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		hint := "every step ran without erroring, but no step was a `run: respond` (or `run: redirect`). Add a `- run: respond` step at the end of the job, with `with: { status: 200, body: { ok: true } }`."
		if flowHasAnswer(flow.Steps) {
			hint = "every step ran without erroring, but each step that answers is behind an `if:` that did not hold (or in a loop that did not run), so nothing was sent. Check the conditions, or add a last `- run: respond` with no `if:`."
		}
		json.NewEncoder(w).Encode(withRefusalDocs(map[string]any{
			"error":          "flow_no_response",
			"flow":           flow.Name,
			"steps_declared": len(flow.Steps),
			"steps_run":      ctx.StepsRun,
			"request_id":     requestID,
			"hint":           hint,
		}, "flow_no_response"))
	}
	return

}

// flowFailureDetailVisible reports whether a failed flow's answer may carry
// the step's own error text (step_error) and the step hint. The server-error
// policy keeps database text out of answers; a caller signed in to the app
// as an admin on a full-access credential (Session.IsAdminConsole): the person who
// can already read every table and the schema in the admin console, sees
// it (so does App.DevMode, which only tests set: no CLI command turns it
// on). Anyone
// else gets the failed step, a fixed reason and the request id under which
// the full error is logged.
func flowFailureDetailVisible(app *App, r *http.Request, session *Session) bool {
	if serverErrorDevMode(app) {
		return true
	}
	if session == nil && r != nil {
		// A public flow does not load the caller's session; an admin
		// calling it still gets the detail.
		session = getSession(app, r)
	}
	return session.IsAdminConsole()
}

// flowFailureLogHint tells a caller without the detail where the full error is.
const flowFailureLogHint = "The step's own error is shown only to a caller signed in to the app as an admin. It is recorded under request_id: the app's request log (MCP get_request_logs with request_id, benmore requests <app>) and its journal (benmore tail <app> --grep <request_id>)."

// writeFlowFailure answers a flow that failed before any step responded:
// status 500 and one JSON object, the flow_no_response diagnostic, whose
// "message" is the server-error text (the request id in production, the
// error itself where flowFailureDetailVisible allows). Nothing precedes the
// JSON, so a client's res.json() reads the answer. The diagnostic names the
// failed step, its type and a fixed reason (flowFailureReason) that never
// quotes the error; with detail it also carries step_error (one line,
// credential-shaped text redacted, as the request log keeps it) and the step
// hint.
func writeFlowFailure(w http.ResponseWriter, app *App, flow *Flow, ctx *FlowContext, failure error, requestID string, detail bool) {
	logged := serverErrorText(flowFailureText(ctx, failure))
	hint := stepFailureHint(ctx.FailedStep, ctx.FailedType, logged)
	log.Printf("FLOW ERROR DETAIL [%s] failed_step=%q failed_type=%q error=%s hint=%s request=%s",
		flow.Name, ctx.FailedStep, ctx.FailedType, logged, hint, requestID)
	text := publicServerErrorText("Internal error", requestID)
	switch {
	case serverErrorDevMode(app):
		text = serverErrorDevText("Internal error", errors.New(flowFailureText(ctx, failure)))
	case detail:
		text = serverErrorDevText("Internal error", errors.New(logged)) + " (request id: " + requestID + ")"
	}
	resp := map[string]any{
		"error":          "flow_no_response",
		"flow":           flow.Name,
		"steps_declared": len(flow.Steps),
		"steps_run":      ctx.StepsRun,
		"request_id":     requestID,
		"failed_step":    ctx.FailedStep,
		"failed_type":    ctx.FailedType,
		"reason":         flowFailureReason(ctx.FailedType, failure),
		"message":        text,
	}
	if detail {
		resp["step_error"] = logged
		resp["hint"] = hint
	} else {
		resp["error_detail"] = flowFailureLogHint
	}
	resp["docs"] = refusalDocsAt("flow_no_response", "")
	h := w.Header()
	h.Del("Content-Length")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set(requestIDHeader, requestID)
	httpJSON(w, http.StatusInternalServerError, resp)
}

// flowFailureDetail is a failed flow's request log error: the failing step,
// its type, the error and the step-type hint, as the FLOW ERROR DETAIL line
// has them. A failure outside a step (begin, commit) has no step.
func flowFailureDetail(flow *Flow, ctx *FlowContext, failure error) string {
	msg := flowFailureText(ctx, failure)
	if ctx.FailedStep == "" {
		return fmt.Sprintf("[flow %s] %s", flow.Name, msg)
	}
	return fmt.Sprintf("[flow %s] failed_step=%q failed_type=%q error=%s hint=%s",
		flow.Name, ctx.FailedStep, ctx.FailedType, msg, stepFailureHint(ctx.FailedStep, ctx.FailedType, msg))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// flowRequestKeysPayloadField carries an async flow's request-taint set
// (FlowContext.RequestKeys) through the job payload to runFlowJob.
const flowRequestKeysPayloadField = "__benmore_request_keys"

// flowSecretKeysPayloadField carries the secret-derived keys of an enqueue
// step's payload (FlowContext.SecretKeys) to the job flow.
const flowSecretKeysPayloadField = "__benmore_secret_keys"

// flowSQLTextKeysPayloadField carries the keys of an enqueue step's payload
// built from the caller's email (FlowContext.SQLTextKeys) to the job flow.
const flowSQLTextKeysPayloadField = "__benmore_sql_text_keys"

// flowComputedKeysPayloadField carries the request-tainted payload keys that
// hold computed data rather than request text (FlowContext.computedKeys,
// flows_request_text.go) to the job flow. A key it does not list is request
// text there.
const flowComputedKeysPayloadField = "__benmore_computed_keys"

// flowJobActorPayloadField carries server-owned identity and restrictions for
// an async HTTP flow. It never contains a reusable credential.
const flowJobActorPayloadField = "__benmore_job_actor"

// flowRequestBodyPayloadField carries an async HTTP flow's request body, as
// a `run: parse` body step reads it (flowParsedBody), to the worker. It is
// written only when the flow has such a step.
const flowRequestBodyPayloadField = "__benmore_request_body"

type flowJobActorSnapshot struct {
	Version            int      `json:"version"`
	UserID             int64    `json:"user_id"`
	GroupID            string   `json:"group_id"`
	ActingAsGroup      string   `json:"acting_as_group"`
	Scopes             string   `json:"scopes"`
	CredentialScopes   string   `json:"credential_scopes"`
	Roles              []string `json:"roles"`
	GlobalAdmin        bool     `json:"global_admin"`
	ConnectorGrant     bool     `json:"connector_grant"`
	ImpersonatorUserID int64    `json:"impersonator_user_id"`
	ImpersonatorEmail  string   `json:"impersonator_email"`
}

func snapshotFlowJobActor(session *Session) flowJobActorSnapshot {
	roles := append([]string(nil), session.Roles...)
	if len(roles) == 0 && session.Role != "" {
		roles = []string{session.Role}
	}
	return flowJobActorSnapshot{
		Version: 1, UserID: session.UserID, GroupID: session.GroupID,
		ActingAsGroup: session.ActingAsGroup, Scopes: session.Scopes,
		CredentialScopes: session.CredentialScopes, Roles: roles,
		GlobalAdmin: session.IsAdmin(), ConnectorGrant: session.connectorGrant,
		ImpersonatorUserID: session.ImpersonatorUserID, ImpersonatorEmail: session.ImpersonatorEmail,
	}
}

// A numeric actor is the payload form that carries no restrictions. Keep
// those jobs usable, but never infer direct-sign-in authority from them.
func takeFlowJobActor(data map[string]any) (*flowJobActorSnapshot, error) {
	raw, ok := data[flowJobActorPayloadField]
	if !ok {
		return nil, nil
	}
	delete(data, flowJobActorPayloadField)
	switch raw.(type) {
	case int, int64, float64, json.Number, string:
		if id := toInt64(raw); id > 0 {
			return &flowJobActorSnapshot{UserID: id}, nil
		}
	}
	encoded, err := json.Marshal(raw)
	var actor flowJobActorSnapshot
	if err != nil || json.Unmarshal(encoded, &actor) != nil || actor.Version != 1 || actor.UserID <= 0 {
		return nil, fmt.Errorf("invalid queued flow identity")
	}
	return &actor, nil
}

// takeFlowRequestKeys removes the reserved taint field from a job payload
// and returns the taint set it carried (nil when absent).
func takeFlowRequestKeys(data map[string]any) map[string]bool {
	raw, ok := data[flowRequestKeysPayloadField]
	if !ok {
		return nil
	}
	delete(data, flowRequestKeysPayloadField)
	keys := map[string]bool{}
	switch list := raw.(type) {
	case []any:
		for _, k := range list {
			if s, ok := k.(string); ok && s != "" {
				keys[s] = true
			}
		}
	case []string:
		for _, s := range list {
			if s != "" {
				keys[s] = true
			}
		}
	}
	return keys
}

// takeFlowSecretKeys removes the reserved secret-taint field from a job
// payload and returns the keys it marked (nil when absent).
func takeFlowSecretKeys(data map[string]any) map[string]bool {
	raw, ok := data[flowSecretKeysPayloadField]
	if !ok {
		return nil
	}
	delete(data, flowSecretKeysPayloadField)
	return takeFlowRequestKeys(map[string]any{flowRequestKeysPayloadField: raw})
}

// takeFlowSQLTextKeys removes the reserved email-derived field from a job
// payload and returns the keys it marked (nil when absent).
func takeFlowSQLTextKeys(data map[string]any) map[string]bool {
	raw, ok := data[flowSQLTextKeysPayloadField]
	if !ok {
		return nil
	}
	delete(data, flowSQLTextKeysPayloadField)
	return takeFlowRequestKeys(map[string]any{flowRequestKeysPayloadField: raw})
}

// takeFlowComputedKeys removes the reserved computed-data field from a job
// payload and returns the keys it marked (nil when absent).
func takeFlowComputedKeys(data map[string]any) map[string]bool {
	raw, ok := data[flowComputedKeysPayloadField]
	if !ok {
		return nil
	}
	delete(data, flowComputedKeysPayloadField)
	return takeFlowRequestKeys(map[string]any{flowRequestKeysPayloadField: raw})
}

// shadowStepNamedRequestKeys moves request fields whose name is also a step
// id off the top level of ctx.Data, into flowStepNamedParamsKey. A step's
// output lives at ctx.Data[<id>], so a same-named request field could stand
// in for the output of a step that was skipped or hasn't run. The value
// stays readable as `${{ params.<id> }}` and `:<id>` (ctx.Params).
//
// Step ids are not the only names a step writes at the top level: `run:
// set` writes every one of its keys there, a for_each writes its loop
// variable (`as:`, default `item`), and an unnamed parse step writes `body`
// or `form`. A request field with one of those names could stand in for a
// skipped `set` (`if: ${{ allowed }}` after a set that never ran) the same
// way. Those names are common request field names, though, and a flow often
// reads the request's value before the step that redefines the name (an
// early step reads `text`, a later set writes its own `text`). So a request
// field named like one of them stays readable by its bare name until
// execution reaches a step that defines the name - whether that step runs
// or is skipped - and is shadowed from then on (shadowReachedSteps).
func shadowStepNamedRequestKeys(ctx *FlowContext, steps []FlowStep) {
	ids := flowStepIDs(steps)
	idPrefixes := flowNamePrefixes(ids)
	paramNames := flowSetAndLoopNames(steps)
	paramPrefixes := flowNamePrefixes(paramNames)
	// `${{ params.<name> }}` reads only the request field from here on for a
	// step id, a set key or a loop variable: when the request did not send
	// it, it is missing, never what the step wrote (flowLookup).
	ctx.requestOnlyParams = flowRequestOnlyParamNames(steps)
	ctx.flatCache.invalidate()
	defined := map[string]bool{}
	flowDefinedNames(steps, true, defined)
	definedPrefixes := flowNamePrefixes(defined)
	shadow := map[string]any{}
	pending := map[string]bool{}
	for key := range ctx.RequestKeys {
		if _, ok := ctx.Data[key]; !ok {
			continue
		}
		switch {
		case flowRequestKeyNamed(key, ids, idPrefixes):
			shadow[key] = ctx.Data[key]
			delete(ctx.Data, key)
		case flowRequestKeyNamed(key, defined, definedPrefixes):
			pending[key] = true
			// A copy, not a move: the bare name stays the request's until
			// the defining step is reached (shadowReachedSteps), but
			// `params.<name>` reads the store, so the set or loop never
			// stands in for it, before or after that step.
			if flowRequestKeyNamed(key, paramNames, paramPrefixes) {
				shadow[key] = ctx.Data[key]
			}
		}
	}
	if len(shadow) > 0 {
		ctx.Data[flowStepNamedParamsKey] = shadow
	}
	if len(pending) > 0 {
		ctx.lazyShadow = &flowLazyShadow{pending: pending}
	}
}

// flowRequestOnlyParamNames names what `${{ params.<name> }}` reads only
// from the request: the flow's step ids, set keys and loop variables. Each
// of those names is also written at the top level by a step, so a fallback
// to the top level would read the step's value as if it were the request's.
// Identity values (user_id, user, user_role, ...) are not request fields and
// are not in the set, nor are an unnamed parse step's `body`/`form`.
func flowRequestOnlyParamNames(steps []FlowStep) map[string]bool {
	names := flowStepIDs(steps)
	maps.Copy(names, flowSetAndLoopNames(steps))
	return names
}

// flowSetAndLoopNames returns every set key and for_each loop variable of the
// flow, nested ones included, except identity names.
func flowSetAndLoopNames(steps []FlowStep) map[string]bool {
	names := map[string]bool{}
	add := func(name string) {
		if name != "" && !slices.Contains(flowIdentityKeys, name) && !strings.HasPrefix(name, "user.") {
			names[name] = true
		}
	}
	var collect func([]FlowStep)
	collect = func(list []FlowStep) {
		for i := range list {
			s := &list[i]
			for k := range s.Set {
				add(k)
			}
			if s.Type == "for_each" || s.ForEach != "" {
				if s.ForAs != "" {
					add(s.ForAs)
				} else {
					add("item")
				}
			}
			collect(s.Steps)
			collect(s.ElseSteps)
			collect(s.OnError)
		}
	}
	collect(steps)
	return names
}

// flowStepIDs returns the ids of every step of the flow, nested ones included.
func flowStepIDs(steps []FlowStep) map[string]bool {
	ids := map[string]bool{}
	var collect func([]FlowStep)
	collect = func(list []FlowStep) {
		for _, s := range list {
			if s.Name != "" {
				ids[s.Name] = true
			}
			collect(s.Steps)
			collect(s.ElseSteps)
			collect(s.OnError)
		}
	}
	collect(steps)
	return ids
}

// flowLazyShadow is the set of request fields still readable by a bare name
// that some step in the flow defines.
type flowLazyShadow struct {
	mu      sync.Mutex
	pending map[string]bool
}

// flowRequestKeyNamed reports whether request key reads like name: the same
// name, a dotted key under it (`coupon.discount` under `coupon`), or an
// object that flattens onto a dotted name (`gate` onto `gate.ok`).
func flowRequestKeyNamed(key string, names, prefixes map[string]bool) bool {
	head, _, _ := strings.Cut(key, ".")
	return names[key] || names[head] || prefixes[key]
}

// flowNamePrefixes returns every proper dotted prefix of the names.
func flowNamePrefixes(names map[string]bool) map[string]bool {
	prefixes := map[string]bool{}
	for name := range names {
		for i := 1; i < len(name); i++ {
			if name[i] == '.' {
				prefixes[name[:i]] = true
			}
		}
	}
	return prefixes
}

// flowDefinedNames adds the top-level names the steps write besides their
// ids: set keys, a for_each loop variable, an unnamed parse step's outputs.
// deep includes nested steps (blocks, loop bodies, else branches) and every
// on_error handler; otherwise only the steps' own names and their on_error
// handlers are added.
func flowDefinedNames(steps []FlowStep, deep bool, into map[string]bool) {
	for i := range steps {
		s := &steps[i]
		for k := range s.Set {
			if k != "" {
				into[k] = true
			}
		}
		if s.Type == "for_each" || s.ForEach != "" {
			if s.ForAs != "" {
				into[s.ForAs] = true
			} else {
				into["item"] = true
			}
		}
		if s.Type == "parse" && s.Name == "" {
			into["body"] = true
			into["form"] = true
		}
		flowDefinedNames(s.OnError, true, into)
		if deep {
			flowDefinedNames(s.Steps, true, into)
			flowDefinedNames(s.ElseSteps, true, into)
		}
	}
}

// shadowReachedSteps shadows the pending request fields named like a name
// the steps define (see flowDefinedNames for deep): execution has reached
// the point where those names belong to the flow, whether the steps then
// run or are skipped. A field moves to flowStepNamedParamsKey, so it stays
// readable as `${{ params.<name> }}` and `:<name>`.
func shadowReachedSteps(ctx *FlowContext, steps []FlowStep, deep bool) {
	if ctx == nil || ctx.lazyShadow == nil || len(steps) == 0 {
		return
	}
	ls := ctx.lazyShadow
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if len(ls.pending) == 0 {
		return
	}
	names := map[string]bool{}
	flowDefinedNames(steps, deep, names)
	if len(names) == 0 {
		return
	}
	prefixes := flowNamePrefixes(names)
	ctx.DataMu.Lock()
	defer ctx.DataMu.Unlock()
	var store map[string]any
	for key := range ls.pending {
		if !flowRequestKeyNamed(key, names, prefixes) {
			continue
		}
		delete(ls.pending, key)
		v, ok := ctx.Data[key]
		if !ok {
			continue
		}
		if store == nil {
			// A new map, not an edit in place (flows_flat_cache.go).
			store = map[string]any{}
			if old, ok := ctx.Data[flowStepNamedParamsKey].(map[string]any); ok {
				maps.Copy(store, old)
			}
		}
		store[key] = v
		delete(ctx.Data, key)
	}
	if store != nil {
		ctx.Data[flowStepNamedParamsKey] = store
	}
}

// flowRequestIPKey is the data key `${{ request.ip }}` reads: the caller's
// address as the rate limiter sees it (clientIP). Only a run that answers a
// live request sets it, for a flow that reads it (FlowTrigger.CallerIP: an
// async run's job carries it, and an address is personal data). It has a name of
// its own so that a request field or a step called `request` keeps its value
// and can never supply this one. The address can come from a proxy's header,
// so it is request input to the taint checks.
const flowRequestIPKey = flowRuntimePrivatePrefix + "request_ip"

// flowIdentityKeys are set only by the runtime from the authenticated
// session; request input may never supply them.
var flowIdentityKeys = []string{"user", "user_id", "user_email", "user_role", "user_group_id", "_group_id", "_group_key"}

// flowJobIdentityKey reports a `run: enqueue` payload key that names the
// caller's identity in a flow (flowIdentityKeys, and `user.<column>`). A job
// binds every payload key as `:name`, so such a key would be read by the
// queued flow as who it runs for: `with: { user_id: "${{ params.id }}" }`
// would make `:user_id` there a value the request chose, while every other
// flow gets it only from the session. An enqueue step never queues one
// (execStepEnqueue) and the write gate refuses it (enqueueValueProblems);
// the identity keys an async flow's job carries are the ones the runtime
// wrote when it queued the request (executeFlowHTTPAsWithAPIClient), after
// stripRequestIdentityKeys.
func flowJobIdentityKey(key string) bool {
	return slices.Contains(flowIdentityKeys, key) || strings.HasPrefix(key, "user.")
}

// flowJobIdentityKeyProblem is the write gate's refusal of such a key, also
// logged when a deployed file loads. where names the key (`with.with.user_id`).
func flowJobIdentityKeyProblem(where string) string {
	return "`" + where + "` is a reserved identity name. `user_id`, `user_email`, `user_role`, `user`, `user_group_id`, `_group_id` and `_group_key` are set only by the runtime in every flow, so this value is not queued and the job does not receive it. Pass it under another name (for example `target_user_id`) and read that name in the queued flow (`:target_user_id`)."
}

// stripRequestIdentityKeys removes request-supplied identity values (and any
// `user.*` dotted keys) from a flow context before execution.
func stripRequestIdentityKeys(ctx *FlowContext) {
	drop := func(key string) {
		delete(ctx.Data, key)
		delete(ctx.Params, key)
		delete(ctx.NullParams, key)
		delete(ctx.RequestKeys, key)
	}
	for _, key := range flowIdentityKeys {
		drop(key)
	}
	// `user.*` is the session's; `env` / `env.*` is the app environment.
	// A request field under either name would shadow them in templates.
	reserved := func(key string) bool {
		return key == flowRequestIPKey || strings.HasPrefix(key, "user.") || key == "env" || strings.HasPrefix(key, "env.") ||
			key == flowStepNamedParamsKey || strings.HasPrefix(key, flowStepNamedParamsKey+".")
	}
	for key := range ctx.Data {
		if reserved(key) {
			drop(key)
		}
	}
	for key := range ctx.Params {
		if reserved(key) {
			drop(key)
		}
	}
}
