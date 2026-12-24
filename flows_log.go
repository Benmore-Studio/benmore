//go:build !cli

package main

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// flowRunLog is one run's identity in the app log and what it has written
// there: shared by pointer with the contexts derived from the run (parallel
// branches, on_error handlers), so its cap covers the whole run. nil, as in a
// context built by hand, logs with no flow name and no cap.
type flowRunLog struct {
	flow  string
	mu    sync.Mutex
	lines int
}

const (
	flowLogMaxLines = 20
	flowLogMaxChars = 500
)

// place names a step for a log line or a request's record: `flow/step`.
func (l *flowRunLog) place(step *FlowStep) string {
	name := flowStepDisplayName(step.Name)
	if name == "" {
		name = step.Type
	}
	if l == nil || l.flow == "" {
		return name
	}
	return l.flow + "/" + name
}

// next counts one more line; last reports that it is the one after which the
// run's lines are dropped.
func (l *flowRunLog) next() (allowed, last bool) {
	if l == nil {
		return true, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines++
	return l.lines <= flowLogMaxLines, l.lines == flowLogMaxLines
}

// FlowLog is `run: log`: one line of the author's text in the app log.
type FlowLog struct {
	Message string
	Level   string // "", "info" or "warn"
}

func withToLog(with map[string]any) *FlowLog {
	message, _ := with["message"].(string)
	level, _ := with["level"].(string)
	return &FlowLog{Message: normalizeGHARefs(message), Level: level}
}

// flowLogStepProblem is the write gate's refusal of a log step's values.
func flowLogStepProblem(with map[string]any) string {
	if message, ok := with["message"].(string); !ok || strings.TrimSpace(message) == "" {
		return "`run: log` needs `with.message`, the text to write to the app log"
	}
	if message, _ := with["message"].(string); flowTemplateRefsEnv(normalizeGHARefs(message)) {
		return flowLogEnvProblem
	}
	if level, set := with["level"]; set && level != "info" && level != "warn" {
		return "`with.level` of `run: log` is `info` (the default) or `warn`"
	}
	return ""
}

const flowLogEnvProblem = "`run: log` does not write environment values to the app log. Take the `env.` reference out of `with.message`"

// execStepLog writes one line to the app log. An `env.` reference is refused
// (a pipe could turn the value into text no redaction knows); env values that
// reach the text another way, values derived from one and key-shaped text are
// redacted, as in a failed flow's error text.
func execStepLog(ctx *FlowContext, step *FlowStep) error {
	if step.Log == nil || strings.TrimSpace(step.Log.Message) == "" {
		return fmt.Errorf("log step requires `with.message`")
	}
	if flowTemplateRefsEnv(step.Log.Message) {
		return errors.New("log: " + flowLogEnvProblem)
	}
	text := interpolateCtx(step.Log.Message, ctx)
	if err := ctx.unresolvedRefsBeforeEffect(step); err != nil {
		return err
	}
	allowed, last := ctx.runLog.next()
	if !allowed {
		return nil
	}
	label := "FLOW LOG"
	if step.Log.Level == "warn" {
		label = "FLOW LOG WARNING"
	}
	log.Printf("%s [%s] %s", label, ctx.runLog.place(step), requestLogTruncate(serverErrorText(redactFlowSecretValues(ctx, text)), flowLogMaxChars))
	if last {
		log.Printf("FLOW LOG [%s] this run has written %d lines; its further `run: log` lines are dropped", ctx.runLog.place(step), flowLogMaxLines)
	}
	return nil
}

// flowTraceOn turns the step trace on: `benmore serve --trace` and `benmore
// test --trace`, for the author's own data on their own machine. A hosted app
// process never sets it (enableFlowTrace). A line names a step and the types
// and sizes of what it gave, and never a value: nothing in a step's outputs
// marks the ones that came from an encrypted column.
var flowTraceOn atomic.Bool

func enableFlowTrace() {
	if hasFlag("trace") && !hostedTenantProcess() {
		flowTraceOn.Store(true)
	}
}

func traceFlowCondition(ctx *FlowContext, step *FlowStep, met bool) {
	if flowTraceOn.Load() {
		log.Printf("FLOW TRACE [%s] if %s: %v", ctx.runLog.place(step), requestLogTruncate(serverErrorOneLine(step.Condition), 200), met)
	}
}

func traceFlowStep(ctx *FlowContext, step *FlowStep, started time.Time, err error) {
	if !flowTraceOn.Load() {
		return
	}
	outcome := "ok"
	if err != nil {
		outcome = "failed: " + serverErrorText(flowFailureText(ctx, err))
	} else if step.Name != "" {
		ctx.DataMu.Lock()
		if value, ok := ctx.Data[step.Name]; ok {
			outcome = "gave " + flowTraceShape(value, 0)
		}
		ctx.DataMu.Unlock()
	}
	log.Printf("FLOW TRACE [%s] %s, %s, %s", ctx.runLog.place(step), step.Type, time.Since(started).Round(time.Millisecond), outcome)
}

// flowTraceShape describes a value by type and size.
func flowTraceShape(value any, depth int) string {
	const maxKeys = 20
	switch v := value.(type) {
	case nil:
		return "null"
	case string:
		return fmt.Sprintf("text(%d)", len(v))
	case bool:
		return "true/false"
	case []map[string]any:
		if len(v) == 0 {
			return "0 rows"
		}
		return fmt.Sprintf("%d rows of %s", len(v), flowTraceShape(v[0], depth+1))
	case []any:
		return fmt.Sprintf("list(%d)", len(v))
	case map[string]any:
		if depth > 1 {
			return fmt.Sprintf("object(%d keys)", len(v))
		}
		var parts []string
		for _, key := range slices.Sorted(maps.Keys(v)) {
			if len(parts) == maxKeys {
				parts = append(parts, fmt.Sprintf("and %d more", len(v)-maxKeys))
				break
			}
			parts = append(parts, key+": "+flowTraceShape(v[key], depth+1))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return "number"
}
