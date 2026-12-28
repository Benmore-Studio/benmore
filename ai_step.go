//go:build !cli

package main

// `run: ai` - a flow step that asks a language model, with no provider and no
// key in the app: the platform's AI gateway makes the call, counts it against
// the app's monthly AI and refuses it past the limit (ai_gateway.go).
//
//   - id: summary
//     run: ai
//     with:
//       model: fast
//       system: Summarize the ticket in two sentences.
//       prompt: "${{ steps.ticket.outputs.body }}"
//
// Outputs: steps.<id>.outputs.text, .json (with `schema:`) and .stop.
// The reference is api(at:"ai").

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// aiTier is what an app asks for; the platform decides which model that is.
type aiTier string

const (
	aiTierFast     aiTier = "fast"
	aiTierStandard aiTier = "standard"
	aiTierBest     aiTier = "best"
)

var aiTiers = []string{string(aiTierFast), string(aiTierStandard), string(aiTierBest)}

type aiRole string

const (
	aiRoleUser      aiRole = "user"
	aiRoleAssistant aiRole = "assistant"
)

// aiTurn is one message of the conversation.
type aiTurn struct {
	Role aiRole `json:"role"`
	Text string `json:"text"`
}

const (
	aiMaxTokensDefault = 4_000
	aiMaxTokensLeast   = 1_000 // the model's thinking counts too
	aiMaxTokensMost    = 16_000
	aiTextMost         = 400_000 // bytes of system, messages and schema together
	aiMessagesMost     = 100
	aiStepTimeout      = 60 * time.Second
	aiStepTimeoutMost  = 10 * time.Minute
)

// FlowAI is the payload of a `run: ai` step.
type FlowAI struct {
	Model     string
	System    string
	Prompt    string
	Messages  any            // a list of {role, content}, or a reference to one
	Schema    map[string]any // literal JSON Schema, or nil
	MaxTokens int
}

func withToAI(with map[string]any) *FlowAI {
	text := func(key string) string {
		s, _ := with[key].(string)
		return normalizeGHARefs(s)
	}
	a := &FlowAI{Model: string(aiTierFast), System: text("system"), Prompt: text("prompt"), MaxTokens: aiMaxTokensDefault}
	if m, ok := with["model"].(string); ok {
		a.Model = m
	}
	if m, ok := with["messages"]; ok {
		a.Messages = normalizeRefsInTree(m)
	}
	if s, ok := with["schema"].(map[string]any); ok {
		a.Schema = aiClosedSchema(s).(map[string]any)
	}
	if n, ok := with["max_tokens"].(int); ok {
		a.MaxTokens = n
	}
	return a
}

// aiClosedSchema returns the schema with `additionalProperties: false` on
// every object that does not say it: the model providers refuse one without.
func aiClosedSchema(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t)+1)
		for k, child := range t {
			out[k] = aiClosedSchema(child)
		}
		if _, isObject := t["properties"].(map[string]any); isObject && t["type"] == "object" {
			if _, set := t["additionalProperties"]; !set {
				out["additionalProperties"] = false
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, child := range t {
			out[i] = aiClosedSchema(child)
		}
		return out
	}
	return v
}

// aiSchemaRefused are JSON Schema keywords the model providers refuse, or read
// without holding the answer to them.
var aiSchemaRefused = []string{
	"oneOf", "not", "if", "then", "else", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
	"minLength", "maxLength", "maxItems", "uniqueItems", "minProperties", "maxProperties", "patternProperties", "nullable",
}

func aiSchemaProblem(schema map[string]any) string {
	if schema["type"] != "object" {
		return "`with.schema` must be an object at the top: `type: object` with `properties:`"
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		return "`with.schema` is not JSON: " + err.Error()
	}
	if strings.Contains(string(raw), "${{") || strings.Contains(string(raw), "{{") {
		return "`with.schema` is written out in full; it takes no `${{ }}` reference"
	}
	var walk func(node map[string]any, at string) string
	walk = func(node map[string]any, at string) string {
		for _, key := range aiSchemaRefused {
			if _, set := node[key]; set {
				return fmt.Sprintf("`with.schema`%s uses `%s`, which the model is not held to. Say it in `description:` and check the value in a later step", at, key)
			}
		}
		if n, set := node["minItems"]; set && n != 0 && n != 1 {
			return fmt.Sprintf("`with.schema`%s: `minItems` can be 0 or 1", at)
		}
		if ref, ok := node["$ref"].(string); ok && !strings.HasPrefix(ref, "#/") {
			return fmt.Sprintf("`with.schema`%s: `$ref` must point inside the schema (#/$defs/...)", at)
		}
		if open, set := node["additionalProperties"]; set && open != false {
			return fmt.Sprintf("`with.schema`%s: `additionalProperties` can only be false; name every property", at)
		}
		if node["type"] == "object" {
			if props, _ := node["properties"].(map[string]any); len(props) == 0 {
				return fmt.Sprintf("`with.schema`%s is an object without `properties:`", at)
			}
		}
		for _, group := range []string{"properties", "$defs", "definitions"} {
			children, _ := node[group].(map[string]any)
			for name, child := range children {
				c, ok := child.(map[string]any)
				if !ok {
					return fmt.Sprintf("`with.schema`%s.%s must be a schema such as { type: string }", at, name)
				}
				if problem := walk(c, at+"."+name); problem != "" {
					return problem
				}
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			if problem := walk(items, at+"[]"); problem != "" {
				return problem
			}
		}
		for _, group := range []string{"anyOf", "allOf"} {
			options, _ := node[group].([]any)
			for _, option := range options {
				if o, ok := option.(map[string]any); ok {
					if problem := walk(o, at); problem != "" {
						return problem
					}
				}
			}
		}
		return ""
	}
	return walk(schema, "")
}

// aiValueProblems checks a step's `with:` values when the file is written.
func aiValueProblems(with map[string]any) (problems []string) {
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if m, set := with["model"]; set {
		if name, _ := m.(string); !slices.Contains(aiTiers, name) {
			add("`with.model: %v` must be fast, standard or best, written out. The platform decides which model each one is.", m)
		}
	}
	for _, key := range []string{"system", "prompt"} {
		if v, set := with[key]; set {
			if s, ok := v.(string); !ok || strings.TrimSpace(s) == "" {
				add("`with.%s` must be text.", key)
			}
		}
	}
	_, prompt := with["prompt"]
	messages, history := with["messages"]
	if !prompt && !history {
		add("a `run: ai` step needs `with.prompt`, `with.messages` (a list of {role, content}) or both; the prompt is then the last message.")
	}
	switch m := messages.(type) {
	case nil:
		if history {
			add("`with.messages` is empty.")
		}
	case string:
		if !strings.HasPrefix(strings.TrimSpace(m), "${{") {
			add("`with.messages` must be a list of {role, content} or a reference to one, such as ${{ steps.history.outputs.rows }}.")
		}
	case []any:
		for i, item := range m {
			turn, _ := item.(map[string]any)
			role, _ := turn["role"].(string)
			if _, ok := turn["content"].(string); !ok || (role != string(aiRoleUser) && role != string(aiRoleAssistant)) {
				add("`with.messages[%d]` must be { role: user or assistant, content: text }. Instructions belong in `with.system`.", i)
			}
		}
	default:
		add("`with.messages` must be a list of {role, content}.")
	}
	if s, set := with["schema"]; set {
		schema, ok := s.(map[string]any)
		if !ok {
			add("`with.schema` must be a JSON Schema: `type: object` with `properties:`.")
		} else if problem := aiSchemaProblem(schema); problem != "" {
			add("%s.", problem)
		}
	}
	if n, set := with["max_tokens"]; set {
		if v, ok := n.(int); !ok || v < aiMaxTokensLeast || v > aiMaxTokensMost {
			add("`with.max_tokens: %v` must be a whole number from %d to %d; the model's thinking counts too.", n, aiMaxTokensLeast, aiMaxTokensMost)
		}
	}
	return problems
}

// aiVisitorLimitProblem: every call costs money, so a flow that a request
// starts says how often one visitor may start it.
const aiVisitorLimitProblem = "`run: ai` costs money at every call, so a flow a request starts needs `on.request.rate_limit`, for example \"20/hour per user\", or \"20/hour per ip\" on a page without sign-in."

func aiFlowNeedsVisitorLimit(on FlowTriggerGHA) bool {
	return on.Request != nil && strings.TrimSpace(on.Request.RateLimit) == ""
}

// aiHIPAAProblem: the platform's model account is not covered for health data.
const aiHIPAAProblem = "`run: ai` is not available in an app with `compliance: hipaa`: the platform's AI service is not covered by a business associate agreement. Call a provider you have one with, from a `run: api` step."

// hipaaAIStepProblem refuses a flow file with a `run: ai` step in a hipaa app.
func hipaaAIStepProblem(appDir, path, content string) string {
	if appDir == "" || (filepath.Base(path) != "flows.yaml" && !isFlowsSubdirFile(path)) || !strings.Contains(content, "ai") {
		return ""
	}
	if hipaa, err := appYAMLDeclaresHIPAA(readAppFileOrNil(appDir, "app.yaml")); err != nil || !hipaa {
		return ""
	}
	var file FlowFileGHA
	if decodeConfigYAML([]byte(content), &file) != nil {
		return ""
	}
	found := false
	var walk func(steps []FlowStepGHA)
	walk = func(steps []FlowStepGHA) {
		for _, s := range steps {
			found = found || ghaStepRunType(s) == "ai"
			walk(s.Steps)
			walk(s.Else)
			walk(s.OnError)
		}
	}
	for _, job := range file.Jobs {
		walk(job.Steps)
	}
	if !found {
		return ""
	}
	return filepath.Base(path) + ": " + aiHIPAAProblem
}

func execStepAI(ctx *FlowContext, step *FlowStep) error {
	cfg := step.AI
	if cfg == nil {
		return errors.New("ai step has no config")
	}
	if ctx.App.hipaa() {
		return errors.New(aiHIPAAProblem)
	}
	req := aiGatewayReq{Model: aiTier(cfg.Model), MaxTokens: cfg.MaxTokens}
	// The model does not get the app's declared blind-index columns
	// (flows_respond_blind_index.go).
	built := beginFlowResponse(ctx)
	req.System = interpolateCtx(cfg.System, ctx)
	turns, err := aiTurns(flowResponseValue(ctx, resolveJSONValue(cfg.Messages, ctx)))
	if prompt := interpolateCtx(cfg.Prompt, ctx); strings.TrimSpace(prompt) != "" {
		turns = append(turns, aiTurn{Role: aiRoleUser, Text: prompt})
	}
	built()
	if refs := ctx.unresolvedRefsBeforeEffect(step); refs != nil {
		return refs
	}
	if err != nil {
		return err
	}
	req.Messages = turns
	size := len(req.System)
	for _, turn := range turns {
		size += len(turn.Text)
	}
	if cfg.Schema != nil {
		if req.Schema, err = json.Marshal(cfg.Schema); err != nil {
			return fmt.Errorf("ai: with.schema: %w", err)
		}
		size += len(req.Schema)
	}
	switch {
	case len(turns) == 0 || turns[len(turns)-1].Role != aiRoleUser:
		return errors.New("ai: nothing to ask: `with.prompt` rendered empty and `with.messages` does not end with a user message")
	case len(turns) > aiMessagesMost:
		return fmt.Errorf("ai: %d messages, over the limit of %d. Send the latest ones", len(turns), aiMessagesMost)
	case size > aiTextMost:
		return fmt.Errorf("ai: the text is %d bytes, over the limit of %d. Send less of it, or ask about one part at a time", size, aiTextMost)
	}

	allowance := aiStepTimeout
	if step.Timeout > 0 {
		allowance = min(step.Timeout, aiStepTimeoutMost)
	}
	if ctx.boundStepTimeout(allowance) <= 0 {
		return ctx.timeLimitError(quoteForHint(step.Name))
	}
	call, cancel := ctx.startOutboundCall(allowance, true) // flows_outbound_call.go
	defer cancel()
	resp, err := requestGatewayAI(call.ctx, req)
	if err != nil {
		return err
	}
	out := map[string]any{"text": resp.Text, "stop": string(resp.Stop), "json": nil}
	if cfg.Schema != nil && resp.Stop == aiStopComplete {
		var value any
		if err := decodeAIJSON(resp.Text, &value); err != nil {
			return flowTransientError{errors.New("ai: the answer was not JSON")}
		}
		out["json"] = value
	}
	ctx.setStepOutput(step.Name, out)
	return nil
}

func decodeAIJSON(text string, into any) error {
	return json.Unmarshal([]byte(strings.TrimSpace(text)), into)
}

// aiTurns reads a conversation from the app's rows: a list of objects with a
// role and a content. Turns of one side that follow each other are allowed;
// empty ones are left out.
func aiTurns(v any) ([]aiTurn, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("ai: with.messages: %w", err)
	}
	var rows []struct {
		Role    aiRole  `json:"role"`
		Content *string `json:"content"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, errors.New("ai: `with.messages` is not a list of {role, content} with text in both")
	}
	turns := make([]aiTurn, 0, len(rows)+1)
	for i, row := range rows {
		if row.Role != aiRoleUser && row.Role != aiRoleAssistant {
			return nil, fmt.Errorf("ai: `with.messages[%d]` has the role %q; it is user or assistant", i, row.Role)
		}
		if row.Content == nil {
			return nil, fmt.Errorf("ai: `with.messages[%d]` has no content", i)
		}
		if strings.TrimSpace(*row.Content) != "" {
			turns = append(turns, aiTurn{Role: row.Role, Text: *row.Content})
		}
	}
	return turns, nil
}
