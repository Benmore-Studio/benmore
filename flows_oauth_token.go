//go:build !cli

package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// `run: oauth_token` gives a flow the signed-in caller's own access token of a
// connected provider, for one use: the headers of a `run: api` step.
//
//   - id: google
//     run: oauth_token
//     with: { provider: google }
//   - if: ${{ steps.google.outputs.connected }}
//     steps:
//   - run: api
//     with: { url: https://www.googleapis.com/..., auth: "Bearer ${{ steps.google.outputs.access_token }}" }
//
// The step's output is not the token but a placeholder, exchanged for the
// token while the api step writes its request headers (oauthTokenVault.reveal).
// So whatever else a flow does with the output (answers it, logs it, stores or
// queues it, fails with it in the text) holds nothing. The write gate refuses
// those uses because they cannot work.
type oauthTokenVault struct {
	mu     sync.Mutex
	tokens map[string]string // placeholder -> access token
}

const oauthTokenPlaceholder = "oauth-token-placeholder-"

func (v *oauthTokenVault) keep(token string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.tokens == nil {
		v.tokens = map[string]string{}
	}
	placeholder := oauthTokenPlaceholder + generateToken(16)
	v.tokens[placeholder] = token
	return placeholder
}

// reveal puts the tokens into a request header value.
func (v *oauthTokenVault) reveal(header string) string {
	return v.replace(header, func(placeholder, token string) (string, string) { return placeholder, token })
}

// conceal takes the tokens out of an answer that repeats its request.
func (v *oauthTokenVault) conceal(body []byte) []byte {
	if v == nil {
		return body
	}
	v.mu.Lock()
	none := len(v.tokens) == 0
	v.mu.Unlock()
	if none {
		return body
	}
	return []byte(v.replace(string(body), func(_, token string) (string, string) { return token, "[redacted]" }))
}

func (v *oauthTokenVault) replace(text string, pair func(placeholder, token string) (string, string)) string {
	if v == nil {
		return text
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for placeholder, token := range v.tokens {
		from, to := pair(placeholder, token)
		text = strings.ReplaceAll(text, from, to)
	}
	return text
}

func execStepOAuthToken(ctx *FlowContext, step *FlowStep) error {
	if ctx.oauthTokens == nil || ctx.Session == nil || ctx.Tx != nil {
		return errors.New("oauth_token runs only in a synchronous flow without `transaction: true` that a signed-in person calls")
	}
	// Somebody else's credential for the account is not the account at the
	// provider.
	if !accountManagementSession(ctx.Session) || delegatedIdentitySession(ctx.App, ctx.Session) {
		return &flowStepRefusal{step: "oauth_token", status: 403, code: "credential_not_allowed", subject: "using the connected account",
			reason: "requires the caller's own full-access sign-in, not a scoped credential or a support session"}
	}
	token := GetOAuthToken(ctx.App.DB, ctx.App.Dir, ctx.Session.UserID, step.OAuthTokenProvider)
	out := map[string]any{"connected": token != "", "access_token": ""}
	if token != "" {
		out["access_token"] = ctx.oauthTokens.keep(token)
	}
	ctx.DataMu.Lock()
	ctx.Data[step.Name] = out
	ctx.DataMu.Unlock()
	// A call that sends it carries a credential: request input may not choose
	// its host (flows_api_url.go).
	ctx.markSecret(step.Name + ".access_token")
	return nil
}

var oauthTokenProviderName = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

// validateOAuthTokenContract keeps `run: oauth_token` in flows that have a
// person to take the token from, and its output in request headers.
func validateOAuthTokenContract(file FlowFileGHA) string {
	fail := func(reason string) string {
		return "flows.yaml: run: oauth_token " + reason + " (api(at:\"flows.oauth_token\"))."
	}
	ids := map[string]bool{}
	problem := ""
	for _, job := range file.Jobs {
		eachFlowStep(job.Steps, func(s FlowStepGHA) {
			if ghaStepRunType(s) != "oauth_token" || problem != "" {
				return
			}
			provider, _ := s.With["provider"].(string)
			req := file.On.Request
			switch {
			case req == nil || normalizeFlowAuth(req.Auth, "", nil) != "required" && strings.TrimSpace(string(req.Role)) == "":
				problem = fail("reads the signed-in caller's own token: use it on an on.request flow with `auth: required`")
			case strings.EqualFold(strings.TrimSpace(req.Mode), "async"):
				problem = fail("cannot run in a `mode: async` flow: a queued job would act for the person after they left")
			case req.Transaction:
				problem = fail("cannot run in a `transaction: true` flow: refreshing the token writes on its own")
			case s.ID == "":
				problem = fail("needs an `id:`, under which the api step reads its output")
			case !oauthTokenProviderName.MatchString(provider):
				problem = fail("needs `provider:` written out, such as `with: { provider: google }`")
			}
			ids[s.ID] = true
		})
	}
	if problem != "" || len(ids) == 0 {
		return problem
	}
	for _, job := range file.Jobs {
		eachFlowStep(job.Steps, func(s FlowStepGHA) {
			own := s
			own.Steps, own.Else, own.OnError = nil, nil, nil
			if ghaStepRunType(s) == "api" {
				own.With = map[string]any{}
				for key, value := range s.With {
					if key != "auth" && key != "headers" {
						own.With[key] = value
					}
				}
			}
			text := fmt.Sprintf("%+v", own)
			for id := range ids {
				ref := regexp.MustCompile(`steps\.` + regexp.QuoteMeta(id) + `\b(\.outputs\.connected\b)?`)
				for _, m := range ref.FindAllStringSubmatch(text, -1) {
					if m[1] == "" && problem == "" {
						problem = fail(fmt.Sprintf("output `steps.%s.outputs.access_token` works only in `auth:` or `headers:` of a `run: api` step; anywhere else it is a placeholder, not the token", id))
					}
				}
			}
		})
	}
	return problem
}
