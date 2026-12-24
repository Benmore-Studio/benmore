//go:build !cli

package main

import (
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Declarative per-flow rate limiting. A flow opts in with `rate_limit:` on its
// `on.request` block - e.g. `rate_limit: "5/hour per ip"` - and the runtime
// rejects over-limit requests with 429 + Retry-After BEFORE any step runs.
// It is the abuse cap for public mint/self-serve endpoints (signup, invite
// redemption, free-trial bootstrap), which the auth lockout does not cover.
// Opt-in: a flow without the key is not limited by it.

// FlowRateLimit is the parsed `rate_limit:` config for a flow.
type FlowRateLimit struct {
	Rate   int           // allowed requests per window
	Window time.Duration // the window
	Scope  string        // "ip" | "user" | "email" | "group"
	Raw    string        // original string (cache key + diagnostics)
	// EnvName is the variable of a limit written as
	// `${{ env.NAME || '5/hour per ip' }}`; the fields above are then the
	// literal, which counts whenever the variable holds no usable limit.
	EnvName string
}

var rateLimitEnvForm = regexp.MustCompile(`^\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\|\|\s*(?:'([^']*)'|"([^"]*)")\s*\}\}$`)

// inApp is the limit a request to this app counts against: the variable's
// when the limit names one and it holds a limit, else the written one. A
// value that cannot be read never lifts the limit.
func (rl *FlowRateLimit) inApp(app *App) *FlowRateLimit {
	if rl.EnvName == "" {
		return rl
	}
	value := strings.TrimSpace(GetEnv(app.Dir, rl.EnvName))
	if value == "" {
		return rl
	}
	if limit := parseRateLimit(value); limit != nil && limit.EnvName == "" {
		return limit
	}
	return rl
}

// parseRateLimit parses forms like "5/hour per ip", "100/min per user",
// "10/h" (scope defaults to ip), "30/30s". Returns nil (and logs) on an
// unparseable value: the flow then loads without a limit instead of refusing
// all traffic, and the write-time validator refuses a malformed value.
func parseRateLimit(s string) *FlowRateLimit {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return nil
	}
	if m := rateLimitEnvForm.FindStringSubmatch(raw); m != nil {
		limit := parseRateLimit(m[2] + m[3])
		if limit == nil || limit.EnvName != "" {
			return nil
		}
		limit.EnvName = m[1]
		return limit
	}
	body := raw
	scope := "ip"
	if i := strings.Index(strings.ToLower(body), " per "); i >= 0 {
		scope = strings.TrimSpace(strings.ToLower(body[i+len(" per "):]))
		body = strings.TrimSpace(body[:i])
	}
	scope = strings.TrimPrefix(scope, "per_")
	switch scope {
	case "ip", "user", "email", "group":
	default:
		log.Printf("flows: rate_limit scope %q not recognized (use ip|user|email|group); defaulting to ip", scope)
		scope = "ip"
	}
	parts := strings.SplitN(body, "/", 2)
	if len(parts) != 2 {
		log.Printf("flows: rate_limit %q malformed - want N/window (e.g. \"5/hour\")", raw)
		return nil
	}
	rate, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || rate <= 0 {
		log.Printf("flows: rate_limit %q has a bad count - want a positive integer before the slash", raw)
		return nil
	}
	win := parseRateWindow(strings.TrimSpace(parts[1]))
	if win <= 0 {
		log.Printf("flows: rate_limit %q has an unrecognized window - use s/sec, m/min, h/hour, d/day, or a Go duration like 30s", raw)
		return nil
	}
	return &FlowRateLimit{Rate: rate, Window: win, Scope: scope, Raw: raw}
}

func parseRateWindow(w string) time.Duration {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case "s", "sec", "secs", "second", "seconds":
		return time.Second
	case "m", "min", "mins", "minute", "minutes":
		return time.Minute
	case "h", "hr", "hour", "hours":
		return time.Hour
	case "d", "day", "days":
		return 24 * time.Hour
	}
	if d, err := time.ParseDuration(strings.TrimSpace(w)); err == nil && d > 0 {
		return d
	}
	return 0
}

// flowRateLimiters holds one limiter per (app instance, flow, config). Keyed by
// app.Dir so the bucket survives an app reload (a reload mustn't reset the
// count and let an attacker burst again). Per-instance buckets: in a multi-
// instance cluster the effective limit is rate × instances, as the
// api(at:'flows') docs say.
//
// One entry per (instance, flow): a changed rate_limit replaces the entry
// and stops the old limiter's cleanup goroutine. Keyed by the config string
// too, every edit would add a limiter and a goroutine that live for the
// process.
var (
	flowRateLimitersMu sync.Mutex
	flowRateLimiters   = map[string]flowRateLimiterEntry{}
)

type flowRateLimiterEntry struct {
	raw  string
	lim  *RateLimiter
	stop chan struct{}
}

func flowLimiterFor(app *App, flow *Flow, rl *FlowRateLimit) *RateLimiter {
	key := app.Dir + "\x00" + flow.Name
	flowRateLimitersMu.Lock()
	defer flowRateLimitersMu.Unlock()
	if e, ok := flowRateLimiters[key]; ok {
		if e.raw == rl.Raw {
			return e.lim
		}
		close(e.stop)
	}
	stop := make(chan struct{})
	lim := NewRateLimiterStoppable(rl.Rate, rl.Window, stop)
	flowRateLimiters[key] = flowRateLimiterEntry{raw: rl.Raw, lim: lim, stop: stop}
	return lim
}

// refuseFlowRateLimited answers the 429 of a flow's `rate_limit`. counted_by
// says that a limit per user, email or group counted this caller by address,
// because nobody is signed in.
func refuseFlowRateLimited(w http.ResponseWriter, limit *FlowRateLimit, key string, retry time.Duration) {
	wait := time.Duration(retryAfterSeconds(retry)) * time.Second
	body := rateLimitedBody(limitFlow, "rate limit exceeded - retry after "+wait.String(), "calls to this endpoint", retry, refusalFlowRateLimit)
	if limit.Scope != "ip" && strings.HasPrefix(key, "ip:") {
		body["counted_by"] = "address"
	}
	writeRateLimited(w, retry, body)
}

// ghaRateLimitWarnings names a limit per user, email or group on a flow that
// nobody signs in to: every caller is then counted by address.
func ghaRateLimitWarnings(content string) []string {
	var file FlowFileGHA
	if err := yamlUnmarshal([]byte(content), &file); err != nil || file.On.Request == nil || file.On.Request.RateLimit == "" {
		return nil
	}
	req := file.On.Request
	limit := parseRateLimit(req.RateLimit)
	if limit == nil || limit.Scope == "ip" || !flowRequestAnonymous(req) || normalizeFlowAuth(req.Auth, "", nil) == "optional" {
		return nil
	}
	return []string{fmt.Sprintf("`rate_limit: %s` counts per %s, but nobody is signed in on this route (`auth: none`), so it counts by address. Write `per ip`, or `auth: required` to count signed-in callers.", req.RateLimit, limit.Scope)}
}

// rateLimitKey derives the bucket key for a request under the given scope.
// per-user/email/group fall back to the IP when the request carries no such
// identity (an anon caller hitting a per-user limit is bucketed by IP, so the
// limit still applies rather than being silently skipped).
func rateLimitKey(app *App, scope string, r *http.Request) string {
	return rateLimitKeyForSession(getSession(app, r), scope, r)
}
func rateLimitKeyForSession(s *Session, scope string, r *http.Request) string {
	switch scope {
	case "user", "email", "group":
		if s != nil {
			switch scope {
			case "user":
				if s.UserID != 0 {
					return "u:" + strconv.FormatInt(s.UserID, 10)
				}
			case "email":
				if s.Email != "" {
					return "e:" + strings.ToLower(s.Email)
				}
			case "group":
				if g := s.EffectiveGroupID(); g != "" && g != "0" {
					return "g:" + g
				}
			}
		}
	}
	// An IPv6 client counts by its /64, like every other per-address limit:
	// keyed on the full address, one subscriber's /64 would give it a fresh
	// budget on every request.
	return "ip:" + clientRateBucket(clientIP(r))
}
