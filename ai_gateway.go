//go:build !cli

package main

// The app's side of the platform's AI gateway: one request and one answer over
// a unix socket. The router reads who is calling from the socket, holds the
// app's monthly AI to its limit and keeps the provider's key. Outside the hosted platform there is no gateway.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func aiGatewaySocketPath() string {
	if p := strings.TrimSpace(os.Getenv("BENMORE_AI_SOCKET")); p != "" {
		return p
	}
	return defaultAISocket
}

// aiGatewayReq is one JSON document; the app keeps the connection open while
// it waits, and closing it stops the call.
type aiGatewayReq struct {
	Model     aiTier          `json:"model"`
	System    string          `json:"system,omitempty"`
	Messages  []aiTurn        `json:"messages"`
	Schema    json.RawMessage `json:"schema,omitempty"`
	MaxTokens int             `json:"max_tokens"`
	TimeoutMS int64           `json:"timeout_ms"`
}

// aiAnswerStop is how an answer ended.
type aiAnswerStop string

const (
	aiStopComplete aiAnswerStop = "complete"
	aiStopCutOff   aiAnswerStop = "cut_off"  // max_tokens was reached
	aiStopDeclined aiAnswerStop = "declined" // the model would not answer
)

type aiGatewayResp struct {
	Text  string       `json:"text,omitempty"`
	Stop  aiAnswerStop `json:"stop,omitempty"`
	Error string       `json:"error,omitempty"`
	// Transient says that a later try can succeed.
	Transient bool `json:"transient,omitempty"`
}

const (
	aiGatewayReqMax  = 1 << 20 // aiTextMost, escaped
	aiGatewayRespMax = 1 << 20
)

const aiNoGatewayText = "ai: this server has no AI service. It is part of hosting on Benmore; elsewhere call a provider with your own key from a `run: api` step"

func requestGatewayAI(ctx context.Context, req aiGatewayReq) (*aiGatewayResp, error) {
	path := aiGatewaySocketPath()
	if path == "" {
		return nil, errors.New(aiNoGatewayText)
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		if ctx.Err() != nil {
			return nil, aiEndedEarly(ctx)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New(aiNoGatewayText)
		}
		return nil, flowTransientError{errors.New("ai: the AI service could not be reached")}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // the gateway stops the call
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		req.TimeoutMS = time.Until(deadline).Milliseconds()
	}
	var resp aiGatewayResp
	if err = json.NewEncoder(conn).Encode(req); err == nil {
		err = json.NewDecoder(io.LimitReader(conn, aiGatewayRespMax)).Decode(&resp)
	}
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, aiEndedEarly(ctx)
	case err != nil: // over its connection limit, or it restarted
		return nil, flowTransientError{errors.New("ai: the AI service is busy")}
	case resp.Error != "" && resp.Transient:
		return nil, flowTransientError{errors.New("ai: " + resp.Error)}
	case resp.Error != "":
		return nil, errors.New("ai: " + resp.Error)
	}
	return &resp, nil
}

// aiEndedEarly is the error of a call that ran out of time, or whose caller
// went away.
func aiEndedEarly(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return flowTransientError{errors.New("ai: no answer within the step's time limit")}
	}
	return fmt.Errorf("ai: %w", ctx.Err())
}
