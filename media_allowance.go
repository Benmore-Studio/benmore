//go:build !cli

package main

// Media storage allowance refusals shared by the client and server.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// mediaAllowanceCode is the `code` of an upload refused for the account's
// media allowance, in the broker's reply and in the HTTP answer. The database
// limit's answer carries "storage_limit" (storage_limit.go).
const mediaAllowanceCode = "media_storage_limit"

// mediaAllowanceError is an upload the owning account's media allowance does
// not cover. Message is the whole refusal, with the usage, the allowance and
// the way out.
type mediaAllowanceError struct {
	Message    string
	UsedBytes  int64
	LimitBytes int64
}

func (e *mediaAllowanceError) Error() string { return e.Message }

// mediaAllowanceBody is the caller-facing refusal. It follows the database
// limit's answer (storageFullBody): the same status and `error`, so a client
// that already handles "storage cap reached" handles this too, and its own
// `code`.
func mediaAllowanceBody(e *mediaAllowanceError) map[string]any {
	return withRefusalDocs(map[string]any{
		"error":       "storage cap reached",
		"code":        mediaAllowanceCode,
		"used_bytes":  e.UsedBytes,
		"limit_bytes": e.LimitBytes,
		"detail":      e.Message,
	}, mediaAllowanceCode)
}

// respondMediaAllowance writes the allowance refusal when err is one and
// reports whether it did.
func respondMediaAllowance(w http.ResponseWriter, err error) bool {
	var refused *mediaAllowanceError
	if !errors.As(err, &refused) {
		return false
	}
	httpJSON(w, storageFullStatus, mediaAllowanceBody(refused))
	return true
}

// presignErrorReply is the broker's reply for a refused request. An
// allowance refusal carries its code and numbers so the app process can
// answer its client with them; every other error is its text.
func presignErrorReply(err error) presignResp {
	var refused *mediaAllowanceError
	if errors.As(err, &refused) {
		return presignResp{Error: refused.Message, Code: mediaAllowanceCode, UsedBytes: refused.UsedBytes, LimitBytes: refused.LimitBytes}
	}
	return presignResp{Error: err.Error()}
}

// ObjectSize asks the store how large one object is (a HEAD). found is false
// when the store has no such object. The path is put into the URL exactly as
// Delete puts it, so both name the same object.
func (s3 *S3Storage) ObjectSize(ctx context.Context, path string) (size int64, found bool, err error) {
	if ctx == nil || path == "" {
		return 0, false, errors.New("S3 head path is invalid")
	}
	awsNative := s3.Endpoint == "" || strings.Contains(s3.Endpoint, "amazonaws.com")
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, s3.objectURL(path), nil)
	if err != nil {
		return 0, false, err
	}
	key, secret, token := s3.resolveCreds()
	if key != "" {
		if token != "" {
			req.Header.Set("X-Amz-Security-Token", token)
		}
		if awsNative {
			signAWSv4(req, nil, key, secret, s3.Region, "s3")
		} else {
			req.SetBasicAuth(key, secret)
		}
	}
	client := s3HTTPClient(10 * time.Second)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return 0, false, nil
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return 0, false, fmt.Errorf("S3 head failed: %d", resp.StatusCode)
	case resp.ContentLength < 0:
		return 0, false, errors.New("S3 head returned no length")
	}
	return resp.ContentLength, true, nil
}
