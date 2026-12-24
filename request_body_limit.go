//go:build !cli

package main

// Oversized request bodies answer 413 with the limit they exceeded.
//
// A body cap (serverBodyLimitMiddleware's MaxBytesReader, a flow's JSON
// binding limit, net/http's own 10 MB form limit) ends the read with an
// error. A handler that ignored that error would run with whatever was read
// before the cap: a flow with every field empty, answering the app's own
// "field is required" error, or an auto-CRUD write with no fields. Every
// body reader on the flow and auto-CRUD paths asks requestBodyTooLarge first
// and answers with writeRequestBodyTooLarge, so an oversized body is never
// handled as an empty one.

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// netHTTPMaxFormBytes is net/http's own cap on an urlencoded form body read
// by ParseForm when the body is not already a MaxBytesReader. ParseForm
// reports it as the plain error "http: POST too large".
const netHTTPMaxFormBytes int64 = 10 << 20

// flowJSONBodyDefaultBytes is the JSON (and signed) body a flow reads when the
// app sets no limit. The body is read before sign-in is checked, so the
// default stays small.
const flowJSONBodyDefaultBytes int64 = 1 << 20

// flowJSONBodyLimit is the JSON body, signed body and `run: parse` body a
// request flow of the app reads: the default, or the app's own
// MAX_REQUEST_BODY_BYTES when it is larger, up to what a form body may have.
// "No cap" (0 or less) keeps the default.
func flowJSONBodyLimit(appDir string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(GetAppEnv(appDir, "MAX_REQUEST_BODY_BYTES")), 10, 64)
	if err != nil || n <= flowJSONBodyDefaultBytes {
		return flowJSONBodyDefaultBytes
	}
	if n > netHTTPMaxFormBytes {
		return netHTTPMaxFormBytes
	}
	return n
}

// errRequestBodyTooLarge marks a body that exceeded limit bytes. queued says
// the body belongs to a flow that stores it with a background job, whose
// limit no setting raises.
type errRequestBodyTooLarge struct {
	limit  int64
	queued bool
}

func (e *errRequestBodyTooLarge) Error() string {
	text := fmt.Sprintf("request body too large: the limit is %s (%d bytes)", humanBytesShort(e.limit), e.limit)
	if e.queued {
		text += " for a flow that runs in the background, because its body is stored with the job"
	}
	return text
}

// errInvalidRequestJSON is a request body a `run: parse` step could not read
// as JSON: the caller's to fix, so a flow that did not answer it itself
// answers 400 (answerIfInvalidRequestJSON).
type errInvalidRequestJSON struct{ cause error }

func (e *errInvalidRequestJSON) Error() string { return "parse body: " + e.cause.Error() }
func (e *errInvalidRequestJSON) Unwrap() error { return e.cause }

// answerIfInvalidRequestJSON writes the 400 and reports true when err is a
// request body that is not JSON; otherwise it writes nothing.
func answerIfInvalidRequestJSON(w http.ResponseWriter, err error) bool {
	var invalid *errInvalidRequestJSON
	if !errors.As(err, &invalid) {
		return false
	}
	httpJSON(w, http.StatusBadRequest, withRefusalDocs(map[string]any{
		"error":   "invalid_json",
		"message": "the request body is not valid JSON",
	}, "invalid_json"))
	return true
}

// requestBodyTooLarge reports whether err ended a body read because the body
// exceeded a cap, and that cap in bytes.
func requestBodyTooLarge(err error) (int64, bool) {
	if err == nil {
		return 0, false
	}
	var capped *errRequestBodyTooLarge
	if errors.As(err, &capped) {
		return capped.limit, true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return tooLarge.Limit, true
	}
	if err.Error() == "http: POST too large" {
		return netHTTPMaxFormBytes, true
	}
	return 0, false
}

// writeRequestBodyTooLarge answers 413 with the limit the body exceeded.
func writeRequestBodyTooLarge(w http.ResponseWriter, limit int64) {
	writeBodyTooLargeError(w, &errRequestBodyTooLarge{limit: limit})
}

func writeBodyTooLargeError(w http.ResponseWriter, tooLarge *errRequestBodyTooLarge) {
	httpJSON(w, http.StatusRequestEntityTooLarge, withRefusalDocs(map[string]any{
		"error":       tooLarge.Error(),
		"limit_bytes": tooLarge.limit,
	}, refusalBodyTooLarge))
}

// answerIfRequestBodyTooLarge writes the 413 and reports true when err is an
// oversized-body error; otherwise it writes nothing.
func answerIfRequestBodyTooLarge(w http.ResponseWriter, err error) bool {
	limit, ok := requestBodyTooLarge(err)
	if !ok {
		return false
	}
	tooLarge := &errRequestBodyTooLarge{limit: limit}
	errors.As(err, &tooLarge) // keeps what the error says beside the limit
	writeBodyTooLargeError(w, tooLarge)
	return true
}

// parseFormBody is r.ParseForm, except that an urlencoded body cut by a cap
// is reported even when the form was already parsed: r.FormValue (which
// validateCSRF uses to read the token) parses the body and drops the error,
// after which ParseForm returns nil with no fields. A capped body leaves a
// trace either way: a MaxBytesReader keeps answering its MaxBytesError, and
// net/http's own 10 MB cap stops reading with bytes left in the body.
func parseFormBody(r *http.Request) error {
	parsed := r.PostForm != nil
	err := r.ParseForm()
	if _, tooLarge := requestBodyTooLarge(err); tooLarge || !parsed || r.Body == nil || !urlEncodedFormRequest(r) {
		return err
	}
	var one [1]byte
	n, readErr := r.Body.Read(one[:])
	if limit, tooLarge := requestBodyTooLarge(readErr); tooLarge {
		return &errRequestBodyTooLarge{limit: limit}
	}
	if n > 0 {
		return &errRequestBodyTooLarge{limit: netHTTPMaxFormBytes}
	}
	return err
}

// urlEncodedFormRequest reports a body ParseForm reads: an
// application/x-www-form-urlencoded POST, PUT or PATCH.
func urlEncodedFormRequest(r *http.Request) bool {
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		return false
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mediaType, "application/x-www-form-urlencoded")
}
