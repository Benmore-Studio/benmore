//go:build !cli

package main

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"runtime/debug"
	"time"
)

// recoverMiddleware catches panics from any inner HTTP handler and returns
// a 500 response instead of crashing the entire process. Without this,
// a single bad page render or buggy hook would take the process down, and
// with it every app the process serves.
//
// MUST be the outermost middleware so it catches panics from the request
// logger, gzip, security headers, rate limiter, etc.
func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// http.ErrAbortHandler is how httputil.ReverseProxy (and our own
				// handlers) abort a response on purpose, usually because the
				// client went away mid-stream (an SSE tab closing). It is not a
				// fault: pass it on so net/http aborts the connection quietly.
				// Swallowing it would log a stack trace per closed stream and let
				// the server finish a truncated body as if it were complete.
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				stack := debug.Stack()
				log.Printf("PANIC %s %s - %v\n%s", r.Method, r.URL.EscapedPath(), rec, stack)
				// Best-effort 500. If headers are already written, this is a
				// no-op and the client just sees a truncated response - which
				// is still better than a process crash.
				// The request log middleware has set the request id its log
				// line carries; quote it so the visitor can too.
				reference := ""
				if id := w.Header().Get(requestIDHeader); id != "" {
					reference = `<p style="color:#666">Request id: ` + html.EscapeString(id) + `</p>`
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `<!doctype html><html><head><title>Error</title></head><body style="font-family:system-ui,sans-serif;padding:40px;text-align:center"><h1>Something went wrong</h1><p style="color:#666">A server error occurred.</p>`+reference+`</body></html>`)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// safeGo spawns a background goroutine that recovers from panics, logs them,
// and prevents the process from crashing. Use for work that is done once; a
// worker that runs until it is stopped uses safeLoop.
//
// `name` appears in panic logs so we can identify which worker died.
func safeGo(name string, fn func()) {
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("PANIC in goroutine %q: %v\n%s", name, rec, debug.Stack())
			}
		}()
		fn()
	}()
}

// workerRestartDelay is how long a worker that panicked waits before it runs
// again.
var workerRestartDelay = newTunableDuration(time.Minute)

// safeLoop is safeGo for a worker that runs until stop closes (nil: for the
// life of the process): sweeps, queues, scheduled backups, retention. One bad
// row must not end the sweep of every other row until the next restart, so
// after a panic fn is called again. fn returning is the worker ending. fn
// must release what it holds when it panics (a deferred unlock).
func safeLoop(name string, stop <-chan struct{}, fn func()) {
	safeGo(name, func() { runLoop(name, stop, nil, fn) })
}

// runLoop calls fn until it returns without a panic or stop closes. onPanic,
// when given, hears of each panic.
func runLoop(name string, stop <-chan struct{}, onPanic func(any), fn func()) {
	for !finishedWithoutPanic(name, onPanic, fn) {
		restart := time.NewTimer(workerRestartDelay.get())
		select {
		case <-stop:
			restart.Stop()
			return
		case <-restart.C:
		}
	}
}

func finishedWithoutPanic(name string, onPanic func(any), fn func()) (finished bool) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("PANIC in worker %q, started again in %s: %v\n%s", name, workerRestartDelay.get(), rec, debug.Stack())
			if onPanic != nil {
				onPanic(rec)
			}
		}
	}()
	fn()
	return true
}
