//go:build !cli

package main

// Cost limits for `run: extract_text`.
//
// An extraction holds the app's job worker (and the app's one extraction
// slot) for up to 10 minutes, so one user who queues large OCR jobs over and
// over could keep every other job of the app waiting. Two limits bound that:
//
//   - a result cache keyed by the file's SHA-256 and the OCR switch: the same
//     bytes always give the same text, so a repeat costs one storage read and
//     no extraction. The step has already authorized the reference (record
//     ownership, the caller's read of the row) before it reads the bytes, and
//     a hit needs those exact bytes, so the cache reveals nothing the caller
//     could not extract. Bounded by total text and age, per process.
//   - a per-user extraction-time budget: a signed-in user's extractions may
//     take extractTextUserBudget of extractor time per window; past that the
//     step fails `limit_exceeded` before it waits for the slot. One run that
//     starts within the budget may finish past it, so a user holds the worker
//     at most budget + one run (10 min) per window. Runs without a signed-in
//     user (schedules, data events, jobs with no actor) read references the
//     author chose and are not counted.

import (
	"context"
	"strconv"
	"sync"
	"time"
)

const (
	extractTextUserBudget   = 15 * time.Minute
	extractTextBudgetWindow = time.Hour
	extractTextCacheTTL     = time.Hour
	extractTextCacheBytes   = 32 << 20
)

// extractTextResult is the cacheable part of a step's output (everything but
// the reference the step was given).
type extractTextResult struct {
	sha256, parserVersion string
	complete, truncated   bool
	quality               []string
	pages                 []string
	// Parallel to pages: whether Tesseract read the page, and the mean word
	// confidence (0-100) of an OCR page (nil for a native-text page).
	pageOCR        []bool
	pageConfidence []*float64
	// The tool versions the extraction ran with ("" when unknown).
	engine appMCPPDFEngine
	// Clockwise degrees the page was turned to read upright (0, 90, 180, 270).
	pageRotation []int
}

func (r extractTextResult) size() int {
	n := len(r.sha256) + len(r.parserVersion)
	for _, q := range r.quality {
		n += len(q)
	}
	for _, p := range r.pages {
		n += len(p) + 16
	}
	return n + len(r.pageOCR) + 16*len(r.pageConfidence) + 8*len(r.pageRotation)
}

type extractTextCacheEntry struct {
	result extractTextResult
	stored time.Time
}

var extractTextCache = struct {
	sync.Mutex
	entries map[string]extractTextCacheEntry
	order   []string // insertion order, oldest first
	bytes   int
}{entries: map[string]extractTextCacheEntry{}}

func extractTextCacheKey(appDir, sha string, ocr bool) string {
	return appDir + "\x00" + sha + "\x00" + strconv.FormatBool(ocr)
}

func extractTextCacheGet(key string, now time.Time) (extractTextResult, bool) {
	extractTextCache.Lock()
	defer extractTextCache.Unlock()
	e, ok := extractTextCache.entries[key]
	if !ok || now.Sub(e.stored) > extractTextCacheTTL {
		return extractTextResult{}, false
	}
	return e.result, true
}

func extractTextCachePut(key string, r extractTextResult, now time.Time) {
	size := r.size()
	if size > extractTextCacheBytes {
		return
	}
	c := &extractTextCache
	c.Lock()
	defer c.Unlock()
	if old, ok := c.entries[key]; ok {
		c.bytes -= old.result.size()
		delete(c.entries, key)
		for i, k := range c.order {
			if k == key {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
	}
	// Evict expired entries and then the oldest until the new one fits.
	for len(c.order) > 0 {
		oldest := c.order[0]
		e, ok := c.entries[oldest]
		if ok && now.Sub(e.stored) <= extractTextCacheTTL && c.bytes+size <= extractTextCacheBytes {
			break
		}
		if ok {
			c.bytes -= e.result.size()
			delete(c.entries, oldest)
		}
		c.order = c.order[1:]
	}
	c.entries[key] = extractTextCacheEntry{result: r, stored: now}
	c.order = append(c.order, key)
	c.bytes += size
}

// extractTextWaitingSources is how many runs of one app may hold a source
// file (up to 25 MiB, DefaultIngestLimits().MaxFileBytes) while they wait for
// the file-work slot. `run: extract_text` and `run: export_docx` read the
// source before that wait, because the result cache is keyed by the file's
// hash and a repeat must not wait for the slot. Without a bound every waiting
// run would hold its file: 32 data-event runs would be 800 MiB. With it the
// waiting runs of an app hold 2 x 25 = 50 MiB at most, beside the 25 MiB of
// the run that holds the slot; a further run waits for its turn to read,
// holding nothing, inside the same bounded wait.
//
// A small semaphore, not a streamed hash and a second read: reading twice
// needs a streaming read for each of the three storage backends and a check
// that the bytes did not change in between, for the same bound. Two, not one,
// so a repeat (a cache hit, which never waits for the slot) still gets its
// turn to read while one run waits behind a long extraction.
const extractTextWaitingSources = 2

var extractTextSourceStages sync.Map // app dir -> chan struct{}

// acquireExtractTextSourceStage waits, until ctx ends, for one of the app's
// turns to hold a source file while waiting for the file-work slot. The
// returned function gives the turn back; calling it again does nothing.
func acquireExtractTextSourceStage(ctx context.Context, appDir string) (leave func(), ok bool) {
	stages, _ := extractTextSourceStages.LoadOrStore(appDir, make(chan struct{}, extractTextWaitingSources))
	stage := stages.(chan struct{})
	select {
	case stage <- struct{}{}:
	case <-ctx.Done():
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { <-stage }) }, true
}

type extractTextUsage struct {
	windowStart time.Time
	used        time.Duration
}

var extractTextBudgets = struct {
	sync.Mutex
	users map[string]*extractTextUsage
}{users: map[string]*extractTextUsage{}}

func extractTextBudgetKey(appDir string, userID int64) string {
	return appDir + "\x00" + strconv.FormatInt(userID, 10)
}

// extractTextBudgetAllows reports whether the user still has extraction time
// in the current window.
func extractTextBudgetAllows(key string, now time.Time) bool {
	extractTextBudgets.Lock()
	defer extractTextBudgets.Unlock()
	u, ok := extractTextBudgets.users[key]
	if !ok || now.Sub(u.windowStart) >= extractTextBudgetWindow {
		return true
	}
	return u.used < extractTextUserBudget
}

// extractTextBudgetSpend charges d of extractor time, started at start.
func extractTextBudgetSpend(key string, start time.Time, d time.Duration) {
	b := &extractTextBudgets
	b.Lock()
	defer b.Unlock()
	if len(b.users) > 4096 {
		for k, u := range b.users {
			if start.Sub(u.windowStart) >= extractTextBudgetWindow {
				delete(b.users, k)
			}
		}
	}
	u, ok := b.users[key]
	if !ok || start.Sub(u.windowStart) >= extractTextBudgetWindow {
		u = &extractTextUsage{windowStart: start}
		b.users[key] = u
	}
	u.used += d
}
