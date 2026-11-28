//go:build !cli

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// eventDocumentTestApp is an app with three data-event flows:
//
//   - "blocker" rows: extract the text of an uncached private PDF. The test
//     holds the app's file-work slot, so this flow's document step waits.
//   - "docs" rows: extract the text of a PDF whose result is already cached
//     (the step reads the file and extracts nothing), then record the row's
//     `n` in hits.
//   - "notes" rows: record `n` in plain_hits; no document step.
func eventDocumentTestApp(t *testing.T) (app *App, releaseFileWork func()) {
	t.Helper()
	app, _, cleanup := signedURLApp(t)
	t.Cleanup(cleanup)
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "secret.pdf"), []byte("%PDF-1.4 waits for the slot"), 0o600); err != nil {
		t.Fatal(err)
	}
	cached := []byte("%PDF-1.4 its text is already known")
	if err := os.WriteFile(filepath.Join(app.Dir, "uploads", "private", "cached.pdf"), cached, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cached)
	extractTextCachePut(extractTextCacheKey(app.Dir, hex.EncodeToString(sum[:]), true),
		extractTextResult{sha256: hex.EncodeToString(sum[:]), parserVersion: "test", complete: true, pages: []string{"known text"}}, time.Now())
	mustExec(t, app.DB, `INSERT INTO docs (id, user_id, file_url) VALUES (2, 1, '/uploads/private/cached.pdf')`)
	mustExec(t, app.DB, `CREATE TABLE hits (id INTEGER PRIMARY KEY AUTOINCREMENT, n INTEGER, row_id INTEGER, marker TEXT)`)
	mustExec(t, app.DB, `CREATE TABLE plain_hits (id INTEGER PRIMARY KEY AUTOINCREMENT, n INTEGER)`)
	app.mu.Lock()
	app.Flows = eventDocumentTestFlows("first")
	app.mu.Unlock()
	release, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
	if !ok {
		t.Fatal("the file-work slot is not free")
	}
	released := false
	releaseFileWork = func() {
		if !released {
			released = true
			release()
		}
	}
	t.Cleanup(releaseFileWork)
	return app, releaseFileWork
}

func eventDocumentTestFlows(marker string) []Flow {
	return []Flow{
		{
			Name:    "extract_blocker",
			Trigger: FlowTrigger{Type: "on_insert", Table: "blocker"},
			Steps: []FlowStep{
				{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/secret.pdf"}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "1"}},
			},
		},
		{
			Name:    "extract_on_insert",
			Trigger: FlowTrigger{Type: "on_insert", Table: "docs"},
			Steps: []FlowStep{
				{Name: "text", Type: "extract_text", ExtractText: &FlowExtractText{SourcePath: "uploads/private/cached.pdf"}, UploadRecord: &FlowUploadRecord{Table: "docs", ID: "2"}},
				{Type: "sql", SQL: "INSERT INTO hits (n, row_id, marker) VALUES (:n, :id, '" + marker + "')"},
			},
		},
		{
			Name:    "count_on_insert",
			Trigger: FlowTrigger{Type: "on_insert", Table: "notes"},
			Steps:   []FlowStep{{Type: "sql", SQL: "INSERT INTO plain_hits (n) VALUES (:n)"}},
		},
	}
}

func eventDocumentCount(t *testing.T, app *App, query string) int {
	t.Helper()
	var n int
	if err := app.DB.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func eventDocumentWaitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Event flows that hold a document step run in a lane of their own, one at a
// time per app and in the order their rows were written. A write only queues
// its flow: with the lane busy (its first flow waits for the file-work slot)
// 200 writes each return at once, none of their flows starts before its turn,
// and once the lane moves every flow runs exactly once, in order.
func TestDocumentEventFlowsQueueBehindTheirLaneAndRunOnceInOrder(t *testing.T) {
	app, releaseFileWork := eventDocumentTestApp(t)
	FireFlowsForEvent(app, "on_insert", "blocker", map[string]any{"id": int64(1)})
	const writes = 200
	var slowest time.Duration
	started := time.Now()
	for n := 0; n < writes; n++ {
		at := time.Now()
		// Ten rows, each written twenty times: a row's events must stay in order.
		FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(n%10 + 1), "n": int64(n)})
		slowest = max(slowest, time.Since(at))
	}
	if total := time.Since(started); slowest > 250*time.Millisecond || total > 5*time.Second {
		t.Errorf("%d writes took %s in all and %s at the slowest: a write must only queue its flow", writes, total, slowest)
	}
	time.Sleep(300 * time.Millisecond)
	if ran := eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits`); ran != 0 {
		t.Errorf("%d queued flows ran while the flow before them was still waiting for the file-work slot", ran)
	}
	// A flow with no document step is not held up by the busy lane.
	FireFlowsForEvent(app, "on_insert", "notes", map[string]any{"id": int64(1), "n": int64(7)})
	eventDocumentWaitFor(t, "the flow with no document step", func() bool {
		return eventDocumentCount(t, app, `SELECT COUNT(*) FROM plain_hits WHERE n = 7`) == 1
	})
	releaseFileWork()
	eventDocumentWaitFor(t, "the queued flows", func() bool { return eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits`) >= writes })
	time.Sleep(100 * time.Millisecond)
	rows, err := app.DB.Query(`SELECT n, row_id FROM hits ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	next := 0
	for rows.Next() {
		var n, rowID int
		if err := rows.Scan(&n, &rowID); err != nil {
			t.Fatal(err)
		}
		if n != next || rowID != n%10+1 {
			t.Fatalf("flow number %d ran for row %d as write %d: every flow must run once, in the order the rows were written", next, rowID, n)
		}
		next++
	}
	if next != writes {
		t.Errorf("%d flows ran, want %d", next, writes)
	}
	eventDocumentWaitFor(t, "the shared data-event runs to end", func() bool { return len(flowsEventSem) == 0 })
}

// eventDocumentLane reads the app's lane under the queue's lock: how many
// runs wait, and whether a worker serves it.
func eventDocumentLane(app *App) (waiting int, scheduled bool) {
	flowDocEvents.mu.Lock()
	defer flowDocEvents.mu.Unlock()
	if lane := flowDocEvents.lanes[app]; lane != nil {
		return len(lane.queue), lane.scheduled
	}
	return 0, false
}

func eventDocumentIdle(t *testing.T) {
	t.Helper()
	eventDocumentWaitFor(t, "the document lane's workers to end", func() bool {
		flowDocEvents.mu.Lock()
		defer flowDocEvents.mu.Unlock()
		return flowDocEvents.workers == 0 && len(flowDocEvents.lanes) == 0 && len(flowDocEvents.ready) == 0 && flowDocEvents.bytes == 0
	})
}

// eventDocumentBlock starts the flow that waits for the file-work slot and
// returns once the lane's worker has taken it, so what is queued next waits.
func eventDocumentBlock(t *testing.T, app *App) {
	t.Helper()
	FireFlowsForEvent(app, "on_insert", "blocker", map[string]any{"id": int64(1)})
	eventDocumentWaitFor(t, "the lane to start its first flow", func() bool {
		waiting, scheduled := eventDocumentLane(app)
		return waiting == 0 && scheduled
	})
}

// The backlog is bounded in entries and in bytes. Past a bound the run is not
// started: it is counted, logged and reported with the flow, the table and
// the row id, and no value of the row.
func TestDocumentEventBacklogIsBoundedInEntriesAndBytes(t *testing.T) {
	app, releaseFileWork := eventDocumentTestApp(t)
	realEntries, realBytes := flowDocEventBacklogEntries, flowDocEventBacklogBytes
	t.Cleanup(func() { flowDocEventBacklogEntries, flowDocEventBacklogBytes = realEntries, realBytes })
	flowDocEventBacklogEntries, flowDocEventBacklogBytes = 5, 64<<10
	logged := &syncBuffer{}
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	eventDocumentBlock(t, app)
	before := flowDocEventsNotStarted.Load()
	for n := 0; n < 5; n++ {
		FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(n + 1), "n": int64(n)})
	}
	if got := flowDocEventsNotStarted.Load() - before; got != 0 {
		t.Fatalf("%d runs were refused with room in the backlog:\n%s", got, logged.String())
	}
	started := time.Now()
	FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(77), "n": int64(5), "note": "a-value-of-the-row"})
	if took := time.Since(started); took > time.Second {
		t.Errorf("the write whose flow was refused took %s", took)
	}
	if got := flowDocEventsNotStarted.Load() - before; got != 1 {
		t.Errorf("%d runs counted as not started, want 1", got)
	}
	out := logged.String()
	if !strings.Contains(out, `FLOW ERROR [extract_on_insert] data-event flow "extract_on_insert" was not started for docs row "77": the backlog of event flows with a document step is full (5 runs`) {
		t.Errorf("the refused run was not logged with its flow, table and row id:\n%s", out)
	}
	if strings.Contains(out, "a-value-of-the-row") {
		t.Errorf("the refusal logged a value of the row")
	}
	releaseFileWork()
	eventDocumentWaitFor(t, "the five queued flows", func() bool { return eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits`) == 5 })
	eventDocumentIdle(t)
	if n := eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits WHERE row_id = 77`); n != 0 {
		t.Errorf("the refused run ran")
	}

	// Bytes: with one run waiting, a row that would take the backlog past its
	// byte bound is refused; the same row is taken into an empty backlog.
	again, ok := appMCPAcquireFileWork(context.Background(), app.Dir)
	if !ok {
		t.Fatal("the file-work slot is not free")
	}
	eventDocumentBlock(t, app)
	big := strings.Repeat("x", 80<<10)
	FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(90), "n": int64(90), "body": big})
	if waiting, _ := eventDocumentLane(app); waiting != 1 {
		t.Errorf("a row over the byte bound was not taken into an empty backlog (%d waiting)", waiting)
	}
	FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(91), "n": int64(91)})
	if got := flowDocEventsNotStarted.Load() - before; got != 2 {
		t.Errorf("%d runs counted as not started, want 2 (the backlog held %d bytes of rows already)", got, 80<<10)
	}
	again()
	eventDocumentWaitFor(t, "the queued flow", func() bool { return eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits WHERE row_id = 90`) == 1 })
	eventDocumentIdle(t)
}

// A queued run keeps the flow as it was loaded when its row was written: a
// reload before its turn neither drops it nor runs it half old and half new,
// and a row written after the reload runs the new flow. The lane's workers
// are not bound to the app's stop channel and end when the backlog is empty.
func TestDocumentEventBacklogSurvivesAReloadOnTheFlowsItWasQueuedWith(t *testing.T) {
	app, releaseFileWork := eventDocumentTestApp(t)
	eventDocumentBlock(t, app)
	for n := 0; n < 10; n++ {
		FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(n + 1), "n": int64(n)})
	}
	// What a hot reload does: publish the new flows, end the old stop
	// generation and start a new one.
	app.mu.Lock()
	app.Flows = eventDocumentTestFlows("second")
	close(app.Stop)
	app.Stop = make(chan struct{})
	app.mu.Unlock()
	FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(11), "n": int64(10)})
	releaseFileWork()
	eventDocumentWaitFor(t, "the queued flows", func() bool { return eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits`) == 11 })
	if n := eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits WHERE marker = 'first' AND n < 10`); n != 10 {
		t.Errorf("%d of the 10 runs queued before the reload ran the flow they were queued with", n)
	}
	if n := eventDocumentCount(t, app, `SELECT COUNT(*) FROM hits WHERE marker = 'second' AND n = 10`); n != 1 {
		t.Errorf("the row written after the reload did not run the reloaded flow")
	}
	eventDocumentIdle(t)
}

// Shutdown starts no further run: the run in progress ends, what is queued
// for the app is discarded as a restart discards it, and no worker is left.
func TestDocumentEventLaneEndsAtShutdown(t *testing.T) {
	app, releaseFileWork := eventDocumentTestApp(t)
	logged := &syncBuffer{}
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	eventDocumentBlock(t, app)
	for n := 0; n < 10; n++ {
		FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(n + 1), "n": int64(n)})
	}
	app.Shutdown()
	releaseFileWork()
	eventDocumentIdle(t)
	if !strings.Contains(logged.String(), "discarded 10 queued data-event flow run(s) with a document step at shutdown") {
		t.Errorf("the discarded backlog was not logged:\n%s", logged.String())
	}
	// A write after shutdown queues, finds the app closed and leaves nothing behind.
	FireFlowsForEvent(app, "on_insert", "docs", map[string]any{"id": int64(1), "n": int64(1)})
	eventDocumentIdle(t)
	if !strings.Contains(logged.String(), "discarded 1 queued data-event flow run(s)") {
		t.Errorf("a run queued after shutdown was not discarded:\n%s", logged.String())
	}
}
