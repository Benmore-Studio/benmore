//go:build !cli

package main

// The lane of data-event flows that hold a document step.
//
// A data-event flow normally starts on a goroutine of its own, one of
// flowsEventFanoutLimit in the process, or on the goroutine of the request
// that wrote the row when all of those are busy (FireFlowsForEvent). A flow
// with a document step (flowHoldsFileWorkStep) fits neither: its step waits
// up to ten minutes for the app's file-work slot and then works for minutes
// more, so on the writer it made a create or update wait that long, and in
// the shared runs a burst of uploads filled all of them for twenty minutes
// and pushed every other event flow onto the writers.
//
// Such a flow is queued here instead. The write only appends to its app's
// backlog and returns: it never runs the flow and never waits.
//
//   - One flow of an app runs at a time, in the order the rows were written,
//     so the events of one row are never run out of order or side by side.
//     More than one per app would gain nothing: the app's file-work slot
//     admits one document step at a time.
//   - Across the apps of one process at most flowDocEventWorkers run at once,
//     the process-wide limit on file work (appMCPFileWorkProcessLimit): a
//     flow started past it would hold its source and only wait for a process
//     slot. Apps take turns, one flow each, so a busy app cannot hold every
//     worker. In a hosted unit, which serves one app, that is one worker.
//   - The backlog is in memory and bounded per app in entries and in bytes
//     (each entry keeps the written row), and in bytes across the process.
//     Past a bound the run is not started: flowEventNotStarted logs and
//     reports it with the flow, the table and the row id, and counts it.
//
// A queued run keeps the flow as it was loaded when its row was written, so
// it runs one whole generation of the flow whatever reloads happen before
// its turn; a reload neither drops nor rewrites the backlog. Nothing here is
// tied to the app's stop channel: workers are started when there is work and
// end when there is none. Each run is a tracked job runner of its app
// (startJobRunner), so shutdown waits for the run in progress as it does for
// a job and starts no further one; the rest of that app's backlog is
// discarded then, as a restart discards it. The backlog is not durable: a
// flow that must survive a restart enqueues an async flow, whose job is.

import (
	"log"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
)

// flowDocEventEntryOverhead is what a queued run is counted as beside its
// row's values: the row map's own storage and the queue entry.
const flowDocEventEntryOverhead = 1 << 10

// The bounds of the backlog. A row written through the API is usually a few
// hundred bytes to a few KiB, and every entry counts as at least 1 KiB, so
// 1024 entries are between 1 MiB and the byte bound; the byte bound keeps
// rows with long text columns from pinning more than 8 MiB an app, and the
// process bound keeps a host with many apps under 64 MiB in all. A deeper
// backlog would not be worked off either: at one document step at a time,
// 1024 extractions of ten seconds are three hours of work, and a restart
// discards what is queued. Variables so tests can lower them.
var (
	flowDocEventBacklogEntries = 1024
	flowDocEventBacklogBytes   = 8 << 20
	flowDocEventProcessBytes   = 64 << 20
	// flowDocEventWorkers is how many of these flows run at once in the process.
	flowDocEventWorkers = appMCPFileWorkProcessLimit()
)

// flowDocEventsNotStarted counts the runs refused because a backlog was full,
// since the process started.
var flowDocEventsNotStarted atomic.Int64

type flowDocEvent struct {
	flow  Flow
	table string
	row   map[string]any
	size  int
}

// flowDocEventLane is one app's backlog. scheduled is set while the lane is
// in flowDocEvents.ready or a worker is running one of its flows, so one
// worker at most serves it.
type flowDocEventLane struct {
	app       *App
	queue     []flowDocEvent
	bytes     int
	scheduled bool
}

var flowDocEvents = struct {
	mu      sync.Mutex
	lanes   map[*App]*flowDocEventLane
	ready   []*flowDocEventLane // lanes with a backlog and no worker, in turn order
	workers int
	bytes   int
}{lanes: map[*App]*flowDocEventLane{}}

// enqueueFlowDocEvent queues one run of f for row, or reports that the
// backlog is full. It never blocks on anything but its own short lock.
func enqueueFlowDocEvent(app *App, f Flow, table string, row map[string]any) {
	size := flowDocEventEntryOverhead + flowDocEventValueBytes(reflect.ValueOf(row), 0)
	q := &flowDocEvents
	q.mu.Lock()
	lane := q.lanes[app]
	if lane == nil {
		lane = &flowDocEventLane{app: app}
		q.lanes[app] = lane
	}
	waiting := len(lane.queue)
	// An entry is always taken into an empty backlog, whatever its size: the
	// bounds are on what waits, and one row is already in memory.
	full := waiting >= flowDocEventBacklogEntries ||
		(waiting > 0 && lane.bytes+size > flowDocEventBacklogBytes) ||
		(q.bytes > 0 && q.bytes+size > flowDocEventProcessBytes)
	if full {
		waitingBytes := lane.bytes
		if waiting == 0 && !lane.scheduled {
			delete(q.lanes, app)
		}
		q.mu.Unlock()
		flowEventNotStarted(app, f, table, row, waiting, waitingBytes)
		return
	}
	lane.queue = append(lane.queue, flowDocEvent{flow: f, table: table, row: row, size: size})
	lane.bytes += size
	q.bytes += size
	if !lane.scheduled {
		lane.scheduled = true
		q.ready = append(q.ready, lane)
		if q.workers < flowDocEventWorkers {
			q.workers++
			safeGo("flows.event.documents", flowDocEventWorker)
		}
	}
	q.mu.Unlock()
}

// flowDocEventWorker runs queued flows, one per lane in turn, until no lane
// has a backlog.
func flowDocEventWorker() {
	q := &flowDocEvents
	for {
		q.mu.Lock()
		if len(q.ready) == 0 {
			q.workers--
			q.mu.Unlock()
			return
		}
		lane := q.ready[0]
		q.ready[0] = nil
		q.ready = q.ready[1:]
		if len(q.ready) == 0 {
			q.ready = nil
		}
		ev := lane.queue[0]
		lane.queue[0] = flowDocEvent{}
		lane.queue = lane.queue[1:]
		if len(lane.queue) == 0 {
			lane.queue = nil
		}
		lane.bytes -= ev.size
		q.bytes -= ev.size
		q.mu.Unlock()

		ran := runFlowDocEvent(lane.app, ev)

		q.mu.Lock()
		if !ran {
			// The app is shutting down: its database is closing, and what is
			// queued for it (the run just taken included) is discarded as a
			// restart would discard it.
			log.Printf("flows [%s]: discarded %d queued data-event flow run(s) with a document step at shutdown", filepath.Base(lane.app.Dir), 1+len(lane.queue))
			q.bytes -= lane.bytes
			lane.queue, lane.bytes = nil, 0
		}
		if len(lane.queue) > 0 {
			q.ready = append(q.ready, lane)
		} else {
			lane.scheduled = false
			if q.lanes[lane.app] == lane {
				delete(q.lanes, lane.app)
			}
		}
		q.mu.Unlock()
	}
}

// runFlowDocEvent runs one queued flow as a tracked job runner of its app and
// waits for it. It reports false when the app is shutting down and the run
// was not started.
func runFlowDocEvent(app *App, ev flowDocEvent) (ran bool) {
	done := app.startJobRunner("flows.event.document:"+ev.flow.Name, func(<-chan struct{}) {
		ran = true
		runFlowEvent(app, ev.flow, ev.row)
	})
	<-done
	return ran
}

// flowDocEventValueBytes estimates what a row value keeps in memory: the
// bytes of its text and binary values, 16 for anything else, containers
// followed to a small depth.
func flowDocEventValueBytes(v reflect.Value, depth int) int {
	if !v.IsValid() || depth > 6 {
		return 16
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return 16
		}
		return flowDocEventValueBytes(v.Elem(), depth+1)
	case reflect.String:
		return 16 + v.Len()
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return 24 + v.Len()
		}
		n := 24
		for i := 0; i < v.Len(); i++ {
			n += flowDocEventValueBytes(v.Index(i), depth+1)
		}
		return n
	case reflect.Map:
		n := 48
		iter := v.MapRange()
		for iter.Next() {
			n += flowDocEventValueBytes(iter.Key(), depth+1) + flowDocEventValueBytes(iter.Value(), depth+1)
		}
		return n
	}
	return 16
}
