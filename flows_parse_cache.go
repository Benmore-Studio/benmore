//go:build !cli

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Parsed flow files are kept by their path and bytes, so a reload re-parses
// only the files that changed.
//
// Issue #1192: on an app with 554 flows (the largest 4 MB), changing one flow
// file re-parsed all of them, 4.8 s and 5.4 GB allocated per reload; flow YAML
// parsing was 3.3 GB of a full boot's 4.8 GB. The retained result is small
// (57 MB for the whole app), so the cost is the parse, not the flows.
//
// What is kept is exactly what parsing a GHA flow file produces from its path
// and bytes and nothing else (parseGHAFlowFileWarn reads no other file, no
// configuration and no clock): the flows, and the warnings it logged, which a
// hit logs again so a deployed file's warnings appear at every load as
// before. A file that does not parse is not kept and is parsed again, so its
// error is the parser's own every time and a bad flow is still refused when
// it is pushed. Two kinds of file are never kept: command flow files, whose
// compiler also reads schema.prisma, and the legacy root flows.yaml, whose
// reading depends on the loader's allowLegacy. What the loader adds from other
// files (the role-gate warnings, which read app.yaml, schema.prisma and
// workflows.yaml) is computed at every load from the flows, as before.
//
// Loaded flows are read-only once loaded (a reload replaces app.Flows as a
// whole), so a hit shares its flows' steps with the previous generation.
//
// # What is held, and for whom
//
// A parse is found by its path and bytes alone, whichever app parsed it. It
// stays in the cache while an app directory holds it, and a directory holds
// at most one parse per flow file: that of the bytes its latest load read
// for that path.
//
//   - A load that reads other bytes for a path lets the previous parse go,
//     whether or not the new bytes parse.
//   - A load lets go of every path that is no longer among the directory's
//     flow files (a deleted or renamed file), whether or not it then succeeds.
//
// So a directory never holds more than one parse of each flow file it has,
// which is what the app holds anyway once it serves them. Before this, every
// edit of a file left its previous parse live until 4096 entries existed in
// the process: 22 to 98 MB per edit of one large file, in the app's process
// and again in the process that checks source after a write, which for hosted
// apps is the router every tenant shares.
//
// Three limits bound it, in estimated heap bytes (flowParseEntryCost):
//
//   - entryBytes: a parse larger than this is not kept. Its file is parsed
//     at every load, as every file was before the cache.
//   - appBytes: what one directory holds. Past it, the files read later in
//     the load are parsed at every load. The same files are held each time
//     (a directory's flow files are read in name order), so a large app
//     keeps a stable part of its saving instead of none.
//   - totalBytes: what the process holds. Reaching it takes several
//     directories near their own limit. Room is then made from the directory
//     whose last load is oldest, never from the one loading.
//
// One directory therefore cannot take another's share: whatever it loads, it
// holds at most appBytes, and it loses its own parses only to its own loads
// or when the process limit is reached by other directories, oldest load
// first. Losing a parse costs its app one parse of that file at its next
// load, the cost before the cache, and nothing else: a kept parse is only a
// saved parse.
//
// A share is a directory's, not an account's: an app's dev and prod
// instances are two directories, and so is the staging directory of an
// archive deploy while it is validated. A directory that has been removed
// holds nothing for long: what it held goes first when room is needed, and
// in any case within flowParseSweepEvery loads, so staging directories do
// not add up to more than their owner's share.
//
// The entry counts are a backstop for files that parse to almost nothing
// (each still costs flowParseEntryOverhead); they are divided the same way.
type flowParseCacheLimits struct {
	entryBytes   int64
	appBytes     int64
	totalBytes   int64
	appEntries   int
	totalEntries int
}

// flowParseLimits are the limits in force (a variable so tests can lower
// them).
//
// The sizes follow the app the cache was written for (18 MB of flow YAML,
// 57 MB of parse, its largest file 4 MB): appBytes holds it twice over, and
// entryBytes holds its largest file at up to 16 times its size. totalBytes is
// three directories at their limit. The process limits they sit under:
//
//   - the router (GOMEMLIMIT 2750 MiB, MemoryHigh 3 GiB, no MemoryMax): at
//     most 384 MiB, 14% of its Go limit, however many apps push.
//   - an app process (prod GOMEMLIMIT 358 MiB, MemoryHigh 512M, MemoryMax
//     768M; dev 340 MiB, 384M, 512M) loads one directory, so at most 128 MiB.
//     What it holds is one parse per flow file on disk, which a load that
//     succeeds makes the served flows; while loads fail it is held beside
//     the flows still served, the same two generations every successful
//     reload holds while it runs.
var flowParseLimits = flowParseCacheLimits{
	entryBytes:   64 << 20,
	appBytes:     128 << 20,
	totalBytes:   384 << 20,
	appEntries:   4096,
	totalEntries: 16384,
}

// flowParseEntryOverhead is what an entry costs beyond its flows: the entry,
// its slot in the cache, and its path and key in the directory that holds it.
const flowParseEntryOverhead = 512

type flowParseKey [sha256.Size]byte

type flowParseEntry struct {
	command  bool // a command flow file: route to the command compiler
	flows    []Flow
	warnings []string

	// Set before the entry is offered to the cache, then read-only.
	cost int64
	// Directories holding the entry (under the cache lock).
	holders int
}

// flowParseEntryCost estimates the heap an entry keeps alive.
func flowParseEntryCost(e *flowParseEntry) int64 {
	cost := int64(flowParseEntryOverhead)
	if len(e.flows) > 0 {
		cost += estimateHeapBytes(e.flows)
	}
	if len(e.warnings) > 0 {
		cost += estimateHeapBytes(e.warnings)
	}
	return cost
}

// flowParseApp is what one app directory holds.
type flowParseApp struct {
	held    map[string]flowParseKey // flow path -> the parse of its latest bytes
	bytes   int64
	lastUse uint64
}

var flowParseCache = struct {
	sync.Mutex
	entries map[flowParseKey]*flowParseEntry
	apps    map[string]*flowParseApp
	bytes   int64
	clock   uint64 // loads started
	swept   uint64 // the clock at the last flowParseSweepGone
}{entries: map[flowParseKey]*flowParseEntry{}, apps: map[string]*flowParseApp{}}

// flowParseSweepEvery is how many loads may start before the directories
// holding parses are checked for having been removed.
const flowParseSweepEvery = 256

func flowParseCacheKey(path string, data []byte) flowParseKey {
	h := sha256.New()
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write(data)
	var k flowParseKey
	copy(k[:], h.Sum(nil))
	return k
}

// flowParseLoad is one load of an app directory's flow files.
type flowParseLoad struct{ dir string }

// flowParseCacheBegin starts a load of the app at dir whose flow files are
// paths, and lets go of what the directory held for any other path.
func flowParseCacheBegin(dir string, paths []string) flowParseLoad {
	dir = filepath.Clean(dir)
	c := &flowParseCache
	c.Lock()
	defer c.Unlock()
	c.clock++
	if c.clock-c.swept >= flowParseSweepEvery {
		flowParseSweepGone()
	}
	if app := c.apps[dir]; app != nil {
		app.lastUse = c.clock
		listed := make(map[string]bool, len(paths))
		for _, p := range paths {
			listed[p] = true
		}
		for path := range app.held {
			if !listed[path] {
				flowParseRelease(dir, app, path)
			}
		}
	}
	return flowParseLoad{dir: dir}
}

// get returns the parse kept for a file's path and bytes, and makes it the
// one the directory holds for path.
func (l flowParseLoad) get(path string, k flowParseKey) (*flowParseEntry, bool) {
	c := &flowParseCache
	c.Lock()
	defer c.Unlock()
	e, ok := c.entries[k]
	if ok {
		flowParseHold(l.dir, path, k, e)
	} else if app := c.apps[l.dir]; app != nil {
		// Other bytes than the ones held: those are no longer the file's,
		// whether or not the new ones parse.
		flowParseRelease(l.dir, app, path)
	}
	return e, ok
}

// flowParseCacheHolds reports whether a parse is kept for the key, without
// making any directory hold it.
func flowParseCacheHolds(k flowParseKey) bool {
	c := &flowParseCache
	c.Lock()
	defer c.Unlock()
	_, ok := c.entries[k]
	return ok
}

// absent lets go of what the directory held for a path that has no file now.
func (l flowParseLoad) absent(path string) {
	c := &flowParseCache
	c.Lock()
	defer c.Unlock()
	if app := c.apps[l.dir]; app != nil {
		flowParseRelease(l.dir, app, path)
	}
}

// put offers a new parse of path to the cache.
func (l flowParseLoad) put(path string, k flowParseKey, e *flowParseEntry) {
	e.cost = flowParseEntryCost(e) // outside the lock: it walks the parse
	c := &flowParseCache
	c.Lock()
	defer c.Unlock()
	if kept, ok := c.entries[k]; ok {
		e = kept // a load running beside this one parsed the same bytes
	}
	flowParseHold(l.dir, path, k, e)
}

// flowParseHold makes e the parse dir holds for path, if the limits allow.
// Whatever dir held for path before is let go either way: those bytes are no
// longer the file's.
func flowParseHold(dir, path string, k flowParseKey, e *flowParseEntry) {
	c := &flowParseCache
	app := c.apps[dir]
	if app != nil {
		if held, ok := app.held[path]; ok {
			if held == k {
				return
			}
			flowParseRelease(dir, app, path)
			app = c.apps[dir] // released with its last path
		}
	}
	limits := flowParseLimits
	if e.cost > limits.entryBytes {
		return
	}
	var appBytes int64
	var appEntries int
	if app != nil {
		appBytes, appEntries = app.bytes, len(app.held)
	}
	if appBytes+e.cost > limits.appBytes || appEntries >= limits.appEntries {
		return
	}
	if _, kept := c.entries[k]; !kept {
		if !flowParseMakeRoom(dir, e.cost) {
			return
		}
		c.entries[k] = e
		c.bytes += e.cost
	}
	if app == nil {
		app = &flowParseApp{held: map[string]flowParseKey{}, lastUse: c.clock}
		c.apps[dir] = app
	}
	e.holders++
	app.held[path] = k
	app.bytes += e.cost
}

// flowParseRelease lets go of what dir holds for path. A parse no directory
// holds leaves the cache.
func flowParseRelease(dir string, app *flowParseApp, path string) {
	c := &flowParseCache
	k, ok := app.held[path]
	if !ok {
		return
	}
	delete(app.held, path)
	if e := c.entries[k]; e != nil {
		app.bytes -= e.cost
		e.holders--
		if e.holders <= 0 {
			delete(c.entries, k)
			c.bytes -= e.cost
		}
	}
	if len(app.held) == 0 {
		delete(c.apps, dir)
	}
}

// flowParseMakeRoom makes room for cost more bytes and one more entry under
// the process limits, taking it from the directories loaded longest ago and
// never from dir. It reports whether there is room.
func flowParseMakeRoom(dir string, cost int64) bool {
	c := &flowParseCache
	limits := flowParseLimits
	full := func() bool {
		return c.bytes+cost > limits.totalBytes || len(c.entries) >= limits.totalEntries
	}
	if full() && c.swept != c.clock {
		// What a removed directory held is of no use to anyone.
		flowParseSweepGone()
	}
	for full() {
		var oldest string
		var victim *flowParseApp
		for name, app := range c.apps {
			if name != dir && (victim == nil || app.lastUse < victim.lastUse) {
				oldest, victim = name, app
			}
		}
		if victim == nil {
			return false
		}
		for path := range victim.held {
			flowParseRelease(oldest, victim, path)
			if !full() {
				break
			}
		}
	}
	return true
}

// flowParseSweepGone lets go of what removed directories hold (a staging
// directory after its deploy, a deleted app). One Lstat per holding
// directory, under the cache lock.
func flowParseSweepGone() {
	c := &flowParseCache
	c.swept = c.clock
	for dir, app := range c.apps {
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			for path := range app.held {
				flowParseRelease(dir, app, path)
			}
		}
	}
}

// flowParseCacheReset empties the cache (tests).
func flowParseCacheReset() {
	c := &flowParseCache
	c.Lock()
	defer c.Unlock()
	c.entries = map[flowParseKey]*flowParseEntry{}
	c.apps = map[string]*flowParseApp{}
	c.bytes = 0
	c.swept = c.clock
}

// replay logs a kept entry's warnings through warn, as the parse did.
func (e *flowParseEntry) replay(warn flowLoadWarn) {
	for _, w := range e.warnings {
		warn.printf("%s", w)
	}
}

// parseGHAFlowFileKept parses a GHA flow file, recording the warnings it logs
// so a later hit can log them again.
func parseGHAFlowFileKept(path string, data []byte, warn flowLoadWarn) ([]Flow, []string, error) {
	var warnings []string
	record := flowLoadWarn(func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	flows, err := parseGHAFlowFileWarn(path, data, record)
	for _, w := range warnings {
		warn.printf("%s", w)
	}
	return flows, warnings, err
}
