//go:build !cli

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Parsing a flow file keeps far more memory live than the file is long, for
// as long as the parse runs: 29 to 80 times its size was measured
// (TestSharedParseWeightCoversMeasuredPeak), so one 4.3 MB file of small
// steps holds about 300 MB while it is checked. The hosted router does that
// work for every tenant (the write gate, the check after a write, the staged
// load of an archive deploy, and every tool that reads an app's flows from
// disk), and it has no hard memory limit. The flow parse cache bounds what is
// KEPT after a parse; this bounds what is live WHILE parses run, by letting
// only so many bytes of expected parse run at once.
//
// No file is refused for its size: a live app may have it. Work that does
// not fit waits its turn, and after sharedParseWait answers "busy, retry".
//
// # Weight
//
// An operation weighs sharedParseMultiplier (128) times the YAML it will
// parse: the content it was handed, plus every flow file of the app that the
// parse cache does not hold (those are parsed again by the load the check
// runs). 128 is one and a half times the worst ratio measured for YAML
// without aliases. A file that uses a YAML alias weighs a whole lane: an
// alias stands for any amount of parse in five bytes (173 to 203 times the
// file was measured for one small shape, and the decoder allows far more),
// so its size says nothing. A weight is capped at its lane, so the largest
// work runs alone, not never; that one operation is then bounded by the
// file's own parse, not by the lane.
//
// # Lanes
//
// Two lanes with their own room, so a small push never waits behind a large
// one:
//
//   - small: a weight of at most sharedParseSmallMax (62 KB of YAML to
//     parse, which is nearly every push). 64 MiB: at least 8 at once, and
//     128 pushes of a 4 KB file.
//   - large: everything else. 256 MiB: files up to 2 MB share it by weight,
//     larger work runs alone.
//
// Within a lane room goes to the app directory that holds the least of it,
// and among equals to the one that has waited longest (parseLane.grant). A
// burst from one app (an agent pushing several large flow files at once)
// therefore queues behind itself: another app's push waits for one of the
// burst's operations to finish, not for all of them. The waiter chosen is
// never passed over by a smaller one, so large work is not starved.
//
// # The wait
//
// Work waits up to sharedParseWait (45 s) for room. A large check takes 1 to
// 5 s depending on the host, and two of the usual large size run at once, so
// about eighteen can be queued ahead of a push before it is refused; at 15 s
// six were enough, which one app's own burst reaches. 45 s plus the check
// stays well inside what callers allow (the CLI's tool calls give up at
// 120 s, the edge at 100 s). The answer after that says how long to wait
// (sharedParseBusy): the lane's recent time per operation times the work
// ahead, and an archive deploy sends it as Retry-After, which the CLI obeys.
//
// So at most 320 MiB of weight runs at once, which is at most about 215 MB of
// live heap for the shapes measured.
//
// # Who takes room
//
// An operation takes its room once, before it does anything, and holds it
// until it answers (acquireSharedParse): write_file and edit_file (from
// before the write gate until after the check that follows the write), the
// check tool, the archive deploy's staged load, describe_flows. While it
// holds room its app directory is admitted, and the flow loader parses that
// directory's files without asking again.
//
// Any other reader of an app's flows from disk reaches the loader without an
// admission; the loader then takes room for the whole load itself
// (sharedParseForLoad), and a load that finds none in time fails with
// errSharedParseBusy.
//
// The gate is on only in the process every tenant shares (the hosted router,
// sharedParseLimited). An app's own process, and single-process `benmore
// host`, parse their own files under their own memory limits; a reload that
// answered "busy" there would leave a pushed change unapplied.
const (
	sharedParseMultiplier int64 = 128
	sharedParseSmallMax   int64 = 8 << 20
	sharedParseSmallLane  int64 = 64 << 20
	sharedParseLargeLane  int64 = 256 << 20
)

// sharedParseWait is how long work waits for room before it answers busy (a
// variable so tests can set it).
var sharedParseWait = 45 * time.Second

// sharedParseLimited turns the gate on. The router sets it at start.
var sharedParseLimited atomic.Bool

// errSharedParseBusy is what errors.Is matches when no room came free in
// time. The error returned is a *sharedParseBusy, which says how long to
// wait.
var errSharedParseBusy = errors.New("the platform is busy checking other large flow files")

// sharedParseBusy is the refusal of work that found no room in time.
type sharedParseBusy struct {
	ahead      int           // operations running or queued in the lane
	retryAfter time.Duration // when room is likely
}

func (e *sharedParseBusy) Error() string {
	return fmt.Sprintf("%s (%d ahead of this one); retry in about %d seconds", errSharedParseBusy.Error(), e.ahead, int(e.retryAfter/time.Second))
}

func (e *sharedParseBusy) Is(target error) bool { return target == errSharedParseBusy }

// sharedParseRetryAfter is the whole seconds a busy answer asks its caller
// to wait (10 for an error that says nothing).
func sharedParseRetryAfter(err error) string {
	var busy *sharedParseBusy
	if errors.As(err, &busy) {
		return strconv.Itoa(int(busy.retryAfter / time.Second))
	}
	return "10"
}

var sharedParse = struct {
	small, large parseLane
	mu           sync.Mutex
	admitted     map[string]int // app directories whose operation holds room
}{
	small:    parseLane{room: sharedParseSmallLane},
	large:    parseLane{room: sharedParseLargeLane},
	admitted: map[string]int{},
}

// acquireSharedParse takes room for an operation on the app at dir that
// parses content (nil when it was handed none) written at path, and admits
// dir for as long as the room is held. The returned func gives both back.
func acquireSharedParse(dir, path string, content []byte) (release func(), err error) {
	if !sharedParseLimited.Load() {
		return func() {}, nil
	}
	var weight int64
	if content != nil && isYAMLPath(path) {
		weight = flowParseWeight(content)
	}
	if dir != "" {
		weight = sharedParseAdd(weight, uncachedFlowWeight(flowFilePathsOnDisk(dir), func(name string) []byte {
			data, _ := readOptionalConfig(dir, name)
			return data
		}))
	}
	dir = filepath.Clean(dir)
	give, err := sharedParseTake(weight, dir)
	if err != nil {
		return nil, err
	}
	sharedParse.mu.Lock()
	sharedParse.admitted[dir]++
	sharedParse.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			sharedParse.mu.Lock()
			if sharedParse.admitted[dir]--; sharedParse.admitted[dir] <= 0 {
				delete(sharedParse.admitted, dir)
			}
			sharedParse.mu.Unlock()
			give()
		})
	}, nil
}

// sharedParseForLoad takes room for one load of dir's flow files by a caller
// that holds none: nothing when dir is admitted, else the weight of the
// files the parse cache does not hold.
func sharedParseForLoad(dir string, paths []string, read func(path string) []byte) (release func(), err error) {
	if !sharedParseLimited.Load() {
		return func() {}, nil
	}
	sharedParse.mu.Lock()
	admitted := sharedParse.admitted[filepath.Clean(dir)] > 0
	sharedParse.mu.Unlock()
	if admitted {
		return func() {}, nil
	}
	return sharedParseTake(uncachedFlowWeight(paths, read), filepath.Clean(dir))
}

// sharedParseTake takes weight bytes of room for owner (an app directory) in
// the lane the weight belongs to, waiting up to sharedParseWait.
func sharedParseTake(weight int64, owner string) (release func(), err error) {
	if weight <= 0 {
		return func() {}, nil
	}
	lane := &sharedParse.large
	if weight <= sharedParseSmallMax {
		lane = &sharedParse.small
	}
	if weight > lane.room {
		weight = lane.room
	}
	held, busy := lane.acquire(weight, owner, sharedParseWait)
	if busy != nil {
		return nil, busy
	}
	return func() { lane.release(held) }, nil
}

func sharedParseAdd(a, b int64) int64 {
	if a+b > sharedParseLargeLane {
		return sharedParseLargeLane
	}
	return a + b
}

// uncachedFlowWeight is the weight of the files among paths whose parse the
// cache does not hold. It reads and hashes each file, as the load that
// follows does.
func uncachedFlowWeight(paths []string, read func(path string) []byte) int64 {
	var weight int64
	for _, path := range paths {
		data := read(path)
		if len(data) == 0 || flowParseCacheHolds(flowParseCacheKey(path, data)) {
			continue
		}
		if weight = sharedParseAdd(weight, flowParseWeight(data)); weight >= sharedParseLargeLane {
			break
		}
	}
	return weight
}

// flowFilePathsOnDisk lists dir's flow files as the loader names them.
func flowFilePathsOnDisk(dir string) []string {
	paths := []string{"flows.yaml"}
	entries, _ := os.ReadDir(filepath.Join(dir, "flows"))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
			paths = append(paths, filepath.Join("flows", entry.Name()))
		}
	}
	return paths
}

// parseLane is a weighted semaphore with a bounded wait. Room goes to the
// owner that holds the least of it, the longest waiting first among equals.
type parseLane struct {
	mu      sync.Mutex
	room    int64
	used    int64
	holders int
	held    map[string]int64 // room in use per owner
	waiters []*parseWaiter   // in arrival order
	// The recent time one operation held room (a moving average), for the
	// busy answer's estimate.
	holdTime time.Duration
	// What the lane has seen (tests).
	waited, refused, peak int64
}

type parseWaiter struct {
	n     int64
	owner string
	since time.Time // when the room was taken
	ready chan struct{}
}

// acquire takes n bytes of room for owner, waiting up to wait. It returns
// what release is to be given, or the refusal.
func (l *parseLane) acquire(n int64, owner string, wait time.Duration) (*parseWaiter, *sharedParseBusy) {
	w := &parseWaiter{n: n, owner: owner, ready: make(chan struct{})}
	l.mu.Lock()
	l.waiters = append(l.waiters, w)
	l.grant()
	select {
	case <-w.ready:
		l.mu.Unlock()
		return w, nil
	default:
	}
	l.waited++
	l.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-w.ready:
		return w, nil
	case <-timer.C:
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-w.ready: // granted as the timer fired
		return w, nil
	default:
	}
	for i, other := range l.waiters {
		if other == w {
			l.waiters = append(l.waiters[:i], l.waiters[i+1:]...)
			break
		}
	}
	l.refused++
	busy := &sharedParseBusy{ahead: l.holders + len(l.waiters), retryAfter: l.retryAfter()}
	l.grant() // the one that gave up may have been holding back those behind it
	return nil, busy
}

func (l *parseLane) release(w *parseWaiter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used -= w.n
	l.holders--
	if l.held[w.owner] -= w.n; l.held[w.owner] <= 0 {
		delete(l.held, w.owner)
	}
	if took := time.Since(w.since); l.holdTime == 0 {
		l.holdTime = took
	} else {
		l.holdTime += (took - l.holdTime) / 4
	}
	l.grant()
}

// retryAfter estimates when the lane has room for one more operation: the
// recent time per operation times the lane-fuls of work running and queued,
// in whole seconds, at least 5 and at most 120. Called with the lock held.
func (l *parseLane) retryAfter() time.Duration {
	per := l.holdTime
	if per <= 0 {
		per = 5 * time.Second
	}
	ahead := l.used
	for _, w := range l.waiters {
		ahead += w.n
	}
	rounds := (ahead + l.room - 1) / l.room
	estimate := (time.Duration(rounds)*per + time.Second - 1).Truncate(time.Second)
	if estimate < 5*time.Second {
		return 5 * time.Second
	}
	if estimate > 2*time.Minute {
		return 2 * time.Minute
	}
	return estimate
}

// grant gives room to waiters while the next one fits. The next one is the
// first waiter of the owner that holds the least room in the lane, the one
// that arrived first among owners holding the same. It stops when that
// waiter does not fit, so a large one is never passed by smaller ones for
// ever. Called with the lock held.
func (l *parseLane) grant() {
	for len(l.waiters) > 0 {
		next := 0
		for i, w := range l.waiters[1:] {
			if l.held[w.owner] < l.held[l.waiters[next].owner] {
				next = i + 1
			}
		}
		w := l.waiters[next]
		if l.used+w.n > l.room {
			return
		}
		l.waiters = append(l.waiters[:next], l.waiters[next+1:]...)
		l.used += w.n
		l.holders++
		if l.held == nil {
			l.held = map[string]int64{}
		}
		l.held[w.owner] += w.n
		if l.used > l.peak {
			l.peak = l.used
		}
		w.since = time.Now()
		close(w.ready)
	}
}

// flowParseWeight is the room one parse of a YAML file's bytes is given.
func flowParseWeight(data []byte) int64 {
	if len(data) == 0 {
		return 0
	}
	if yamlUsesAlias(data) {
		return sharedParseLargeLane
	}
	return sharedParseAdd(0, int64(len(data))*sharedParseMultiplier)
}

// yamlUsesAlias reports whether data may hold a YAML alias: a `*name` token
// whose name is also anchored with `&name`. It reads the bytes, not the
// document, so text inside a string that looks like both counts too (the
// file then weighs more than it needs, never less). Names are compared by
// their leading letters, digits, `_` and `-`, which is where every YAML
// decoder agrees a name runs at least. `SELECT *`, `COUNT(*)`, `a & b`,
// `a && b`, `?a=1&b=2` and `&amp;` alone are not aliases.
func yamlUsesAlias(data []byte) bool {
	// key is the name of the anchor or alias whose `&` or `*` is at i, and
	// whether there is one (a token of its own, not empty).
	key := func(i int) (string, bool) {
		if i > 0 && !yamlTokenStart(data[i-1]) {
			return "", false
		}
		j := i + 1
		for j < len(data) && !yamlTokenEnd(data[j]) {
			j++
		}
		if j == i+1 {
			return "", false
		}
		k := i + 1
		for k < j && (data[k] == '_' || data[k] == '-' || data[k] >= '0' && data[k] <= '9' || data[k] >= 'a' && data[k] <= 'z' || data[k] >= 'A' && data[k] <= 'Z') {
			k++
		}
		return string(data[i+1 : k]), k > i+1
	}
	var anchors map[string]bool
	for i := 0; i < len(data); i++ {
		if data[i] != '&' {
			continue
		}
		if name, ok := key(i); ok {
			if anchors == nil {
				anchors = map[string]bool{}
			}
			anchors[name] = true
		}
	}
	if anchors == nil {
		return false
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '*' {
			continue
		}
		if name, ok := key(i); ok && anchors[name] {
			return true
		}
	}
	return false
}

// yamlTokenStart: what may come right before an anchor or alias.
func yamlTokenStart(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '[', '{', ',', ':', '-', '?':
		return true
	}
	return false
}

// yamlTokenEnd: what ends an anchor or alias name.
func yamlTokenEnd(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '[', ']', '{', '}', ',':
		return true
	}
	return false
}

// isYAMLPath reports whether a pushed path is decoded as YAML by the write
// gate.
func isYAMLPath(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}
