package main

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

// A sourceMemo keeps what a check worked out from a file's bytes, so the same
// bytes are not worked through again.
//
// The router runs the source check after every write (RunSourceCheck). On an
// app with 455 flow files (18 MB of YAML) one pushed flow file cost about 4 s
// of CPU there, and a pushed schema.prisma or app.yaml about 12 s, because
// every check decoded every flow file several times and scanned every file
// for credentials again, although one file had changed. A release that pushes
// its files one at a time repeated that for each file, in the process every
// tenant shares.
//
// Only a result that is a function of the bytes handed to the memo (and of
// the strings named in its key) may be kept: no other file, no environment,
// no clock. A result is kept whatever it is (a refusal as well as a pass), so
// a hit answers exactly what working it out again would. Values are shared
// between callers and must not be changed; a memo of a slice or a map hands
// out copies (see its use).
//
// # What is held
//
// Entries are keyed by content, so every edit adds one. A memo is bounded by
// the number of entries and by the heap its values keep alive
// (estimateHeapBytes plus sourceMemoEntryOverhead each): a file's advisory
// warnings were measured at six times the file (6.8 MB of text for one 1.1 MB
// flow file), so a count alone bounded nothing.
//
//   - A value over a sixteenth of the byte budget is not kept; it is worked
//     out at every call, as it was before the memo.
//   - Entries live in two generations. A new entry joins the young one; when
//     the young one holds half the entries or half the bytes allowed, it
//     becomes the old one and the previous old one is dropped. An old entry
//     that is asked for moves to the young generation.
//
// So the memo never holds more than max entries or maxBytes, and an entry in
// use survives: it is dropped only when it was not asked for while half the
// budget of other entries was added, twice over. Filling the memo with new
// content (every tenant's pushes land in the router's memos) therefore costs
// the others at most one pass over the files they did not check meanwhile,
// where starting over at the limit cost every one of them a full pass.
type sourceMemo[V any] struct {
	mu       sync.Mutex
	max      int
	maxBytes int64
	young    map[[sha256.Size]byte]sourceMemoEntry[V]
	old      map[[sha256.Size]byte]sourceMemoEntry[V]
	// Bytes held by each generation.
	youngBytes, oldBytes int64
}

type sourceMemoEntry[V any] struct {
	value V
	bytes int64
}

// sourceMemoEntryOverhead is what an entry costs beyond its value: its key,
// its size and its slot in the map.
const sourceMemoEntryOverhead = 128

// newSourceMemo returns a memo of at most max entries whose values keep at
// most maxBytes of heap alive.
func newSourceMemo[V any](max int, maxBytes int64) *sourceMemo[V] {
	return &sourceMemo[V]{max: max, maxBytes: maxBytes, young: map[[sha256.Size]byte]sourceMemoEntry[V]{}}
}

// sourceMemoKey hashes the parts with their lengths, so two different lists
// of parts never share a key.
func sourceMemoKey(parts ...string) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	for _, p := range parts {
		binary.LittleEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	var k [sha256.Size]byte
	h.Sum(k[:0])
	return k
}

// get returns the value kept for parts, working it out with compute on a
// miss. compute runs outside the lock: two callers that miss the same key at
// once both work it out, and either result is the one kept.
func (m *sourceMemo[V]) get(compute func() V, parts ...string) V {
	k := sourceMemoKey(parts...)
	m.mu.Lock()
	if e, ok := m.young[k]; ok {
		m.mu.Unlock()
		return e.value
	}
	if e, ok := m.old[k]; ok {
		// In use: it moves to the young generation.
		delete(m.old, k)
		m.oldBytes -= e.bytes
		m.keep(k, e)
		m.mu.Unlock()
		return e.value
	}
	m.mu.Unlock()
	v := compute()
	e := sourceMemoEntry[V]{value: v, bytes: sourceMemoEntryOverhead + estimateHeapBytes(v)}
	if e.bytes > m.maxBytes/16 {
		return v
	}
	m.mu.Lock()
	if _, ok := m.young[k]; !ok {
		if stale, ok := m.old[k]; ok { // a caller beside this one kept and aged it
			delete(m.old, k)
			m.oldBytes -= stale.bytes
		}
		m.keep(k, e)
	}
	m.mu.Unlock()
	return v
}

// keep adds e to the young generation, which first becomes the old one when
// it is at half the memo's entries or bytes. Called with the lock held.
func (m *sourceMemo[V]) keep(k [sha256.Size]byte, e sourceMemoEntry[V]) {
	if len(m.young) >= max(m.max/2, 1) || m.youngBytes+e.bytes > m.maxBytes/2 {
		m.old, m.oldBytes = m.young, m.youngBytes
		m.young, m.youngBytes = map[[sha256.Size]byte]sourceMemoEntry[V]{}, 0
	}
	m.young[k] = e
	m.youngBytes += e.bytes
}

// held returns the entries and the estimated bytes the memo holds.
func (m *sourceMemo[V]) held() (entries int, bytes int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.young) + len(m.old), m.youngBytes + m.oldBytes
}

// reset empties the memo (tests).
func (m *sourceMemo[V]) reset() {
	m.mu.Lock()
	m.young, m.old = map[[sha256.Size]byte]sourceMemoEntry[V]{}, nil
	m.youngBytes, m.oldBytes = 0, 0
	m.mu.Unlock()
}
