//go:build !cli

package main

import "path/filepath"

// flowParseCacheEntryCount is the number of parses the cache keeps.
func flowParseCacheEntryCount() int {
	flowParseCache.Lock()
	defer flowParseCache.Unlock()
	return len(flowParseCache.entries)
}

// flowParseCacheBytes is the estimated heap the cache keeps.
func flowParseCacheBytes() int64 {
	flowParseCache.Lock()
	defer flowParseCache.Unlock()
	return flowParseCache.bytes
}

// flowParseCachePeek returns the parse kept for a file's path and bytes
// without making any directory hold it.
func flowParseCachePeek(path string, data []byte) (*flowParseEntry, bool) {
	flowParseCache.Lock()
	defer flowParseCache.Unlock()
	e, ok := flowParseCache.entries[flowParseCacheKey(path, data)]
	return e, ok
}

// flowParseCacheHeldBy is what the app at dir holds: paths and bytes.
func flowParseCacheHeldBy(dir string) (paths int, bytes int64) {
	flowParseCache.Lock()
	defer flowParseCache.Unlock()
	if app := flowParseCache.apps[filepath.Clean(dir)]; app != nil {
		return len(app.held), app.bytes
	}
	return 0, 0
}

// setFlowParseLimits lowers the cache limits for one test and empties the
// cache before and after it.
func setFlowParseLimits(t interface{ Cleanup(func()) }, limits flowParseCacheLimits) {
	swap := func(to flowParseCacheLimits) flowParseCacheLimits {
		flowParseCache.Lock()
		defer flowParseCache.Unlock()
		old := flowParseLimits
		flowParseLimits = to
		return old
	}
	old := swap(limits)
	flowParseCacheReset()
	t.Cleanup(func() {
		swap(old)
		flowParseCacheReset()
	})
}
