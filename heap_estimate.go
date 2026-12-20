package main

import (
	"math/bits"
	"reflect"
	"sync"
	"unsafe"
)

// estimateHeapBytes estimates the heap that v keeps alive: every allocation
// reachable from it, at the size the allocator hands out. It walks the value
// (strings, slice backing arrays at their capacity, map tables, pointer
// targets, boxed interface values), so the answer follows what was built and
// not the size of the text it was built from.
//
// A cache that keeps parsed configuration needs this to bound what it holds.
// The source's length is a poor guide: a flow step is about 600 bytes before
// its strings and maps, a one-key map is another 340, and a YAML alias (five
// bytes) can stand for a whole step, so the same megabyte of YAML keeps
// between three and well over a hundred megabytes of parse.
//
// It is an estimate: a string or array shared by two holders is counted once
// per holder (too high), and a value that keeps a larger hidden buffer alive
// by a substring is counted at its own length (too low). The flow parse is
// checked against the measured heap in TestHeapEstimateCoversMeasuredHeap.
func estimateHeapBytes(v any) int64 {
	if v == nil {
		return 0
	}
	w := heapWalk{seen: map[unsafe.Pointer]struct{}{}}
	rv := reflect.ValueOf(v)
	// The value handed in is itself held somewhere (a struct field, a map
	// slot); only what it points at is on the heap because of it.
	w.contents(rv)
	return w.bytes
}

type heapWalk struct {
	bytes int64
	// Pointer and map targets already counted, so a shared target is
	// counted once and a cycle ends.
	seen map[unsafe.Pointer]struct{}
}

// heapAllocSize is n rounded up as the allocator rounds it: to 8 below 16
// bytes, to 16 below 256, and by an eighth above (the size classes waste at
// most 12.5%).
func heapAllocSize(n int64) int64 {
	switch {
	case n <= 0:
		return 0
	case n <= 16:
		return (n + 7) &^ 7
	case n <= 256:
		return (n + 15) &^ 15
	default:
		return n + n/8
	}
}

// heapMapBytes is what a map of n entries with the given key and value sizes
// allocates for itself (Go's swiss tables): a 48-byte header and groups of 8
// slots with a control word each. Up to 8 entries live in one group; beyond
// that the slot count is a power of two holding the entries at 7/8 load, and
// a map past one table (1024 slots) has tables between half and fully
// loaded, so it is counted at the low load. A key or value over 128 bytes is
// stored behind a pointer.
func heapMapBytes(n int, key, elem uintptr) int64 {
	const header = 48
	if n == 0 {
		return header
	}
	var indirect int64
	slot := int64(0)
	for _, size := range []uintptr{key, elem} {
		if size > 128 {
			slot += 8
			indirect += int64(n) * heapAllocSize(int64(size))
		} else {
			slot += int64(size)
		}
	}
	group := 8 + 8*slot
	if n <= 8 {
		return header + heapAllocSize(group) + indirect
	}
	need := (uint64(n)*8 + 6) / 7
	slots := uint64(1) << bits.Len64(need-1)
	if slots > 1024 {
		slots = 2 * need
	}
	groups := int64(slots+7) / 8
	// Each table has a 32-byte header of its own; the directory is 8 bytes a
	// table.
	tables := int64(slots/1024) + 1
	return header + heapAllocSize(groups*group) + tables*40 + indirect
}

// heapTypeInfo is what the walk needs to know about a type, worked out once.
type heapTypeInfo struct {
	refs   bool  // a value of the type can keep a heap allocation alive
	fields []int // struct fields that can
}

var heapTypeInfos sync.Map // reflect.Type -> *heapTypeInfo

func heapInfoOf(t reflect.Type) *heapTypeInfo {
	if info, ok := heapTypeInfos.Load(t); ok {
		return info.(*heapTypeInfo)
	}
	info := &heapTypeInfo{}
	switch t.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Pointer, reflect.Interface:
		info.refs = true
	case reflect.Array:
		info.refs = t.Len() > 0 && heapInfoOf(t.Elem()).refs
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if heapInfoOf(t.Field(i).Type).refs {
				info.fields = append(info.fields, i)
			}
		}
		info.refs = len(info.fields) > 0
	}
	heapTypeInfos.Store(t, info)
	return info
}

// contents adds what v keeps alive on the heap, not counting v's own bytes
// (its holder counted those).
func (w *heapWalk) contents(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		w.bytes += heapAllocSize(int64(v.Len()))
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		elem := v.Type().Elem()
		w.bytes += heapAllocSize(int64(v.Cap()) * int64(elem.Size()))
		if heapInfoOf(elem).refs {
			for i, n := 0, v.Len(); i < n; i++ {
				w.contents(v.Index(i))
			}
		}
	case reflect.Array:
		if heapInfoOf(v.Type()).refs {
			for i, n := 0, v.Len(); i < n; i++ {
				w.contents(v.Index(i))
			}
		}
	case reflect.Map:
		if v.IsNil() || w.visited(v.UnsafePointer()) {
			return
		}
		t := v.Type()
		w.bytes += heapMapBytes(v.Len(), t.Key().Size(), t.Elem().Size())
		keyRefs, elemRefs := heapInfoOf(t.Key()).refs, heapInfoOf(t.Elem()).refs
		if keyRefs || elemRefs {
			iter := v.MapRange()
			for iter.Next() {
				if keyRefs {
					w.contents(iter.Key())
				}
				if elemRefs {
					w.contents(iter.Value())
				}
			}
		}
	case reflect.Pointer:
		if v.IsNil() || w.visited(v.UnsafePointer()) {
			return
		}
		w.bytes += heapAllocSize(int64(v.Type().Elem().Size()))
		w.contents(v.Elem())
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		e := v.Elem()
		switch e.Kind() {
		case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Func, reflect.UnsafePointer:
			// Held in the interface word itself.
		default:
			w.bytes += heapAllocSize(int64(e.Type().Size()))
		}
		w.contents(e)
	case reflect.Struct:
		for _, i := range heapInfoOf(v.Type()).fields {
			w.contents(v.Field(i))
		}
	}
}

func (w *heapWalk) visited(p unsafe.Pointer) bool {
	if _, ok := w.seen[p]; ok {
		return true
	}
	w.seen[p] = struct{}{}
	return false
}
