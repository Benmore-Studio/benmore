//go:build !cli

package main

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// fileWorkTestProcessLimit replaces the process-wide file-work limit for a test.
func fileWorkTestProcessLimit(t *testing.T, limit int) {
	t.Helper()
	real := appMCPFileWorkProcessSlots
	appMCPFileWorkProcessSlots = make(chan struct{}, limit)
	t.Cleanup(func() { appMCPFileWorkProcessSlots = real })
}

// One slot per app admitted a parser child or a conversion in every app of a
// `benmore host` process at once. A limit across the process now sits on top
// of it, with the same bounded wait.
func TestFileWorkIsLimitedAcrossTheAppsOfOneProcess(t *testing.T) {
	fileWorkTestProcessLimit(t, 2)
	base := t.TempDir()
	appA, appB, appC := filepath.Join(base, "a"), filepath.Join(base, "b"), filepath.Join(base, "c")
	releaseA, ok := appMCPAcquireFileWork(context.Background(), appA)
	if !ok {
		t.Fatal("the first app was not admitted")
	}
	releaseB, ok := appMCPAcquireFileWork(context.Background(), appB)
	if !ok {
		t.Fatal("the second app was not admitted")
	}
	// A third app waits, and its wait is bounded by its context as before.
	short, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	started := time.Now()
	release, ok := appMCPAcquireFileWork(short, appC)
	cancel()
	if ok {
		release()
		t.Fatalf("a third app ran file work while the process limit of 2 was in use")
	}
	if waited := time.Since(started); waited < 150*time.Millisecond || waited > 5*time.Second {
		t.Errorf("the refused call waited %s, want its context's 200ms", waited)
	}
	if n := len(appMCPFileWorkProcessSlots); n != 2 {
		t.Errorf("%d process slots in use after a refused wait, want 2", n)
	}
	// A call that waits is admitted once another app finishes, and its app's
	// own slot was given back by the refused call.
	admitted := make(chan func(), 1)
	go func() {
		release, ok := appMCPAcquireFileWork(context.Background(), appC)
		if !ok {
			release = nil
		}
		admitted <- release
	}()
	select {
	case <-admitted:
		t.Fatal("the third app was admitted before a process slot was free")
	case <-time.After(200 * time.Millisecond):
	}
	releaseA()
	select {
	case release := <-admitted:
		if release == nil {
			t.Fatal("the third app was refused after a slot became free")
		}
		release()
	case <-time.After(10 * time.Second):
		t.Fatal("the third app was not admitted after a process slot became free")
	}
	releaseB()
	if n := len(appMCPFileWorkProcessSlots); n != 0 {
		t.Errorf("%d process slots still in use after every call finished", n)
	}
}

// A process that serves one app behaves as before the limit: its calls queue
// on the app's own slot, a waiting call holds no process slot, and the limit
// never refuses the app's one running call.
func TestFileWorkOfOneAppIsUnchangedByTheProcessLimit(t *testing.T) {
	if got, want := appMCPFileWorkProcessLimit(), max(2, runtime.GOMAXPROCS(0)); got != want || got < 2 {
		t.Fatalf("process limit %d, want %d (the CPUs of the process, at least 2)", got, want)
	}
	if cap(appMCPFileWorkProcessSlots) != appMCPFileWorkProcessLimit() {
		t.Fatalf("the process has %d file-work slots, want %d", cap(appMCPFileWorkProcessSlots), appMCPFileWorkProcessLimit())
	}
	fileWorkTestProcessLimit(t, 2) // the smallest limit a process can have
	app := filepath.Join(t.TempDir(), "only")
	release, ok := appMCPAcquireFileWork(context.Background(), app)
	if !ok {
		t.Fatal("the app's first call was not admitted")
	}
	waiting := make(chan func(), 1)
	go func() {
		release, _ := appMCPAcquireFileWork(context.Background(), app)
		waiting <- release
	}()
	select {
	case <-waiting:
		t.Fatal("a second call of the same app ran beside the first")
	case <-time.After(200 * time.Millisecond):
	}
	if n := len(appMCPFileWorkProcessSlots); n != 1 {
		t.Errorf("%d process slots in use while one call runs and one waits, want 1", n)
	}
	release()
	select {
	case second := <-waiting:
		if second == nil {
			t.Fatal("the waiting call was refused")
		}
		second()
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting call did not run after the first finished")
	}
	// A cancelled wait for the app's own slot leaves nothing held.
	release, _ = appMCPAcquireFileWork(context.Background(), app)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if again, ok := appMCPAcquireFileWork(cancelled, app); ok {
		again()
		t.Error("a cancelled call was admitted")
	}
	release()
	if n := len(appMCPFileWorkProcessSlots); n != 0 {
		t.Errorf("%d process slots still in use", n)
	}
}
