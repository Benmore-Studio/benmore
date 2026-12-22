//go:build !cli

package main

import (
	"testing"
	"time"
)

// A worker that panicked is started again; one that was stopped is not.
func TestWorkerRunsAgainAfterAPanic(t *testing.T) {
	t.Cleanup(workerRestartDelay.set(time.Millisecond))
	app, cleanup := newTestApp(t)
	defer cleanup()
	for name, start := range map[string]func(string, func(<-chan struct{})) <-chan struct{}{"loop": app.startLoop, "job loop": app.startJobLoop} {
		runs := make(chan int, 1)
		n := 0
		done := start("fixture."+name, func(stop <-chan struct{}) {
			if n++; n < 3 {
				panic("one bad row")
			}
			runs <- n
			<-stop
		})
		select {
		case got := <-runs:
			if got != 3 {
				t.Errorf("%s: reached run %d, want 3", name, got)
			}
		case <-done:
			t.Errorf("%s: ended at the first panic", name)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: never ran again", name)
		}
	}

	workerRestartDelay.set(time.Hour)
	stop, again := make(chan struct{}), make(chan struct{})
	ended := make(chan struct{})
	go func() {
		runLoop("fixture.stopped", stop, func(any) { close(again) }, func() { panic("one bad row") })
		close(ended)
	}()
	<-again
	close(stop)
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("a stopped worker waited to run again")
	}
}
