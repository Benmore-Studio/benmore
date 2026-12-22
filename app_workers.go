//go:build !cli

package main

import (
	"fmt"
	"sync"
)

// workerStopGeneration snapshots the current generation before an untracked
// worker is spawned. A delayed goroutine must not join a later reload's channel.
// Callers must not hold app.mu. Nil/closed channels retain their existing meaning;
// this does not initialize a generation or change shutdown tracking/draining.
func (app *App) workerStopGeneration() <-chan struct{} {
	app.mu.RLock()
	defer app.mu.RUnlock()
	return app.Stop
}

// startWorker captures the current stop generation before spawning. Shutdown
// waits for this work before closing SQLite; reload closes the old generation.
// The returned completion channel is useful when a caller must await one task.
func (app *App) startWorker(name string, fn func(<-chan struct{})) <-chan struct{} {
	return app.startTrackedWorker(&app.workerWG, name, fn)
}

// startLoop is startWorker for a worker that runs until its generation stops:
// after a panic it is started again (safeLoop).
func (app *App) startLoop(name string, fn func(<-chan struct{})) <-chan struct{} {
	return app.startWorker(name, app.restarting(name, fn))
}

// startJobLoop is startLoop on the job drain group (startJobRunner).
func (app *App) startJobLoop(name string, fn func(<-chan struct{})) <-chan struct{} {
	return app.startJobRunner(name, app.restarting(name, fn))
}

func (app *App) restarting(name string, fn func(<-chan struct{})) func(<-chan struct{}) {
	return func(stop <-chan struct{}) {
		runLoop(name, stop, func(rec any) { app.reportWorkerPanic(name, rec) }, func() { fn(stop) })
	}
}

func (app *App) reportWorkerPanic(name string, rec any) {
	if name == "errors.reporter" {
		return
	}
	reportError(app, errorEvent{Level: "fatal", Source: "server", Kind: "worker", Type: "worker_panic", Message: jobErrorText(app, fmt.Sprint(rec)), Mechanism: "panic", Frames: goFrames(1), Tags: map[string]string{"worker": name}})
}

// startJobRunner is startWorker for workers that run app code of unbounded
// length; Shutdown waits for them only up to jobDrainTimeout (see App.jobWG).
func (app *App) startJobRunner(name string, fn func(<-chan struct{})) <-chan struct{} {
	return app.startTrackedWorker(&app.jobWG, name, fn)
}

func (app *App) startTrackedWorker(wg *sync.WaitGroup, name string, fn func(<-chan struct{})) <-chan struct{} {
	done := make(chan struct{})
	app.workerMu.Lock()
	if app.shuttingDown {
		app.workerMu.Unlock()
		close(done)
		return done
	}
	app.mu.Lock()
	if app.Stop == nil {
		app.Stop = make(chan struct{})
	}
	stop := app.Stop
	app.mu.Unlock()
	wg.Add(1)
	app.workerMu.Unlock()
	safeGo(name, func() {
		defer wg.Done()
		defer close(done)
		defer func() {
			if rec := recover(); rec != nil {
				app.reportWorkerPanic(name, rec)
				panic(rec)
			}
		}()
		fn(stop)
	})
	return done
}
