//go:build !cli

package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestComputeBurstCompilesOncePerGeneration(t *testing.T) {
	app := writeComputeFixture(t, "entry.ts", "import {v} from './value'; export function read(){return v}")
	for _, want := range []int64{1, 2} {
		writeTestFile(t, app.Dir, "static/value.ts", fmt.Sprintf("export const v=%d;", want))
		before := computeCompileRuns.Load()
		const count = 50
		start := make(chan struct{})
		results := make(chan error, count)
		for range count {
			go func() {
				<-start
				got, err := RunCompute(app, "entry", "read", nil, 5*time.Second)
				if err == nil && got != want {
					err = fmt.Errorf("got %v, want %d", got, want)
				}
				results <- err
			}()
		}
		close(start)
		for range count {
			if err := <-results; err != nil {
				t.Errorf("compute: %v", err)
			}
		}
		if n := computeCompileRuns.Load() - before; n != 1 {
			t.Fatalf("generation %d compiled %d times", want, n)
		}
	}
}

func TestComputeDeadlineIncludesCompilerQueue(t *testing.T) {
	app := writeComputeFixture(t, "one.ts", "export function one(){return 1}")
	release := holdEverySlot(t, tsxCompileSlots)
	defer release()
	_, err := RunCompute(app, "one", "one", nil, 80*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout in compiler queue, got %v", err)
	}
	release()
	if got, err := RunCompute(app, "one", "one", nil, time.Second); err != nil || got != int64(1) {
		t.Fatalf("retry after timeout: %v %v", got, err)
	}
	// Cached hits need no compiler capacity.
	unblock := holdEverySlot(t, tsxCompileSlots)
	defer unblock()
	if got, err := RunCompute(app, "one", "one", nil, time.Second); err != nil || got != int64(1) {
		t.Fatalf("warm call: %v %v", got, err)
	}
}

func TestComputeWaiterTimeoutLeavesBuilderRunning(t *testing.T) {
	app := writeComputeFixture(t, "one.ts", "export function one(){return 1}")
	release := holdEverySlot(t, tsxCompileSlots)
	defer release()
	done := make(chan error, 1)
	go func() {
		got, err := RunCompute(app, "one", "one", nil, 5*time.Second)
		if err == nil && got != int64(1) {
			err = fmt.Errorf("unexpected result: %v", got)
		}
		done <- err
	}()
	path, err := resolveComputeModulePath(app.Dir, "one")
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(2 * time.Second)
	for {
		if _, ok := computeBuilds.Load(path); ok {
			break
		}
		if time.Now().After(until) {
			t.Fatal("builder did not enter queue")
		}
		time.Sleep(time.Millisecond)
	}
	_, err = RunCompute(app, "one", "one", nil, 50*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter: %v", err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("waiter cancelled builder: %v", err)
	}
	if _, ok := computeBuilds.Load(path); ok {
		t.Fatal("finished build retained its key")
	}
}
