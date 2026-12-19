//go:build !cli

package main

import "time"

// The signing clock, acceptance window and minimum secret length also
// apply to request proofs checked by the app runtime.
const (
	routerSigWindow    = 30 * time.Second
	routerSigMinSecret = 32
)

var routerSigNow = time.Now
