//go:build !cli && (!linux || (!amd64 && !arm64) || !race)

package main

func appMCPPDFConfigureTestWorker() error { return nil }
