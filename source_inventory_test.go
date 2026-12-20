//go:build !cli

package main

// Source-inspection tests check the files present in this distribution.
// Additional editions register their own sources when they are present.
type commandSource struct{ file, function string }

var (
	fullSourceTree            bool
	additionalCommandSources  []commandSource
	additionalWorkerSources   []string
	additionalReviewedReaders = map[string]bool{}
	exampleOnlySource         = map[string]bool{}
)
