//go:build !platform

package main

// Standalone installations use only explicitly configured gateway sockets.
const (
	defaultSMSSocket     = ""
	defaultEmailSocket   = ""
	defaultPresignSocket = ""
	defaultAISocket      = ""
)
