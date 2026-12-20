//go:build !cli

package main

import "fmt"

// Operation failures carry a stable code and a message safe for the caller.
type appDataError struct {
	Code    string
	Message string
	// known is the caller-side sentinel error this refusal stands for, so
	// errors.Is keeps working across the process boundary.
	known error
}

func (e *appDataError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

func (e *appDataError) Unwrap() error { return e.known }

func appDataFail(code, format string, args ...any) *appDataError {
	return &appDataError{Code: code, Message: fmt.Sprintf(format, args...)}
}
