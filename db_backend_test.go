//go:build !cli

package main

import (
	"strings"
	"testing"
)

func TestOpenDBPostgresURLFailsClosed(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://user:pass@example.com/db")
	_, err := OpenDB(t.TempDir())
	if err == nil {
		t.Fatal("OpenDB should fail closed for postgres URLs")
	}
	if !strings.Contains(err.Error(), "Postgres is not a supported app database") {
		t.Fatalf("unexpected error: %v", err)
	}
}
