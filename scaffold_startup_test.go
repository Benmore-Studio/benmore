//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dop251/goja"
)

func TestScaffoldStartupFailureShowsPlainText(t *testing.T) {
	dir := t.TempDir()
	if err := WriteHTMLScaffoldFiles(dir, "Starter"); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(dir, "static", "app.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	_, handler, ok := strings.Cut(string(src), "boot().catch(")
	if !ok {
		t.Fatal("missing startup failure handler")
	}
	// Exercise the actual generated handler with a rejected startup promise.
	// This DOM only supports text nodes, never parsing markup.
	vm := goja.New()
	_, err = vm.RunString(`
		let notice;
		const console = {error(){}};
		const document = {
			createElement() { return {setAttribute(k, v) { this[k] = v; }}; },
			body: {prepend(el) { notice = el; }}
		};
		Promise.reject(new Error("<em>backend detail</em>")).catch(` + handler)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vm.RunString(`notice && notice.role === "alert" &&
		typeof notice.textContent === "string" && notice.textContent.length > 0 &&
		!notice.textContent.includes("backend detail")`)
	if err != nil || !v.ToBoolean() {
		t.Fatalf("startup did not show a safe alert: %v, %v", v, err)
	}
}
