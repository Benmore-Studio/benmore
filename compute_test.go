//go:build !cli

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeComputeFixture(t *testing.T, name, body string) *App {
	t.Helper()
	dir := t.TempDir()
	staticDir := filepath.Join(dir, "static")
	if err := os.MkdirAll(staticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staticDir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return &App{Dir: dir}
}

func TestCompute_PureFunction_RoundTrip(t *testing.T) {
	t.Parallel()
	app := writeComputeFixture(t, "math.ts", `
		export function add(args: { a: number; b: number }): number {
			return args.a + args.b;
		}
	`)
	result, err := RunCompute(app, "math", "add", map[string]any{"a": 3, "b": 4}, 0)
	if err != nil {
		t.Fatalf("RunCompute: %v", err)
	}
	// goja returns int64 for integer-valued numbers.
	switch n := result.(type) {
	case int64:
		if n != 7 {
			t.Fatalf("expected 7, got %d", n)
		}
	case float64:
		if n != 7 {
			t.Fatalf("expected 7, got %v", n)
		}
	default:
		t.Fatalf("expected numeric, got %T = %v", result, result)
	}
}

func TestCompute_IterativeBisection(t *testing.T) {
	t.Parallel()
	// Smoke-test a bisection loop -
	// confirms goja handles arrays + iteration + Math.abs.
	app := writeComputeFixture(t, "solve.ts", `
		export function solveRate(args: { amounts: number[]; precision?: number }): number {
			const cf = args.amounts;
			const eps = args.precision ?? 1e-7;
			let lo = -0.99, hi = 10;
			for (let i = 0; i < 200; i++) {
				const mid = (lo + hi) / 2;
				let sum = 0;
				for (let y = 0; y < cf.length; y++) {
					sum += cf[y] / Math.pow(1 + mid, y);
				}
				if (Math.abs(sum) < eps) return mid * 100;
				if (sum > 0) lo = mid; else hi = mid;
			}
			return (lo + hi) / 2 * 100;
		}
	`)
	// -1000 first, then +600 and +500: the discounted sum is zero at a rate of ~6.4%
	result, err := RunCompute(app, "solve", "solveRate", map[string]any{"amounts": []int{-1000, 600, 500}}, 0)
	if err != nil {
		t.Fatalf("RunCompute: %v", err)
	}
	f, ok := result.(float64)
	if !ok {
		t.Fatalf("expected float64, got %T", result)
	}
	if f < 6.0 || f > 7.0 {
		t.Fatalf("rate out of expected band (6-7%%), got %v", f)
	}
}

func TestCompute_ThrowSurface(t *testing.T) {
	t.Parallel()
	app := writeComputeFixture(t, "fail.ts", `
		export function boom(): never {
			throw new Error('deliberate test failure');
		}
	`)
	_, err := RunCompute(app, "fail", "boom", nil, 0)
	if err == nil {
		t.Fatal("expected error from throwing function")
	}
	if !strings.Contains(err.Error(), "deliberate test failure") {
		t.Fatalf("expected error to surface the JS message, got: %v", err)
	}
}

func TestCompute_UnknownExport(t *testing.T) {
	t.Parallel()
	app := writeComputeFixture(t, "mod.ts", `
		export function foo() { return 1; }
		export function bar() { return 2; }
	`)
	_, err := RunCompute(app, "mod", "baz", nil, 0)
	if err == nil {
		t.Fatal("expected error for missing export")
	}
	// Error should list available exports so the agent can fix the typo.
	if !strings.Contains(err.Error(), "foo") || !strings.Contains(err.Error(), "bar") {
		t.Fatalf("expected error to list available exports, got: %v", err)
	}
}

func TestCompute_Timeout(t *testing.T) {
	app := writeComputeFixture(t, "loop.ts", `
		export function spin(): never {
			while (true) {}
		}
	`)
	start := time.Now()
	_, err := RunCompute(app, "loop", "spin", nil, 200*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout in error, got: %v", err)
	}
	// Should bail close to the deadline - generous bound for CI noise.
	if elapsed > 2*time.Second {
		t.Fatalf("interrupt took too long: %v", elapsed)
	}
}

func TestCompute_NoEvalNoFetch(t *testing.T) {
	t.Parallel()
	// The runtime strips eval + Function. fetch / setTimeout / require
	// don't exist in goja by default. Confirm they all throw.
	app := writeComputeFixture(t, "sandbox.ts", `
		export function tryEval(): string {
			try { (0, eval)('1+1'); return 'eval worked'; }
			catch (e: any) { return 'eval blocked: ' + (e.message || String(e)); }
		}
		export function tryFetch(): string {
			try { (fetch as any)('http://example.com'); return 'fetch worked'; }
			catch (e: any) { return 'fetch blocked: ' + (e.message || String(e)); }
		}
		export function tryRequire(): string {
			try { (require as any)('fs'); return 'require worked'; }
			catch (e: any) { return 'require blocked: ' + (e.message || String(e)); }
		}
	`)
	cases := []string{"tryEval", "tryFetch", "tryRequire"}
	for _, fn := range cases {
		result, err := RunCompute(app, "sandbox", fn, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", fn, err)
		}
		s, _ := result.(string)
		if !strings.Contains(s, "blocked") {
			t.Fatalf("%s: expected sandbox to block, got %q", fn, s)
		}
	}
}

func TestCompute_PathTraversalRejected(t *testing.T) {
	t.Parallel()
	app := writeComputeFixture(t, "ok.ts", `export function x() { return 1; }`)
	// Try to escape static/ via ../
	_, err := RunCompute(app, "../etc/passwd", "x", nil, 0)
	if err == nil {
		t.Fatal("expected rejection of ../ path")
	}
}

// What the sandbox gives beside plain functions: an async function that has
// nothing to wait for, and HMAC with a key made of bytes.
func TestComputePromisesAndHMACKeys(t *testing.T) {
	t.Parallel()
	app := writeComputeFixture(t, "f.ts", `
		export async function done(args: any) { const v = await Promise.resolve(args.n); return { n: v + 1 }; }
		export async function failed() { throw new Error("no rate for EUR"); }
		export function stuck() { return new Promise(() => {}); }
		export function chain() {
			const day = crypto.hmacSha256("AWS4secret", "20260101");
			return crypto.hmacSha256Hex(day, "eu-west-1");
		}
		export function bytesKey() { return crypto.hmacSha256(new Uint8Array([1, 2]) as any, "x"); }
		export function missing() {
			const g = globalThis as any;
			return ["URL", "URLSearchParams", "Intl", "structuredClone", "TextEncoder", "TextDecoder", "btoa", "atob", "Buffer", "Temporal", "fetch", "process", "require", "setTimeout", "queueMicrotask"].filter((n) => typeof g[n] !== "undefined").join();
		}
		export function present() {
			const g = globalThis as any;
			return ["JSON", "Date", "Math", "RegExp", "Map", "Set", "WeakMap", "BigInt", "Promise", "Proxy", "Uint8Array", "encodeURIComponent", "console", "crypto"].filter((n) => typeof g[n] === "undefined").join();
		}
		export function modern(args: any) {
			class Cart { #total = 0; add(n: number) { this.#total += n; return this.#total; } }
			const { n, ...rest } = args;
			return [args?.none?.deep ?? "fallback", new Cart().add(n ** 2), Object.entries(rest).length, [1, [2]].flat().length].join("|");
		}
		export function badHex() { return crypto.hmacSha256Hex("zz", "x"); }
	`)
	day := hmac.New(sha256.New, []byte("AWS4secret"))
	day.Write([]byte("20260101"))
	region := hmac.New(sha256.New, day.Sum(nil))
	region.Write([]byte("eu-west-1"))
	for _, tc := range []struct{ fn, want, fails string }{
		{fn: "done", want: "map[n:3]"},
		{fn: "failed", fails: "no rate for EUR"},
		{fn: "stuck", fails: "no event loop"},
		{fn: "chain", want: hex.EncodeToString(region.Sum(nil))},
		{fn: "missing", want: ""},
		{fn: "present", want: ""},
		{fn: "modern", want: "fallback|4|0|2"},
		{fn: "bytesKey", fails: "the key must be a string"},
		{fn: "badHex", fails: "the key must be hex text"},
	} {
		got, err := RunCompute(app, "f", tc.fn, map[string]any{"n": 2}, 0)
		if tc.fails != "" {
			if err == nil || !strings.Contains(err.Error(), tc.fails) {
				t.Errorf("%s: %v, %v; want an error with %q", tc.fn, got, err, tc.fails)
			}
			continue
		}
		if err != nil || fmt.Sprint(got) != tc.want {
			t.Errorf("%s = %v, %v; want %s", tc.fn, got, err, tc.want)
		}
	}
}

// console writes to the app log: bounded, and never an env value.
func TestComputeConsoleIsBoundedAndRedacted(t *testing.T) {
	app := writeComputeFixture(t, "c.ts", `
		export function say(args: any) {
			console.log("total", { n: 2 }, [1, "a"], args.word);
			for (let i = 0; i < 50; i++) console.warn("line " + i);
			console.error("y".repeat(5000));
			return 1;
		}
	`)
	SetAppEnv(app.Dir, "PARTNER_WORD", "quiet-harbour-lantern")
	out := captureLog(t, func() {
		if _, err := RunCompute(app, "c", "say", map[string]any{"word": "quiet-harbour-lantern"}, 0); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, `COMPUTE [c.say] total {"n":2} [1,"a"] [redacted]`) || strings.Contains(out, "quiet-harbour-lantern") {
		t.Errorf("console line: %s", truncate(out, 400))
	}
	if n := strings.Count(out, "COMPUTE [c.say]"); n != computeLogMaxLines+1 || len(out) > 40*computeLogMaxChars {
		t.Errorf("%d lines, %d bytes; want %d lines and the note that more were dropped", n, len(out), computeLogMaxLines)
	}
}
