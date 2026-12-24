//go:build !cli

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dop251/goja"
)

// bmErrorsVM runs the page's early error script and, when load() is called,
// the error reporting of embedded/bm.js, over a small fake browser. posts holds
// what was sent; timers run when tick() is called.
func bmErrorsVM(t *testing.T) *goja.Runtime {
	t.Helper()
	src, err := os.ReadFile("embedded/bm.js")
	if err != nil {
		t.Fatal(err)
	}
	at := strings.Index(string(src), "const errorTags = Object.create(null)")
	if at < 0 {
		t.Fatal("embedded/bm.js: the error reporting is not where this test reads it")
	}
	module, _ := json.Marshal("(function(){" + strings.ReplaceAll(string(src)[at:], "export function", "function") + ";window.captureRequest = captureRequest; window.setTag = setTag;})()")
	early := strings.TrimSuffix(strings.TrimPrefix(earlyErrorScript, "<script>"), "</script>")
	vm := goja.New()
	if _, err := vm.RunString(`
var posts = [], timers = [], listeners = {};
var window = this, navigator = {}, console = { error: function () {}, warn: function () {} };
var location = { href: 'https://app.example/orders?token=x', origin: 'https://app.example', pathname: '/orders' };
function addEventListener(name, fn) { (listeners[name] = listeners[name] || []).push(fn); }
function fire(name, e) { (listeners[name] || []).forEach(function (fn) { fn(e || {}); }); }
function setTimeout(fn) { timers.push(fn); return timers.length; }
function clearTimeout(id) { timers[id - 1] = null; }
function tick() { var due = timers; timers = []; due.forEach(function (fn) { if (fn) fn(); }); }
function fetch(url, init) { posts.push(JSON.parse(init.body)); return Promise.resolve(); }
function URL(value, base) {
  var full = /^https?:/.test(value) ? value : 'https://app.example' + value;
  var m = /^(https?:\/\/[^\/]+)([^?#]*)/.exec(full);
  this.origin = m[1]; this.pathname = m[2] || '/';
}
function failure(name, message, stack) { var e = new Error(message); e.name = name; e.stack = stack || ''; return e; }
function load() { (0, eval)(` + string(module) + `); }
` + early); err != nil {
		t.Fatal(err)
	}
	return vm
}

func TestBMErrorReports(t *testing.T) {
	t.Parallel()
	const failed = "captureRequest('GET', '/api/orders?q=1', 0, 0, null, failure('TypeError', 'Failed to fetch'));"
	for _, c := range []struct {
		name, run string
		want      []string // "level kind message", and " tag=value" of the tag asked for
	}{
		{"a network failure says why", "load();" + failed, []string{"error http GET /api/orders network failure reason=TypeError"}},
		{"a timeout", "load(); captureRequest('GET', '/a', 0, 0, null, failure('TimeoutError', 'signal timed out'));", []string{"error http GET /a network failure reason=TimeoutError"}},
		{"a cancelled request", "load(); captureRequest('GET', '/a', 0, 0, null, failure('AbortError', 'aborted'));", nil},
		{"a request the leaving page cut off", "load(); fire('beforeunload');" + failed, []string{"warning http GET /api/orders request cut off by leaving the page reason=TypeError"}},
		{"a server error while leaving", "load(); fire('pagehide'); captureRequest('GET', '/a', 502, 0);", []string{"error http GET /a 502"}},
		{"the visitor stayed", "load(); fire('beforeunload'); tick();" + failed, []string{"error http GET /api/orders network failure reason=TypeError"}},
		{"back from the page cache", "load(); fire('pagehide'); fire('pageshow');" + failed, []string{"error http GET /api/orders network failure reason=TypeError"}},
		{"a driven browser", "load(); navigator.webdriver = true; fire('error', {message: 'boom'});", []string{"error boom automated=true"}},
		{"browser and extension noise", `load();
			fire('error', {message: 'ResizeObserver loop completed with undelivered notifications.'});
			fire('error', {message: 'x', filename: 'chrome-extension://abc/content.js'});
			fire('unhandledrejection', {reason: failure('TypeError', 'y', 'at z (moz-extension://abc/content.js:1:2)')});
			fire('unhandledrejection', {reason: failure('AbortError', 'Transition was skipped')});
			fire('unhandledrejection', {reason: failure('AbortError', 'signal is aborted without reason')});`, nil},
		{"an app error that names an observer", "load(); fire('error', {message: 'Cannot read ResizeObserver loop'});", []string{"error Cannot read ResizeObserver loop"}},
		{"what failed before the SDK ran", `fire('error', {message: 'early', error: failure('Error', 'early', 'at a (https://app.example/a.js:1:1)')});
			fire('error', {message: 'ResizeObserver loop limit exceeded'});
			fire('error', {target: {tagName: 'SCRIPT', src: 'https://app.example/static/app.js?v=1'}});
			fire('error', {target: {tagName: 'SCRIPT', src: 'https://ads.example/x.js'}});
			fire('error', {target: {tagName: 'IMG', src: 'https://app.example/a.png'}});
			load(); fire('load'); tick();`, []string{"error early", "error load script did not load: /static/app.js"}},
		{"the SDK never runs", `fire('error', {message: 'ResizeObserver loop limit exceeded'});
			fire('error', {message: 'Failed to resolve module specifier "x"'}); fire('unhandledrejection', {reason: 'late'});
			fire('error', {message: 'three'}); fire('error', {message: 'four'});
			fire('load'); tick(); fire('error', {message: 'five'}); tick();`, []string{`error load Failed to resolve module specifier "x"`, "error load late", "error load three"}},
		{"nothing failed and the SDK never runs", "fire('load'); tick();", nil},
	} {
		vm := bmErrorsVM(t)
		v, err := vm.RunString(c.run + `
			JSON.stringify(posts.map(function (p) {
				var tags = p.tags || {}, tag = tags.automated ? ' automated=' + tags.automated : tags.reason ? ' reason=' + tags.reason : '';
				return (p.level || 'error') + (p.kind && p.kind !== 'error' ? ' ' + p.kind : '') + ' ' + p.message + tag + (/[?]/.test(p.url + (p.path || '')) ? ' QUERY' : '');
			}))`)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var got []string
		_ = json.Unmarshal([]byte(v.String()), &got)
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s: posted %q, want %q", c.name, got, c.want)
		}
	}
}

// The early script sits in front of the import map, once, on pages that load
// the SDK, and a strict script policy admits it.
func TestEarlyErrorScriptIsServed(t *testing.T) {
	t.Parallel()
	page := string(injectEarlyErrors(injectBmImportmap([]byte(`<head></head><script type="module">import bm from 'bm'</script>`))))
	if at := strings.Index(page, earlyErrorScript); at < 0 || at > strings.Index(page, "importmap") || string(injectEarlyErrors([]byte(page))) != page {
		t.Errorf("served page: %s", page)
	}
	if plain := "<p>plain</p>"; string(injectEarlyErrors([]byte(plain))) != plain {
		t.Error("a page without modules got the script")
	}
	if hash := fixedBlockHash(earlyErrorScript); hash == "" || !strings.Contains(frameworkScripts(), hash) {
		t.Error("strict_scripts refuses the script")
	}
}
