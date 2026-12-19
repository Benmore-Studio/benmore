//go:build !cli

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	esbuild "github.com/benmore-studio/benmore/third_party/esbuild/pkg/api"
	"github.com/dop251/goja"
)

func TestScaffoldLiteralTitle(t *testing.T) {
	dir := t.TempDir()
	if err := WriteHTMLScaffoldFiles(dir, "Research & <Design> {{team}}"); err != nil {
		t.Fatal(err)
	}
	pages, err := filepath.Glob(filepath.Join(dir, "static", "*.html"))
	if err != nil || len(pages) < 8 {
		t.Fatalf("starter pages: %v %v", pages, err)
	}
	for _, p := range pages {
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), "Research &amp; &lt;Design&gt; {&#123;team&#125;}") || strings.Contains(string(b), "<Design>") {
			t.Errorf("app name is not literal on %s (%v)", p, err)
		}
	}
}

// Run the actual generated module. Resolve each SDK request by hand so a
// second click, a late live event, and leaving the page are deterministic.
func TestScaffoldNotesPendingWritesAndLateReads(t *testing.T) {
	result := esbuild.Transform(htmlScaffoldNotesTSX, esbuild.TransformOptions{Loader: esbuild.LoaderTSX, Format: esbuild.FormatCommonJS, Target: esbuild.ES2020})
	if len(result.Errors) > 0 {
		t.Fatal(result.Errors)
	}
	vm := goja.New()
	run := func(js string) {
		t.Helper()
		if _, err := vm.RunString(js); err != nil {
			t.Fatal(err)
		}
	}
	run(`
 const module={exports:{}};
 const nodes={};
 const node=key=>nodes[key]||(nodes[key]={hidden:true,addEventListener(type,fn){this[type]=fn},reset(){this.title=''}});
 const document={querySelector:node};
 const window=node('window');
 class AbortController {constructor(){this.signal={aborted:false}} abort(){this.signal.aborted=true}}
 class FormData {constructor(form){this.get=()=>form.title}}
 const reads=[],creates=[],deletes=[];
 const pending=queue=>new Promise((resolve,reject)=>queue.push({resolve,reject}));
 const api={list:()=>pending(reads),create:()=>pending(creates),delete:()=>pending(deletes)};
 let live,stopped=0,rows=[];
 const sdk={table:()=>api,live(name,cb){live=cb;return ()=>stopped++}};
 const require=name=>name==='bm'?sdk:{reconcileList(el,data){rows=data}};
 const form=node('#new-note'), actions=node('#note-actions'), retry=node('#note-retry'), result=node('#note-result');
 const add=()=>form.submit({preventDefault(){}});
 const del=()=>node('#notes').click({target:{closest:()=>({getAttribute:()=>'1'})}});
 const check=(ok,why)=>{if(!ok)throw Error(why)};
 `)
	run(string(result.Code))
	run("module.exports.initNotes({})")
	run("reads.shift().resolve([])")
	run("form.title='draft'; add(); add(); del(); check(creates.length===1 && !deletes.length && actions.disabled,'double submit')")
	run("creates.shift().reject(Error('detail'))")
	run("check(!actions.disabled && form.title==='draft' && result.textContent.includes('confirm') && !result.textContent.includes('detail'),'lost draft'); reads.shift().resolve([])")
	run("add(); creates.shift().resolve({id:1})")
	run("check(!actions.disabled && form.title==='' && reads.length===1,'save needs a live event'); live()")
	run("reads.pop().resolve([{id:1}])")
	run("reads.shift().resolve([])")
	run("check(rows.length===1,'late read replaced a new result'); del(); del(); check(deletes.length===1,'double delete')")
	run("deletes.shift().resolve()")
	run("reads.shift().reject(Error('offline'))")
	run("check(!retry.hidden && result.textContent.includes('deleted'),'refresh error reported as write failure'); retry.click()")
	run("reads.shift().resolve([])")
	run("check(retry.hidden && rows.length===0,'retry failed'); live(); window.pagehide(); reads.shift().resolve([{id:2}])")
	run("check(stopped===1 && !rows.length,'unmounted view changed')")
}

// Run the entry in the guide with the three paths a fresh Notes app needs.
// A sample that imports unrelated models or calls an undefined flow can
// pass the syntax check while leaving the signed-in and sign-in pages blank.
func TestScaffoldBuildGuideNotesEntry(t *testing.T) {
	guide, err := os.ReadFile("docs/agent/build.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(guide), "## The frontend -")
	if !ok {
		t.Fatal("missing frontend section")
	}
	_, example, ok := strings.Cut(section, "```tsx\n")
	code, _, closed := strings.Cut(example, "\n```")
	if !ok || !closed {
		t.Fatal("missing frontend example")
	}
	result := esbuild.Transform(code, esbuild.TransformOptions{Loader: esbuild.LoaderTSX, Format: esbuild.FormatCommonJS, Target: esbuild.ES2020})
	if len(result.Errors) > 0 {
		t.Fatal(result.Errors)
	}
	for _, tc := range []struct {
		page string
		want string
	}{
		{"login", "auth-page"}, {"anonymous", "auth"}, {"signed-in", "auth,notes"},
	} {
		t.Run(tc.page, func(t *testing.T) {
			vm := goja.New()
			if err := vm.Set("page", tc.page); err != nil {
				t.Fatal(err)
			}
			_, err := vm.RunString(`
    const calls=[];
    const document={querySelector:s=>s==='[data-auth-page]' && page==='login'};
    function require(path) {
     if(path==='./lib/auth')return {
      async initAuthPage(){calls.push('auth-page')},
      async initAuth(){calls.push('auth');return page==='signed-in'?{id:1}:null}
     };
     if(path==='./views/notes')return {async initNotes(me){if(me.id===1)calls.push('notes')}};
     throw new Error(path);
    }` + string(result.Code))
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.RunString("calls.join(',')")
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %v, want %s (%v)", got, tc.want, err)
			}
		})
	}
}
