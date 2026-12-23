package webtest

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

//go:embed dom.js
var domJS []byte

// Step is one action on a page in RunScript:
//
//	{"click", selector}        a click on an element a person sees
//	{"type", selector, text}   text typed into a field
//	{"submit", selector}       a form sent; adds true unless the script stopped it
//	{"pageshow"}               the page shown again from the history
//	{"get", selector, what}    adds a property of the first element
//	{"all", selector, what}    adds the property of every element
//	{"location"}               adds the address of the page
//	{"window", type}           an event the browser tells the window; adds
//	                           whether the script kept the browser from
//	                           acting on its own
//	{"prompts"}                adds how often the script asked the browser
//	                           to install the page, per event told
//	{"copied"}                 adds the texts put on the clipboard
//	{"html"}                   adds the page as it stands, as HTML
//
// what is "value", "type", "text", "shown" (neither the element nor one
// around it is hidden) or "@name" for an attribute.
type Step []any

// ScriptCase is one page for RunScript.
type ScriptCase struct {
	// HTML is the page as the server wrote it; URL its address with what
	// follows "#".
	HTML string `json:"html"`
	URL  string `json:"url"`
	// NoCrypto takes the source of random numbers away; Clipboard gives
	// the page a clipboard.
	NoCrypto  bool `json:"noCrypto"`
	Clipboard bool `json:"clipboard"`
	// Navigator adds properties of the browser ("userAgent"); Display is
	// how the page is opened ("standalone"), empty for a tab.
	Navigator map[string]any `json:"navigator"`
	Display   string         `json:"display"`
	Steps     []Step         `json:"steps"`
}

// RunScript runs the script of the web containers against each page, as a
// browser would after loading it, performs the steps and returns the
// values the steps added, per case. The pages run in node with a small
// stand-in for a browser (dom.js): it reads the HTML the server wrote, so
// the test covers the script together with the templates. node is
// required: without it the script would go untested.
func RunScript(tb testing.TB, script []byte, cases []ScriptCase) [][]any {
	tb.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		tb.Fatalf("node is needed to test the script of the pages: %v", err)
	}
	dir := tb.TempDir()
	dom, js := filepath.Join(dir, "dom.js"), filepath.Join(dir, "page.js")
	if err := os.WriteFile(dom, domJS, 0o600); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(js, script, 0o600); err != nil {
		tb.Fatal(err)
	}
	in, err := json.Marshal(struct {
		Script string       `json:"script"`
		Cases  []ScriptCase `json:"cases"`
	}{js, cases})
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, dom) //nolint:gosec // the program is node, the argument a file of this test
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		tb.Fatalf("node: %v\n%s", err, stderr.String())
	}
	var out []struct {
		Values []any  `json:"values"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		tb.Fatalf("answer of node: %v", err)
	}
	if len(out) != len(cases) {
		tb.Fatalf("%d answers for %d pages", len(out), len(cases))
	}
	values := make([][]any, len(out))
	for i, o := range out {
		if o.Error != "" {
			tb.Fatalf("page %d: %s", i, o.Error)
		}
		values[i] = o.Values
	}
	return values
}
