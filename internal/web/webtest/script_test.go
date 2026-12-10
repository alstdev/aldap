package webtest

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// fatalTB records the message of a failed run instead of failing the
// test.
type fatalTB struct {
	testing.TB
	msg string
}

func (f *fatalTB) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// fatalOf returns the message RunScript fails with.
func fatalOf(t *testing.T, script string, c ScriptCase) string {
	t.Helper()
	f := &fatalTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunScript(f, []byte(script), []ScriptCase{c})
	}()
	<-done
	return f.msg
}

const testPage = `<!doctype html><html><body>
<button id="b" type="button" data-n="1">Go &amp; show</button>
<input id="i" value="a &lt; b">
<p id="p" hidden><span id="s">inside</span></p>
</body></html>`

const testScript = `(function () {
  var p = document.getElementById('p');
  document.getElementById('b').addEventListener('click', function () {
    p.hidden = false;
    document.getElementById('i').value = window.location.hash;
  });
}());`

// TestRunScript_Steps: the steps act on the page the way a person does
// and read what the script left.
func TestRunScript_Steps(t *testing.T) {
	t.Parallel()
	got := RunScript(t, []byte(testScript), []ScriptCase{
		{HTML: testPage, URL: "https://web.example.org/page?x=1#code", Steps: []Step{
			{"get", "#s", "shown"}, {"get", "#i", "value"}, {"get", "#b", "text"}, {"get", "#b", "@data-n"},
			{"click", "#b"},
			{"get", "#s", "shown"}, {"get", "#i", "value"}, {"all", "[id]", "@id"}, {"location"},
			{"type", "#i", "typed"}, {"get", "#i", "value"}, {"html"},
		}},
		{HTML: testPage, Steps: nil},
	})
	page, ok := got[0][len(got[0])-1].(string)
	if !ok {
		t.Fatalf("the page is %T", got[0][len(got[0])-1])
	}
	want := []any{false, "a < b", "Go & show", "1", true, "#code", []any{"b", "i", "p", "s"}, "/page?x=1#code", "typed"}
	if !reflect.DeepEqual(got[0][:len(got[0])-1], want) {
		t.Errorf("got  %#v\nwant %#v", got[0], want)
	}
	// The page is written back as it stands: the paragraph is shown, the
	// texts are escaped.
	for _, part := range []string{`<p id="p"><span id="s">inside</span></p>`, `Go &amp; show</button>`, `value="a &lt; b"`} {
		if !strings.Contains(page, part) {
			t.Errorf("the page lacks %s:\n%s", part, page)
		}
	}
	if len(got[1]) != 0 {
		t.Errorf("a page without steps gave %v", got[1])
	}
}

// TestRunScript_Failures: what a person cannot do, a step cannot do
// either, and a broken script or step fails the test.
func TestRunScript_Failures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, script string
		steps        []Step
		want         string
	}{
		{"click on a hidden element", testScript, []Step{{"click", "#s"}}, "click on a hidden element"},
		{"no element", testScript, []Step{{"get", "#none", "value"}}, "no element for #none"},
		{"unknown step", testScript, []Step{{"hover", "#b"}}, "unknown step hover"},
		{"unknown property", testScript, []Step{{"get", "#b", "colour"}}, "unknown property colour"}, //nolint:misspell // a word that is no property
		{"script fails", "nothing.here();", nil, "nothing"},
	}
	for _, tc := range cases {
		if msg := fatalOf(t, tc.script, ScriptCase{HTML: testPage, Steps: tc.steps}); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: failure %q, want %q in it", tc.name, msg, tc.want)
		}
	}
}
