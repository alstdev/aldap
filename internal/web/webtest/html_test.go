package webtest

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type recorder struct{ errs []string }

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func TestCheckNoInline_Cases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, page string
		want       string // empty: the page is clean
	}{
		{"clean", `<link rel="stylesheet" href="/assets/a/aldap.css"><script src="/assets/a/aldap.js" defer></script><p class="x">style="a" onclick=</p>`, ""},
		{"escaped text", `<p>&lt;b onclick=&#34;x()&#34; style=&#34;a&#34;&gt;</p>`, ""},
		{"data icon", `<link rel="icon" href="data:,">`, ""},
		{"inline script", `<script>alert(1)</script>`, "inline script"},
		{"script with src and a body", `<script src="/a.js">go()</script>`, "inline script"},
		{"style element", `<style>p{color:red}</style>`, "style element"},
		{"style attribute", `<p style="color:red">x</p>`, "style attribute"},
		{"style attribute, upper case", `<p STYLE = "color:red">x</p>`, "style attribute"},
		{"handler", `<button onclick="go()">x</button>`, "event handler attribute"},
		{"handler on a new line", "<body\nonload=go()>", "event handler attribute"},
		{"javascript address", `<a href="javascript:go()">x</a>`, "javascript: address"},
		{"font of another site", `<link rel="stylesheet" href="https://fonts.example.org/a.css">`, "resource of another site"},
		{"protocol-relative script", `<script src="//cdn.example.org/a.js"></script>`, "resource of another site"},
		{"form to another site", `<form action="https://evil.example.org/">`, "resource of another site"},
		{"link that leaves the site", `<a href="https://example.org/terms" rel="noopener noreferrer">Terms</a>`, ""},
		{"link to another site without rel", `<a href="https://example.org/terms">Terms</a>`, "resource of another site"},
		{"link to another site with noopener only", `<a href="https://example.org/terms" rel="noopener">Terms</a>`, "resource of another site"},
		{"plain http link to another site", `<a href="http://example.org/terms" rel="noopener noreferrer">Terms</a>`, "resource of another site"},
		{"link with a style", `<a href="https://example.org/terms" rel="noopener noreferrer" style="x">Terms</a>`, "resource of another site"},
		{"stylesheet in the shape of a link", `<link href="https://example.org/a.css" rel="noopener noreferrer">`, "resource of another site"},
		{"image in an anchor tag", `<a href="https://example.org/" rel="noopener noreferrer" ping="https://example.org/p">x</a>`, "resource of another site"},
	}
	for _, tc := range cases {
		r := &recorder{}
		CheckNoInline(r, tc.name, tc.page)
		got := strings.Join(r.errs, "\n")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestVisibleText_Blocks(t *testing.T) {
	t.Parallel()
	page := `<!doctype html><html><head><title>Sign in · ALDAP</title><style>p{}</style><script src="a.js"></script></head>
<body><!-- note --><header><b>ALDAP</b> <span>Mode: <code>vault</code></span></header>
<details><summary aria-label="Language and theme" title="Language and theme"><svg><title>dots</title></svg></summary></details>
<label for="u">User&nbsp;name</label><input id="u" placeholder="j.smith" value="typed">
<p>1&#160;248   users &amp; <a href="/x">more</a></p><button>Sign in</button></body></html>`
	want := []string{
		"Sign in · ALDAP", "ALDAP Mode: vault", "@Language and theme", "@Language and theme",
		"User name", "@j.smith", "1 248 users &", "more", "Sign in",
	}
	if got := VisibleText(page); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := Normalize(" a   b\n"); got != "a b" {
		t.Fatalf("%q", got)
	}
}

func TestCertificate_Files(t *testing.T) {
	t.Parallel()
	cert, key := Certificate(t, "127.0.0.1")
	if cert == "" || key == "" || cert == key {
		t.Fatalf("%q %q", cert, key)
	}
}
