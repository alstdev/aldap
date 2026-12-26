package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// forged is a value that erases the line before it and writes another.
const forged = "bob\x1b[2K\x1b[1A\r\ndn: uid=forged\u009b2K\u202e"

// controls tells whether s holds what a terminal obeys.
func controls(s string) bool { return strings.ContainsAny(s, "\x1b\r\u009b\u202e\x07") }

// TestTerminal_EveryPrint: no print of aldapctl goes around putf and
// putln, unless it prints a text of the program itself.
func TestTerminal_EveryPrint(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// The texts of the licenses and of the help are in the program.
	own := []string{"term.go", "licenses.go"}
	help := []string{"commandHelp", "usageText"}
	fset := token.NewFileSet()
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || slices.Contains(own, name) {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "fmt" || !strings.HasPrefix(sel.Sel.Name, "Fprint") && !strings.HasPrefix(sel.Sel.Name, "Print") {
				return true
			}
			seen++
			if strings.HasPrefix(sel.Sel.Name, "Print") || !ownPrint(call, help) {
				t.Errorf("%s: fmt.%s prints a value past putf", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
	if seen < 5 {
		t.Errorf("only %d prints seen: the test proves nothing", seen)
	}
}

// ownPrint tells that call fills a strings.Builder or prints constants and
// the help.
func ownPrint(call *ast.CallExpr, help []string) bool {
	switch w := call.Args[0].(type) {
	case *ast.UnaryExpr: // &b: printed later through putf
		return true
	case *ast.Ident:
		if w.Name == "b" {
			return true
		}
	}
	for _, a := range call.Args[1:] {
		switch v := a.(type) {
		case *ast.BasicLit:
		case *ast.Ident: // a constant of the package
			if v.Obj != nil && v.Obj.Kind != ast.Con {
				return false
			}
		case *ast.CallExpr:
			if f, ok := v.Fun.(*ast.Ident); !ok || !slices.Contains(help, f.Name) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// TestTerminal_ValuesOfOthers: names a client typed, values of directory
// entries and texts of people reach the screen without what a terminal
// obeys, in the tables, in the JSON and in the errors.
func TestTerminal_ValuesOfOthers(t *testing.T) {
	t.Parallel()
	val, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	v := string(val)
	answers := map[string]string{
		"/v1/locks":             `[{"target":"account","key":` + v + `,"until":"2026-10-23T12:00:00Z","failures":1,"source":"ratelimit","reason":` + v + `}]`,
		"/v1/indicators":        `[{"target":"account","key":` + v + `,"score":1.5,"reasons":[` + v + `]}]`,
		"/v1/profiles/app/test": `{"result_code":0,"entries":[{"dn":` + v + `,"attrs":{"title":[` + v + `]}}],"denied_attrs":[` + v + `],"denied_terms":[],"upstream_queries":1,"effective_filter":` + v + `,"duration_ms":1}`,
		"/v1/sync/app/held":     `{"profile":"app","id":"s1","synced_at":"2026-10-23T12:00:00Z","before":9,"after":1,"lost":8,"percent":88,"changes":[{"account":` + v + `,"dn":` + v + `,"change":"removed"}]}`,
		"/v1/dir/users":         `{"items":[{"id":"1","dn":` + v + `,"uid":` + v + `,"cn":` + v + `,"mail":` + v + `}],"total":1}`,
		"/v1/dir/groups":        `{"items":[{"id":"1","dn":` + v + `,"cn":` + v + `}],"total":1}`,
		"/v1/passwords/expiry":  `{"max_age":"1h","total":1,"items":[{"account":` + v + `,"id":` + v + `,"kind":"main","state":"expired"}]}`,
		"/v1/inactivity":        `{"after":"1h","total":1,"items":[{"account":` + v + `,"id":` + v + `,"kind":"account","state":"inactive_locked"}]}`,
		"/v1/privacy/requests":  `{"items":[{"id":"1","account":` + v + `,"text":` + v + `}],"total":1}`,
		"/v1/users":             `{"items":[{"account":` + v + `,"access":"ok","profiles":[` + v + `]}],"total":1}`,
		"/v1/privacy/planned":   `{"items":[{"account":` + v + `,"dn":` + v + `,"why":` + v + `}],"total":1}`,
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			a = `{"error":` + v + `,"code":"not_found"}`
		}
		_, _ = io.WriteString(w, a)
	}))
	defer ts.Close()
	shown := 0
	for _, cmd := range [][]string{
		{"locks"}, {"indicators"}, {"test", "app", "--filter", "(uid=x)"}, {"sync", "review", "app"},
		{"dir", "user", "list"}, {"dir", "group", "list"}, {"passwords", "expiry"}, {"inactivity", "list"},
		{"privacy", "requests"}, {"user", "list"}, {"privacy", "planned"}, {"user", "show", "nobody"}, {"profiles"},
	} {
		for _, extra := range [][]string{nil, {"--json"}} {
			full := append(append([]string{"--url", ts.URL, "--token-file", tokenFile(t)}, cmd...), extra...)
			r := runApp(t, "", false, full...)
			if controls(r.stdout) || controls(r.stderr) {
				t.Errorf("aldapctl %v prints control characters: %q %q", full[4:], r.stdout, r.stderr)
			}
			if strings.Contains(r.stdout+r.stderr, `[2K`) {
				shown++
			}
		}
	}
	if shown < 14 {
		t.Errorf("only %d outputs hold the value: the test proves little", shown)
	}
}
