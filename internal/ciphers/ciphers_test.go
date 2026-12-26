package ciphers

import (
	"crypto/tls"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestLists_Suites: the modern list holds exactly the suites of TLS 1.2
// with an ephemeral key exchange and authenticated encryption that Go
// calls secure, the other one adds AES-CBC and nothing else. A suite a new
// version of Go brings, or no longer calls secure, fails here.
func TestLists_Suites(t *testing.T) {
	t.Parallel()
	want := map[uint16]bool{}
	for _, s := range tls.CipherSuites() {
		tls12 := false
		for _, v := range s.SupportedVersions {
			tls12 = tls12 || v == tls.VersionTLS12
		}
		if tls12 {
			want[s.ID] = strings.Contains(s.Name, "_CBC_")
		}
	}
	list := WithCBC()
	if len(list) != len(want) {
		t.Errorf("%d suites, Go has %d secure ones", len(list), len(want))
	}
	for _, id := range list {
		if isCBC, ok := want[id]; !ok || isCBC != CBC(id) {
			t.Errorf("%s: secure %v, AES-CBC %v", tls.CipherSuiteName(id), ok, isCBC)
		}
	}
	for _, id := range Modern() {
		if CBC(id) {
			t.Errorf("%s in the modern list", tls.CipherSuiteName(id))
		}
	}
	if m := Modern(); len(m) != 6 {
		t.Errorf("%d modern suites", len(m))
	}
	Modern()[0] = 0
	if Modern()[0] == 0 {
		t.Error("a caller changes the list of everybody")
	}
}

// TestEveryTLSConfig_Suites: every TLS configuration of the programs names
// its suites or speaks TLS 1.3 only; the older suites are named in the
// client of the directory servers and in the listeners alone.
func TestEveryTLSConfig_Suites(t *testing.T) {
	t.Parallel()
	seen, withCBC := 0, map[string]bool{}
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// Servers and clients of the tests only.
			if d.IsDir() && (d.Name() == "testdir" || d.Name() == "webtest") {
				return fs.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && isSel(sel, "ciphers", "WithCBC") {
					withCBC[filepath.ToSlash(path)] = true
				}
				lit, ok := n.(*ast.CompositeLit)
				if !ok || !isSel(lit.Type, "tls", "Config") {
					return true
				}
				seen++
				if !namesSuites(lit) {
					t.Errorf("%s: a tls.Config without CipherSuites", fset.Position(lit.Pos()))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 10 {
		t.Errorf("%d configurations seen: the test proves nothing", seen)
	}
	if len(withCBC) != 2 || !withCBC["../../internal/upstream/conn.go"] || !withCBC["../../internal/tlsutil/manager.go"] {
		t.Errorf("the older suites are used in %v", withCBC)
	}
}

func isSel(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

// namesSuites reports whether lit sets CipherSuites or allows TLS 1.3 only.
func namesSuites(lit *ast.CompositeLit) bool {
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if ok && (id.Name == "CipherSuites" || id.Name == "MinVersion" && isSel(kv.Value, "tls", "VersionTLS13")) {
			return true
		}
	}
	return false
}
