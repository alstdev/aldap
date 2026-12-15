package tlsutil

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// moduleRoot walks up from the package directory to the go.mod of aldap.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// TestNoCurvePreferences_Code covers TESTING.md 191 in the code: no Go file
// of the product (core, web, aldapctl, upstream clients, Keyholder client and
// every program added later) names CurvePreferences, so every tls.Config
// keeps Go's default key exchange list with the post-quantum hybrids first
// (SPEC §9).
func TestNoCurvePreferences_Code(t *testing.T) {
	root := moduleRoot(t)
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata", "dist", "artifacts", "secrets", "node_modules", "tools":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "CurvePreferences" {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s names CurvePreferences: the key exchange list stays Go's default (SPEC §9)", rel)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("scanned only %d files from %s", files, root)
	}
}

// TestNoCurvePreferences_Built covers TESTING.md 191 for the configuration
// the listeners are built from: no curve list in any mode.
func TestNoCurvePreferences_Built(t *testing.T) {
	for _, minVersion := range []string{"", "1.2", "1.3"} {
		m, err := New(Options{Profile: "p", Mode: ModeBuiltinCA, CADir: t.TempDir(), AutoInit: true, Logger: slog.New(slog.DiscardHandler), SANs: ParseSANs("localhost"), MinVersion: minVersion})
		if err != nil {
			t.Fatal(err)
		}
		if c := m.Config(); c.CurvePreferences != nil {
			t.Errorf("min_version %q: CurvePreferences = %v", minVersion, c.CurvePreferences)
		}
	}
}
