package notify

import (
	"io/fs"
	"strings"
	"testing"
)

// TestTemplates_ProductName is TESTING.md 427 for the notifications: the
// subject and the text name the product Insigno (SPEC §41.1).
func TestTemplates_ProductName(t *testing.T) {
	t.Parallel()
	files, err := fs.Glob(builtinFS, "templates/*.tmpl")
	if err != nil || len(files) == 0 {
		t.Fatalf("templates: %v %v", files, err)
	}
	for _, name := range files {
		b, err := fs.ReadFile(builtinFS, name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "ALDAP") || !strings.Contains(string(b), "Insigno") {
			t.Errorf("%s: the old name of the product, or none", name)
		}
	}
}
