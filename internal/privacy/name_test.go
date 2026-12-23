package privacy

import (
	"io/fs"
	"strings"
	"testing"
)

// TestText_ProductName is TESTING.md 427 for the texts of the data
// processing notice and of the register: the product is Insigno (SPEC §41.1).
func TestText_ProductName(t *testing.T) {
	t.Parallel()
	files, err := fs.Glob(textFiles, "text/*.toml")
	if err != nil || len(files) != 2 {
		t.Fatalf("texts: %v %v", files, err)
	}
	for _, name := range files {
		b, err := fs.ReadFile(textFiles, name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "ALDAP") || !strings.Contains(string(b), "Insigno") {
			t.Errorf("%s: the old name of the product, or none", name)
		}
	}
}
