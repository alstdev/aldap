package ui

import (
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// goTool runs the go command and returns its output.
func goTool(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "go", args...).Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// licenseText reads an embedded license text.
func licenseText(t *testing.T, c component) string {
	t.Helper()
	text := c.text()
	if text == "" {
		t.Fatalf("license text %s is missing", c.file)
	}
	return text
}

// TestLicenses_OwnText: the license shown for the program is the LICENSE
// file of the project, and its identifier is the one the file names.
func TestLicenses_OwnText(t *testing.T) {
	t.Parallel()
	want, err := os.ReadFile("../../../LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	got := licenseText(t, own)
	if got != string(want) {
		t.Error("licenses/aldap.txt differs from LICENSE")
	}
	if !strings.HasPrefix(got, own.license+" License") {
		t.Errorf("LICENSE does not start with %q", own.license+" License")
	}
	if c := copyright(got); !regexp.MustCompile(`^Copyright \(c\) \d{4} `).MatchString(c) {
		t.Errorf("copyright line %q", c)
	}
	if copyright("no such line") != "" {
		t.Error("a text without a copyright line gave one")
	}
	if (component{file: "none.txt"}).text() != "" {
		t.Error("a missing license text is not empty")
	}
}

// TestLicenses_CoverWebBinary: the components of the page are exactly
// the modules linked into aldap-web and the Go standard library; every
// license text is the license file of its source, and every identifier
// is the one of THIRD_PARTY_LICENSES.md.
func TestLicenses_CoverWebBinary(t *testing.T) {
	t.Parallel()
	main := goTool(t, "list", "-m")
	linked := map[string]bool{}
	for _, m := range strings.Fields(goTool(t, "list", "-deps", "-f", "{{with .Module}}{{.Path}}{{end}}", main+"/cmd/aldap-web")) {
		if m != main {
			linked[m] = true
		}
	}
	report, err := os.ReadFile("../../../THIRD_PARTY_LICENSES.md")
	if err != nil {
		t.Fatal(err)
	}
	// The license file of a module, by the name its repository gives it.
	files := map[string]string{"github.com/BurntSushi/toml": "COPYING"}
	var listed []string
	std := 0
	for _, c := range components {
		got := licenseText(t, c)
		if c.module == "" {
			std++
			want, err := os.ReadFile(filepath.Join(goTool(t, "env", "GOROOT"), "LICENSE"))
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("licenses/%s differs from the LICENSE of Go", c.file)
			}
			continue
		}
		listed = append(listed, c.module)
		if !linked[c.module] {
			t.Errorf("%s is listed but not linked into aldap-web", c.module)
			continue
		}
		name, ok := files[c.module]
		if !ok {
			name = "LICENSE"
		}
		want, err := os.ReadFile(filepath.Join(goTool(t, "list", "-m", "-f", "{{.Dir}}", c.module), name))
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("licenses/%s differs from %s of %s", c.file, name, c.module)
		}
		if !strings.Contains(string(report), "| "+c.module+" | "+c.license+" |") {
			t.Errorf("%s: license %s is not the one of THIRD_PARTY_LICENSES.md", c.module, c.license)
		}
	}
	if std != 1 {
		t.Errorf("%d entries of the Go standard library, want 1", std)
	}
	if len(listed) != len(linked) {
		t.Errorf("listed %v, linked into aldap-web %v", listed, slices.Sorted(maps.Keys(linked)))
	}
}
