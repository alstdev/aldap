package licenses

import (
	"context"
	"io/fs"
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

// goTool runs the go command with env added and returns its output.
func goTool(t *testing.T, env []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// licenseNames are the names of license files, as the modules name them.
var licenseNames = []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"}

// source is the license file of the code of one linked package.
type source struct {
	module, dir, file string
	// notice is the NOTICE file next to it; empty without one.
	notice string
}

// linked finds, for every third-party package linked into a binary built
// for goos, the nearest license file of its module: the parts the
// binary must list.
func linked(t *testing.T, goos, cmd string) map[string]source {
	t.Helper()
	main := goTool(t, nil, "list", "-m")
	out := goTool(t, []string{"GOOS=" + goos}, "list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Dir}}{{end}}\t{{.Dir}}", main+"/"+cmd)
	parts := map[string]source{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[0] == "" || f[0] == main {
			continue
		}
		module, root, dir := f[0], f[1], f[2]
		for {
			var s *source
			for _, n := range licenseNames {
				if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
					rel, err := filepath.Rel(root, dir)
					if err != nil {
						t.Fatal(err)
					}
					s = &source{module: module, dir: filepath.ToSlash(rel), file: filepath.Join(dir, n)}
					if rel == "." {
						s.dir = ""
					}
					if _, err := os.Stat(filepath.Join(dir, "NOTICE")); err == nil {
						s.notice = filepath.Join(dir, "NOTICE")
					}
					break
				}
			}
			if s != nil {
				parts[Part{Module: s.module, Dir: s.dir}.Name()] = *s
				break
			}
			if dir == root || len(dir) <= len(root) {
				t.Fatalf("%s: package %s has no license file", cmd, line)
			}
			dir = filepath.Dir(dir)
		}
	}
	return parts
}

// TestLicenses_OwnText: the license shown for the program is the LICENSE
// file of the project, and its identifier is the one the file names.
func TestLicenses_OwnText(t *testing.T) {
	t.Parallel()
	want, err := os.ReadFile("../../LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	got := Own.Text()
	if got != string(want) {
		t.Error("texts/aldap.txt differs from LICENSE")
	}
	if !strings.HasPrefix(got, Own.License+" License") {
		t.Errorf("LICENSE does not start with %q", Own.License+" License")
	}
	if c := Copyright(got); !regexp.MustCompile(`^Copyright \(c\) \d{4} `).MatchString(c) {
		t.Errorf("copyright line %q", c)
	}
	if Copyright("no such line") != "" {
		t.Error("a text without a copyright line gave one")
	}
	if (Part{file: "none.txt"}).Text() != "" || (Part{}).Notice() != "" {
		t.Error("a missing text is not empty")
	}
}

// TestLicenses_CoverBinaries: the parts of aldap-web and of aldapctl, on
// every release platform, are exactly the license files of the code
// linked into them and the Go standard library; every text and NOTICE is
// the file of its source, unchanged; every identifier is the one of
// THIRD_PARTY_LICENSES.md.
func TestLicenses_CoverBinaries(t *testing.T) {
	t.Parallel()
	report, err := os.ReadFile("../../THIRD_PARTY_LICENSES.md")
	if err != nil {
		t.Fatal(err)
	}
	goLicense, err := os.ReadFile(filepath.Join(goTool(t, nil, "env", "GOROOT"), "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd, goos string
		parts     []Part
	}{
		{"cmd/aldap-web", "linux", Web()},
		{"cmd/aldapctl", "linux", Ctl("linux")},
		{"cmd/aldapctl", "windows", Ctl("windows")},
	} {
		t.Run(tc.cmd+"/"+tc.goos, func(t *testing.T) {
			t.Parallel()
			want := linked(t, tc.goos, tc.cmd)
			std := 0
			var listed []string
			for _, p := range tc.parts {
				if p.Std() {
					std++
					if p.Text() != string(goLicense) || p.Notice() != "" {
						t.Errorf("texts/%s differs from the LICENSE of Go", p.file)
					}
					continue
				}
				listed = append(listed, p.Name())
				s, ok := want[p.Name()]
				if !ok {
					t.Errorf("%s is listed but not linked into %s", p.Name(), tc.cmd)
					continue
				}
				src := p.src
				if src == "" {
					src = "LICENSE"
				}
				if filepath.Base(s.file) != src {
					t.Errorf("%s: the license file is %s, the part names %s", p.Name(), filepath.Base(s.file), src)
				}
				for _, c := range []struct{ got, file, what string }{{p.Text(), s.file, "license"}, {p.Notice(), s.notice, "NOTICE"}} {
					wantText := ""
					if c.file != "" {
						b, err := os.ReadFile(c.file)
						if err != nil {
							t.Fatal(err)
						}
						wantText = string(b)
					}
					if c.got != wantText {
						t.Errorf("%s: the %s text differs from %s", p.Name(), c.what, c.file)
					}
				}
				if !reportHas(string(report), p.Name(), p.License) {
					t.Errorf("%s: license %s is not the one of THIRD_PARTY_LICENSES.md", p.Name(), p.License)
				}
			}
			if std != 1 || !tc.parts[len(tc.parts)-1].Std() {
				t.Errorf("%d entries of the Go standard library, want 1, the last", std)
			}
			if !slices.Equal(slices.Sorted(slices.Values(listed)), slices.Sorted(maps.Keys(want))) {
				t.Errorf("listed %v, linked into %s %v", listed, tc.cmd, slices.Sorted(maps.Keys(want)))
			}
		})
	}
}

// reportHas reports a row of THIRD_PARTY_LICENSES.md for a package of
// the part with the license.
func reportHas(report, name, license string) bool {
	for _, line := range strings.Split(report, "\n") {
		f := strings.Split(line, " | ")
		if len(f) < 3 {
			continue
		}
		pkg := strings.TrimPrefix(f[0], "| ")
		if (pkg == name || strings.HasPrefix(pkg, name+"/")) && f[1] == license {
			return true
		}
	}
	return false
}

// TestLicenses_NoStrayText: every embedded file is the text of a part,
// so nothing but the license files of the sources is kept there.
func TestLicenses_NoStrayText(t *testing.T) {
	t.Parallel()
	used := map[string]bool{Own.file: true}
	for _, p := range append(Web(), ctl...) {
		used[p.file] = true
		if p.notice != "" {
			used[p.notice] = true
		}
	}
	err := fs.WalkDir(texts, "texts", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !used[strings.TrimPrefix(path, "texts/")] {
			t.Errorf("%s is the text of no part", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := Ctl("darwin"); slices.ContainsFunc(got, func(p Part) bool { return p.GOOS != "" }) {
		t.Errorf("parts of another OS for darwin: %v", got)
	}
}
