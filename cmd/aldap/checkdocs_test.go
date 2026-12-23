package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCheckDocs_ProductName is TESTING.md 427 for the documents:
// scripts/check-docs.sh finds the old name of the product in a current
// document and leaves code, the name of the console, the names of headers
// and the documents that are history alone (SPEC §41.6).
func TestCheckDocs_ProductName(t *testing.T) {
	t.Parallel()
	for _, bin := range []string{"bash", "git", "awk"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available", bin)
		}
	}
	const allowed = "Insigno ALDAP signs with X-ALDAP-Signature.\n`ALDAP` in code\n\n```\n# ALDAP\n```\n"
	for name, tc := range map[string]struct {
		file, text, want string
	}{
		"allowed":        {"docs/a.md", allowed, ""},
		"history":        {"docs/DECISIONS.md", "ALDAP\n", ""},
		"changelog":      {"CHANGELOG.md", "ALDAP\n", ""},
		"document":       {"docs/a.md", allowed + "The ALDAP service\n", "docs/a.md:7: old name ALDAP\n"},
		"readme":         {"README.md", "# ALDAP\n", "README.md:1: old name ALDAP\n"},
		"beside allowed": {"SPEC.md", "Insigno ALDAP, ALDAP\n", "SPEC.md:1: old name ALDAP\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, filepath.FromSlash(tc.file))
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
				if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			out, err := exec.CommandContext(t.Context(), "bash", repoPath(t, "scripts", "check-docs.sh"), dir).CombinedOutput()
			if string(out) != tc.want || (err == nil) != (tc.want == "") {
				t.Errorf("%v\n%s\nwant %q", err, out, tc.want)
			}
		})
	}
}
