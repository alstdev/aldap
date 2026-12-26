//go:build windows

package store

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestStage38b_PrivateDir: a directory Insigno creates passes its own
// check, and one of the profile of the person does not. It is a part of
// the checklist of docs/windows.md: CI does not run it.
func TestStage38b_PrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "store")
	err := SecretsDir(dir)
	if !windows.GetCurrentProcessToken().IsElevated() {
		if err == nil {
			t.Error("a directory of a person without the rights of an administrator is accepted")
		}
		t.Skip("only an elevated shell can create a private directory")
	}
	if err != nil {
		t.Fatalf("a new directory: %v", err)
	}
	file := filepath.Join(dir, "half1")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkAccess(file, nil); err != nil {
		t.Errorf("a file in it: %v", err)
	}
	if err := checkAccess(t.TempDir(), nil); err == nil {
		t.Error("a directory the person can reach is accepted")
	}
}
