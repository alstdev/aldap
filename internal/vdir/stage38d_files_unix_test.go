//go:build unix

package vdir

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"aldap/internal/secret"
)

// TestStage38d_MockFileBounded: the file of invented users is a regular
// file of a bounded size: a pipe is refused at once, and a huge file is not
// read into memory.
func TestStage38d_MockFileBounded(t *testing.T) {
	for _, ext := range []string{".toml", ".csv"} {
		dir := t.TempDir()
		pipe, huge := filepath.Join(dir, "pipe"+ext), filepath.Join(dir, "huge"+ext)
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Skip(err)
		}
		if err := os.WriteFile(huge, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(huge, MaxMockBytes+1); err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]error{pipe: secret.ErrNotRegular, huge: secret.ErrTooLarge} {
			done := make(chan error, 1)
			go func() {
				_, err := LoadMock(path, "dc=example,dc=org")
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, want) || !errors.Is(err, ErrMockFile) {
					t.Errorf("%s: %v, want %v", filepath.Base(path), err, want)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: the call waits for the file", filepath.Base(path))
			}
		}
	}
	if _, err := ReadMock("/nonexistent/users.txt"); !errors.Is(err, ErrMockFile) || errors.Is(err, os.ErrNotExist) {
		t.Errorf("another extension: %v", err)
	}
}
