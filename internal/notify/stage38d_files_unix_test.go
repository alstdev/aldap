//go:build unix

package notify

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"aldap/internal/secret"
)

// TestStage38d_TemplateDirBounded: the templates of a channel are regular
// files of a bounded size and number: a pipe is refused at once, and a huge
// file is not read into memory.
func TestStage38d_TemplateDirBounded(t *testing.T) {
	write := func(t *testing.T, path string, size int) {
		t.Helper()
		if err := os.WriteFile(path, bytes.Repeat([]byte("x"), size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		make func(t *testing.T, dir string)
		want error
		fail bool
	}{
		"of the largest size": {make: func(t *testing.T, dir string) {
			t.Helper()
			write(t, filepath.Join(dir, "default.tmpl"), MaxTemplateBytes)
		}},
		"another file": {make: func(t *testing.T, dir string) {
			t.Helper()
			write(t, filepath.Join(dir, "notes.txt"), 2*MaxTemplateBytes)
		}},
		"too large": {make: func(t *testing.T, dir string) {
			t.Helper()
			write(t, filepath.Join(dir, "default.tmpl"), MaxTemplateBytes+1)
		}, want: secret.ErrTooLarge, fail: true},
		"a pipe": {make: func(t *testing.T, dir string) {
			t.Helper()
			if err := syscall.Mkfifo(filepath.Join(dir, "default.tmpl"), 0o600); err != nil {
				t.Skip(err)
			}
		}, want: secret.ErrNotRegular, fail: true},
		"an endless device": {make: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.Symlink("/dev/zero", filepath.Join(dir, "default.tmpl")); err != nil {
				t.Skip(err)
			}
		}, want: secret.ErrNotRegular, fail: true},
		"too many": {make: func(t *testing.T, dir string) {
			t.Helper()
			for i := range MaxTemplates + 1 {
				write(t, filepath.Join(dir, fmt.Sprintf("kind%03d.tmpl", i)), 1)
			}
		}, fail: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tc.make(t, dir)
			done := make(chan error, 1)
			go func() {
				_, err := loadTemplates(dir, "", "")
				done <- err
			}()
			select {
			case err := <-done:
				if (err != nil) != tc.fail || tc.want != nil && !errors.Is(err, tc.want) {
					t.Errorf("answer: %v, want %v", err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the channel waits for the file")
			}
		})
	}
}
