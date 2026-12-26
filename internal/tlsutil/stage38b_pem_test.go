//go:build unix

package tlsutil

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"aldap/internal/secret"
)

// TestStage38b_PEMFileKind: the files of a CA are regular files of a bounded
// size: a pipe is refused at once and a huge file is not read into memory.
func TestStage38b_PEMFileKind(t *testing.T) {
	dir := t.TempDir()
	pipe, huge := filepath.Join(dir, CACertFile), filepath.Join(dir, "huge.pem")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	f, err := os.Create(huge)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(secret.MaxPEMBytes+1), f.Close()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		read func() error
		want error
	}{
		{"client CA, a pipe", func() error { _, err := LoadCertPool(pipe); return err }, secret.ErrNotRegular},
		{"client CA, a huge file", func() error { _, err := LoadCertPool(huge); return err }, secret.ErrTooLarge},
		{"built-in CA, a pipe", func() error { _, err := LoadCA(dir); return err }, secret.ErrNotRegular},
		{"certificate, a pipe", func() error { _, err := LoadServerCert(pipe, huge); return err }, secret.ErrNotRegular},
		{"certificate, a huge file", func() error { _, err := LoadServerCert(huge, pipe); return err }, secret.ErrTooLarge},
	} {
		done := make(chan error, 1)
		go func() { done <- c.read() }()
		select {
		case err := <-done:
			if !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", c.name, err, c.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the call waits for a writer of the pipe", c.name)
		}
	}
}
