//go:build unix

package breached

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"aldap/internal/secret"
)

// TestStage38d_CAFileKind: a CA file that is a pipe is refused at once: the
// download of the lists does not wait for a writer.
func TestStage38d_CAFileKind(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "ca.pem")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := NewClient(ClientOptions{CAFile: pipe})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, secret.ErrNotRegular) {
			t.Errorf("a pipe as the CA file: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call waits for a writer of the pipe")
	}
}
