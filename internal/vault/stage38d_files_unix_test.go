//go:build unix

package vault

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"aldap/internal/secret"
)

// TestStage38d_BreachedFileKind: a list that is a pipe is refused at once: the
// core does not wait for a writer.
func TestStage38d_BreachedFileKind(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "list.txt")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadBreached(pipe)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, secret.ErrNotRegular) {
			t.Errorf("a pipe as the list: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call waits for a writer of the pipe")
	}
}
