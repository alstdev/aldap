package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// stoppedReader is the client of a copy that reads nothing until resume.
type stoppedReader struct {
	started, resume chan struct{}
	buf             bytes.Buffer
}

func newStoppedReader() *stoppedReader {
	return &stoppedReader{started: make(chan struct{}), resume: make(chan struct{})}
}

func (w *stoppedReader) Write(p []byte) (int, error) {
	if w.buf.Len() == 0 {
		close(w.started)
		<-w.resume
	}
	return w.buf.Write(p)
}

// TestBackup_SlowReader: a client that does not read its copy holds
// neither the readers nor the writers of the store, nor the rewriting of
// its files; the copy it gets is whole.
func TestBackup_SlowReader(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.Put(BucketPasswords, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	w := newStoppedReader()
	backup := make(chan error, 1)
	go func() { backup <- s.Backup(context.Background(), w) }()
	<-w.started
	done := make(chan error, 1)
	go func() {
		for i := range 40 { // more than the file has room for: it grows
			if err := s.Put(BucketPasswords, "grow"+string(rune('a'+i)), make([]byte, 64<<10)); err != nil {
				done <- err
				return
			}
		}
		if err := s.Compact(); err != nil {
			done <- err
			return
		}
		_, err := s.Get(BucketPasswords, "k")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the store waits for the client of the copy")
	}
	close(w.resume)
	if err := <-backup; err != nil {
		t.Fatal(err)
	}
	if names := dirNames(t, dir); len(names) != 2 {
		t.Errorf("the store directory holds %q after a copy", names)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(restored, 0o700); err != nil {
		t.Fatal(err)
	}
	extract(t, &w.buf, restored)
	r := mustOpen(t, restored)
	if err := r.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := r.Get(BucketPasswords, "k"); err != nil || string(v) != "v" {
		t.Errorf("the restored copy: %q %v", v, err)
	}
	if _, err := r.Get(BucketPasswords, "growa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the copy holds what was written after it: %v", err)
	}
}

// TestBackup_Ends: a copy whose caller is gone ends, one that cannot be
// written says so, and neither leaves a file.
func TestBackup_Ends(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	w := newStoppedReader()
	backup := make(chan error, 1)
	go func() { backup <- s.Backup(ctx, w) }()
	<-w.started
	cancel()
	close(w.resume)
	if err := <-backup; !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled copy: %v", err)
	}
	if err := s.Backup(context.Background(), failingWriter{}); err == nil {
		t.Error("a client that is gone: no error")
	}
	if names := dirNames(t, dir); len(names) != 2 {
		t.Errorf("the store directory holds %q", names)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("gone") }

// TestOpen_RemovesLeftCopies: what a stopped core left of a copy is
// removed at the next start, and no other file.
func TestOpen_RemovesLeftCopies(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newStore(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"store-copy-123.tmp", "store-copy.tmp", "notes.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "store-copy-1.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	mustOpen(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "store-copy-123.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the left copy stays: %v", err)
	}
	for _, name := range []string{"store-copy.tmp", "notes.tmp", "store-copy-1.tmp"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestStage38d_GrowsWhileRead: a file grows while a long read goes on, so
// a check of a large log holds neither the writers nor, behind them, the
// readers of a sign-in.
func TestStage38d_GrowsWhileRead(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	if err := errors.Join(s.OpenDirectory(), s.Put(BucketPasswords, "k", []byte("v")), s.DirectoryUpdate(func(tx *DirTx) error {
		return tx.Put(BucketDirEntries, "k", []byte("v"))
	})); err != nil {
		t.Fatal(err)
	}
	reading, over := make(chan struct{}, 2), make(chan struct{})
	read := make(chan error, 2)
	hold := func(*Tx) error {
		reading <- struct{}{}
		<-over
		return nil
	}
	go func() { read <- s.DataView(hold) }()
	go func() { read <- s.DirectoryView(hold) }()
	<-reading
	<-reading
	done := make(chan error, 1)
	go func() {
		for i := range 40 {
			key, v := "grow"+string(rune('a'+i)), make([]byte, 64<<10)
			if err := errors.Join(s.Put(BucketPasswords, key, v), s.DirectoryUpdate(func(tx *DirTx) error {
				return tx.Put(BucketDirEntries, key, v)
			})); err != nil {
				done <- err
				return
			}
		}
		_, err := s.Get(BucketPasswords, "k")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the store waits for the end of a read")
	}
	close(over)
	if err := errors.Join(<-read, <-read); err != nil {
		t.Error(err)
	}
}
