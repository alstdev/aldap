package store

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestStore_LockedRefusesEveryCall: without the key no call of the store
// reads or writes a record; the keys alone are not secret (Keys).
func TestStore_LockedRefusesEveryCall(t *testing.T) {
	t.Parallel()
	open, dir, h1, h2 := newStore(t)
	if err := open.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, dir)
	rec := map[string][]byte{"k": []byte("v")}
	walk := func(string, []byte) error { return errors.New("a record of a locked store") }
	calls := map[string]func() error{
		"Get":           func() error { _, err := s.Get(BucketSettings, "k"); return err },
		"Put":           func() error { return s.Put(BucketSettings, "k", []byte("v")) },
		"PutMany":       func() error { return s.PutMany(BucketSettings, rec) },
		"ReplaceBucket": func() error { return s.ReplaceBucket(BucketSettings, rec) },
		"Update":        func() error { return s.Update(BucketSettings, rec, nil) },
		"Delete":        func() error { return s.Delete(BucketSettings, "k") },
		"DeleteMany":    func() error { return s.DeleteMany(BucketSettings, []string{"k"}) },
		"DeleteBefore":  func() error { _, err := s.DeleteBefore(BucketSettings, "z", 10); return err },
		"ForEach":       func() error { return s.ForEach(BucketSettings, walk) },
		"ForEachPrefix": func() error { return s.ForEachPrefix(BucketSettings, "k", walk) },
		"ForEachRange":  func() error { return s.ForEachRange(BucketSettings, "", "", false, walk) },
		"HasPrefix":     func() error { _, err := s.HasPrefix(BucketSettings, "k"); return err },
		"MAC":           func() error { _, err := s.MAC("label", []byte("x")); return err },
		"DataView":      func() error { return s.DataView(func(*Tx) error { return nil }) },
		"DataUpdate":    func() error { return s.DataUpdate(func(*Tx) error { return nil }) },
		"MoveKeysThen": func() error {
			_, _, err := s.MoveKeysThen([]Move{{Bucket: BucketSettings, From: "k", To: "m"}}, nil, nil)
			return err
		},
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrLocked) {
			t.Errorf("%s of a locked store: %v", name, err)
		}
	}
	if err := s.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	// Records without a key are refused, and nothing of the call is kept.
	bad := map[string][]byte{"k": []byte("v"), "": []byte("v")}
	for name, call := range map[string]func() error{
		"PutMany":       func() error { return s.PutMany(BucketSettings, bad) },
		"ReplaceBucket": func() error { return s.ReplaceBucket(BucketSettings, bad) },
		"Update":        func() error { return s.Update(BucketSettings, bad, nil) },
	} {
		if err := call(); err == nil {
			t.Errorf("%s of a record without a key was accepted", name)
		}
	}
	if err := s.PutMany(BucketSettings, nil); err != nil {
		t.Errorf("no records: %v", err)
	}
	if _, err := s.Get(BucketSettings, "k"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused call left a record: %v", err)
	}
	// A walk of a bucket that is not there finds nothing.
	for name, call := range map[string]func() error{
		"ForEach":       func() error { return s.ForEach("none", walk) },
		"ForEachPrefix": func() error { return s.ForEachPrefix("none", "k", walk) },
	} {
		if err := call(); err != nil {
			t.Errorf("%s of a missing bucket: %v", name, err)
		}
	}
}

// TestDirectoryExists: a file, no file and a path that cannot be looked at.
func TestDirectoryExists(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newDirStore(t)
	if ok, err := DirectoryExists(dir); err != nil || !ok {
		t.Errorf("with directory.db: %v, %v", ok, err)
	}
	if ok, err := DirectoryExists(t.TempDir()); err != nil || ok {
		t.Errorf("without it: %v, %v", ok, err)
	}
	if _, err := DirectoryExists(filepath.Join(dir, VaultFile)); err == nil {
		t.Error("a file taken for the directory of a store")
	}
	if !s.HasDirectory() {
		t.Error("the directory is not open")
	}
}
