package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// TestReplicaFile_CreatedAndSealed covers SPEC §16.1, §17.1: replica.db
// is created (0600) by the first Open, its records are sealed with the
// store key and survive a restart; Init creates vault.db only.
func TestReplicaFile_CreatedAndSealed(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := testHalves(t)
	if err := Init(dir, h1, h2); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ReplicaFile)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init created %s: %v", ReplicaFile, err)
	}
	s := mustOpen(t, dir)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Open did not create %s: %v", ReplicaFile, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode %04o, want 0600", ReplicaFile, fi.Mode().Perm())
	}
	if err := s.Put(BucketReplica, "app", []byte("copy of app")); !errors.Is(err, ErrLocked) {
		t.Fatalf("Put while locked = %v, want ErrLocked", err)
	}
	if err := s.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(BucketReplica, "app", []byte("copy of app")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(BucketBlocks, "app"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replica record visible in vault.db: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The value on disk is sealed: the plaintext does not appear.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("copy of app")) {
		t.Fatal("replica.db holds the plaintext")
	}
	s2 := mustOpen(t, dir)
	if err := s2.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(BucketReplica, "app"); err != nil || string(v) != "copy of app" {
		t.Fatalf("after restart = %q, %v", v, err)
	}
	if keys, err := s2.Keys(BucketReplica); err != nil || len(keys) != 1 || keys[0] != "app" {
		t.Fatalf("Keys = %v, %v", keys, err)
	}
	if err := s2.Delete(BucketReplica, "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Get(BucketReplica, "app"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after Delete = %v", err)
	}
}

// TestReplicaFile_MovedRecordDoesNotOpen: a sealed value copied from
// vault.db into replica.db (or under another profile) fails the check.
func TestReplicaFile_MovedRecordDoesNotOpen(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	if err := s.Put(BucketBlocks, "app", []byte("block")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(BucketReplica, "app", []byte("copy")); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := s.view(func(tx *bolt.Tx) error {
		sealed = append([]byte(nil), tx.Bucket([]byte(BucketBlocks)).Get([]byte("app"))...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.updateIn(BucketReplica, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(BucketReplica))
		if err := b.Put([]byte("app"), sealed); err != nil {
			return err
		}
		return b.Put([]byte("other"), sealed)
	}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"app", "other"} {
		if _, err := s.Get(BucketReplica, k); !errors.Is(err, ErrCorrupted) {
			t.Errorf("moved record %s = %v, want ErrCorrupted", k, err)
		}
	}
}

// TestReplicaFile_Refused: a replica.db that others can read, that is not
// a regular file or that is damaged stops the start with its name; it is
// never replaced.
func TestReplicaFile_Refused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T, path string)
		want  error
	}{
		{"mode", func(t *testing.T, path string) {
			t.Helper()
			if runtime.GOOS == "windows" {
				t.Skip("file modes are not checked on Windows")
			}
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}, ErrPermissions},
		{"damaged", func(t *testing.T, path string) {
			t.Helper()
			if err := os.WriteFile(path, []byte("not a bbolt file, just text long enough to be read as one page"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, ErrCorrupted},
		{"directory", func(t *testing.T, path string) {
			t.Helper()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, ErrCorrupted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, dir, _, _ := newStore(t)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, ReplicaFile)
			tt.setup(t, path)
			before, _ := os.ReadFile(path) // a directory reads as nothing
			_, err := Open(dir)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Open = %v, want %v", err, tt.want)
			}
			after, _ := os.ReadFile(path) // a directory reads as nothing
			if string(before) != string(after) {
				t.Fatal("Open changed the refused replica.db")
			}
		})
	}
}

// TestMigrate_AddsAdmins: a schema 1 store gains the admins bucket and
// keeps its records.
func TestMigrate_AddsAdmins(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := s.update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket([]byte(BucketAdmins)); err != nil {
			return err
		}
		s.hdr.schema = 1
		return s.hdr.write(tx)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := mustOpen(t, dir)
	if s2.Schema() != SchemaVersion {
		t.Fatalf("schema = %d", s2.Schema())
	}
	if err := s2.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(BucketBlocks, "k"); err != nil || string(v) != "v" {
		t.Fatalf("record after migration = %q, %v", v, err)
	}
	if err := s2.view(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(BucketAdmins)) == nil {
			return errors.New("no admins bucket")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestStore_ReplaceBucket: the new set replaces the old one completely,
// in both files; an empty key and a locked store change nothing.
func TestStore_ReplaceBucket(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	for _, bucket := range []string{BucketAdmins, BucketReplica} {
		if err := s.ReplaceBucket(bucket, map[string][]byte{"a": []byte("1"), "b": []byte("2")}); err != nil {
			t.Fatal(err)
		}
		if err := s.ReplaceBucket(bucket, map[string][]byte{"b": []byte("3"), "c": []byte("4")}); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		if err := s.ForEach(bucket, func(k string, v []byte) error { got[k] = string(v); return nil }); err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got["b"] != "3" || got["c"] != "4" {
			t.Fatalf("%s after replace = %v", bucket, got)
		}
		if err := s.ReplaceBucket(bucket, map[string][]byte{"": []byte("x"), "d": []byte("5")}); err == nil {
			t.Fatalf("%s: empty key accepted", bucket)
		}
		if keys, err := s.Keys(bucket); err != nil || len(keys) != 2 {
			t.Fatalf("%s after a refused replace: %v %v", bucket, keys, err)
		}
		if err := s.ReplaceBucket(bucket, nil); err != nil {
			t.Fatal(err)
		}
		if keys, err := s.Keys(bucket); err != nil || len(keys) != 0 {
			t.Fatalf("%s emptied: %v %v", bucket, keys, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	locked := mustOpen(t, dir)
	if err := locked.ReplaceBucket(BucketAdmins, map[string][]byte{"a": []byte("1")}); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked store = %v", err)
	}
	if err := locked.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if keys, err := locked.Keys(BucketAdmins); err != nil || len(keys) != 0 {
		t.Fatalf("after the locked replace: %v %v", keys, err)
	}
}
