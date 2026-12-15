package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// rawValue returns the sealed bytes of key in bucket as the file holds
// them.
func rawValue(t *testing.T, db *bolt.DB, bucket, key string) []byte {
	t.Helper()
	var out []byte
	if err := db.View(func(tx *bolt.Tx) error {
		out = bytes.Clone(tx.Bucket([]byte(bucket)).Get([]byte(key)))
		return nil
	}); err != nil || out == nil {
		t.Fatalf("raw %s/%s: %v", bucket, key, err)
	}
	return out
}

func fileHas(t *testing.T, path string, b []byte) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(raw, b)
}

func marker(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 2048)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return []byte(hex.EncodeToString(b))
}

// TestCompact_DeletedValueGone: a deleted value stays in the bytes of the
// file until Compact writes the file anew; then it is in neither
// vault.db nor directory.db, the records that remain open, and no copy is
// left beside the files (TESTING 235).
func TestCompact_DeletedValueGone(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(BucketPasswords, "gone", marker(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(BucketPasswords, "kept", []byte("kept value")); err != nil {
		t.Fatal(err)
	}
	if err := s.DirectoryUpdate(func(tx *DirTx) error {
		if err := tx.Put(BucketDirEntries, "gone", marker(t)); err != nil {
			return err
		}
		return tx.Put(BucketDirEntries, "kept", []byte("kept entry"))
	}); err != nil {
		t.Fatal(err)
	}
	vaultPath, dirPath := filepath.Join(dir, VaultFile), filepath.Join(dir, DirectoryFile)
	vaultRaw := rawValue(t, s.db, BucketPasswords, "gone")
	dirRaw := rawValue(t, s.ddb, BucketDirEntries, "gone")
	if err := s.Delete(BucketPasswords, "gone"); err != nil {
		t.Fatal(err)
	}
	if err := s.DirectoryUpdate(func(tx *DirTx) error { return tx.Delete(BucketDirEntries, "gone") }); err != nil {
		t.Fatal(err)
	}
	// The test means something only while the freed pages keep the bytes.
	if !fileHas(t, vaultPath, vaultRaw) || !fileHas(t, dirPath, dirRaw) {
		t.Fatal("a deleted value is not in the file before Compact")
	}
	before, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Compact(); err != nil {
		t.Fatal(err)
	}
	if fileHas(t, vaultPath, vaultRaw) || fileHas(t, dirPath, dirRaw) {
		t.Fatal("a deleted value is in the file after Compact")
	}
	after, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("vault.db was not replaced")
	}
	if after.Mode().Perm() != 0o600 {
		t.Fatalf("vault.db mode %v", after.Mode().Perm())
	}
	for _, p := range []string{vaultPath + compactSuffix, dirPath + compactSuffix} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if v, err := s.Get(BucketPasswords, "kept"); err != nil || string(v) != "kept value" {
		t.Fatalf("kept = %q, %v", v, err)
	}
	if err := s.DirectoryView(func(tx *DirTx) error {
		v, err := tx.Get(BucketDirEntries, "kept")
		if err == nil && string(v) != "kept entry" {
			t.Errorf("kept entry = %q", v)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The files written anew open again with the same key.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := mustOpen(t, dir)
	if err := s2.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if err := s2.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(BucketPasswords, "kept"); err != nil || string(v) != "kept value" {
		t.Fatalf("kept after reopen = %q, %v", v, err)
	}
}

// TestCompact_WithoutDirectory: outside standalone only vault.db is
// written anew; a copy left by an interrupted run is replaced.
func TestCompact_WithoutDirectory(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(dir, VaultFile) + compactSuffix
	if err := os.WriteFile(left, []byte("interrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Compact(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, DirectoryFile)); !os.IsNotExist(err) {
		t.Fatalf("directory.db: %v", err)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatalf("left copy: %v", err)
	}
	if v, err := s.Get(BucketBlocks, "k"); err != nil || string(v) != "v" {
		t.Fatalf("k = %q, %v", v, err)
	}
}

// TestCompact_Refused: a copy that cannot be written or cannot replace
// the file leaves the file in use and its records readable; the copy of
// the failed run is not left beside it.
func TestCompact_Refused(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, VaultFile)
	readable := func(when string) {
		t.Helper()
		if v, err := s.Get(BucketBlocks, "k"); err != nil || string(v) != "v" {
			t.Fatalf("%s: k = %q, %v", when, v, err)
		}
	}
	// The place of the copy is taken by a directory that is not empty.
	tmp := path + compactSuffix
	if err := os.MkdirAll(filepath.Join(tmp, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Compact(); err == nil {
		t.Fatal("compacted over a directory")
	}
	readable("copy not written")
	if err := os.RemoveAll(tmp); err != nil {
		t.Fatal(err)
	}
	// The file cannot be replaced: its name is taken by a directory that
	// is not empty, while the open file stays in use.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Compact(); err == nil {
		t.Fatal("replaced a directory")
	}
	readable("file not replaced")
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("the copy of the failed run: %v", err)
	}
}
