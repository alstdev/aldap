package store

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func testHalves(t *testing.T) (h1, h2 []byte) {
	t.Helper()
	return mustHalf(t), mustHalf(t)
}

func mustHalf(t *testing.T) []byte {
	t.Helper()
	text, err := NewHalf()
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseHalf(text)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// newStore initializes a store in a fresh directory and opens it unlocked.
func newStore(t *testing.T) (s *Store, dir string, h1, h2 []byte) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "store")
	h1, h2 = testHalves(t)
	if err := Init(dir, h1, h2); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s = mustOpen(t, dir)
	if err := s.Unlock(h1, h2); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	return s, dir, h1, h2
}

func mustOpen(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// TestStore_ReadAfterRestart covers TESTING 52 (first half).
func TestStore_ReadAfterRestart(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.Put(BucketBlocks, "k1", []byte("value one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := mustOpen(t, dir)
	if !s2.Locked() {
		t.Fatal("a freshly opened store must be locked")
	}
	if _, err := s2.Get(BucketBlocks, "k1"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get while locked = %v", err)
	}
	if keys, err := s2.Keys(BucketBlocks); err != nil || len(keys) != 1 || keys[0] != "k1" {
		t.Fatalf("Keys while locked = %v, %v", keys, err)
	}
	if err := s2.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	got, err := s2.Get(BucketBlocks, "k1")
	if err != nil || string(got) != "value one" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if s2.ID() != s.ID() || len(s2.ID()) != 32 || s2.Schema() != SchemaVersion || s2.Dir() != dir {
		t.Fatalf("identity changed: %s %s %d", s.ID(), s2.ID(), s2.Schema())
	}
}

// TestStore_SecondProcess covers TESTING 52 (second half): the file lock
// refuses a second owner (flock works per open file, also in one process).
func TestStore_SecondProcess(t *testing.T) {
	t.Parallel()
	_, dir, _, _ := newStore(t)
	if _, err := Open(dir); !errors.Is(err, ErrInUse) {
		t.Fatalf("second Open = %v, want ErrInUse", err)
	}
}

// TestStore_WrongKeyVersusDamage covers TESTING 53.
func TestStore_WrongKeyVersusDamage(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	secretValue := []byte("reason-text-that-must-not-leak")
	if err := s.Put(BucketBlocks, "acct", secretValue); err != nil {
		t.Fatal(err)
	}
	var sealed, wrapped []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		sealed = bytes.Clone(tx.Bucket([]byte(BucketBlocks)).Get([]byte("acct")))
		wrapped = bytes.Clone(tx.Bucket(bucketMeta).Get(keyDEK))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// A wrong half: "wrong key".
	s2 := mustOpen(t, dir)
	other := mustHalf(t)
	errWrong := s2.Unlock(h1, other)
	if !errors.Is(errWrong, ErrWrongKey) {
		t.Fatalf("wrong half = %v", errWrong)
	}
	if err := s2.Unlock(other, h2); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong first half = %v", err)
	}
	if err := s2.Unlock(h1[:10], h2); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("short half = %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}

	// A damaged byte of a record: "damaged".
	flip(t, filepath.Join(dir, VaultFile), sealed)
	s3 := mustOpen(t, dir)
	if err := s3.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	_, errDamaged := s3.Get(BucketBlocks, "acct")
	if !errors.Is(errDamaged, ErrCorrupted) {
		t.Fatalf("damaged record = %v", errDamaged)
	}
	if err := s3.ForEach(BucketBlocks, func(string, []byte) error { return nil }); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("ForEach over damaged record = %v", err)
	}
	if err := s3.Close(); err != nil {
		t.Fatal(err)
	}

	// A damaged byte of the header: "damaged", not "wrong key".
	flip(t, filepath.Join(dir, VaultFile), wrapped)
	_, errHeader := Open(dir)
	if !errors.Is(errHeader, ErrCorrupted) {
		t.Fatalf("damaged header = %v", errHeader)
	}

	for _, err := range []error{errWrong, errDamaged, errHeader} {
		if strings.Contains(err.Error(), string(secretValue)) {
			t.Errorf("error %q reveals the record", err)
		}
	}
	if errWrong.Error() == errDamaged.Error() || ErrWrongKey.Error() == ErrCorrupted.Error() {
		t.Error("wrong key and damage read the same")
	}
}

// flip changes the last byte of every copy of marker in the file (bbolt
// writes pages copy-on-write, so freed pages may hold an older copy).
func flip(t *testing.T, path string, marker []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := bytes.Index(data, marker); i >= 0; {
		data[i+len(marker)-1] ^= 0x5a
		n++
		j := bytes.Index(data[i+1:], marker)
		if j < 0 {
			break
		}
		i += 1 + j
	}
	if n == 0 {
		t.Fatal("marker not found")
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStore_MovedRecord covers TESTING 54: a value copied to another key
// or bucket does not open.
func TestStore_MovedRecord(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	if err := s.Put(BucketBlocks, "alice", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		v := bytes.Clone(tx.Bucket([]byte(BucketBlocks)).Get([]byte("alice")))
		if err := tx.Bucket([]byte(BucketBlocks)).Put([]byte("bob"), v); err != nil {
			return err
		}
		other, err := tx.CreateBucketIfNotExists([]byte("other"))
		if err != nil {
			return err
		}
		return other.Put([]byte("alice"), v)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(BucketBlocks, "bob"); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("value under another key = %v", err)
	}
	if _, err := s.Get("other", "alice"); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("value in another bucket = %v", err)
	}
	if v, err := s.Get(BucketBlocks, "alice"); err != nil || string(v) != "v" {
		t.Fatalf("original = %q, %v", v, err)
	}
}

// TestStore_AnotherStoreKey: a value of one store does not open in another.
func TestStore_AnotherStoreKey(t *testing.T) {
	t.Parallel()
	a, _, _, _ := newStore(t)
	b, _, _, _ := newStore(t)
	if err := a.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	var v []byte
	_ = a.db.View(func(tx *bolt.Tx) error { v = bytes.Clone(tx.Bucket([]byte(BucketBlocks)).Get([]byte("k"))); return nil })
	if err := b.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(BucketBlocks)).Put([]byte("k"), v) }); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(BucketBlocks, "k"); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("foreign value = %v", err)
	}
}

// TestInit_NoOverwrite covers TESTING 55 for the store file.
func TestInit_NoOverwrite(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir, h1, h2); !errors.Is(err, ErrExists) {
		t.Fatalf("second Init = %v", err)
	}
	s2 := mustOpen(t, dir)
	if err := s2.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(BucketBlocks, "k"); err != nil || string(v) != "v" {
		t.Fatalf("data after refused Init = %q, %v", v, err)
	}
}

func TestInit_Errors(t *testing.T) {
	t.Parallel()
	h1, h2 := testHalves(t)
	dir := filepath.Join(t.TempDir(), "s")
	if err := Init(dir, h1[:31], h2); err == nil {
		t.Fatal("short half1 accepted")
	}
	if err := Init(dir, h1, nil); err == nil {
		t.Fatal("empty half2 accepted")
	}
	open := t.TempDir()
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Init(open, h1, h2); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Init in 0755 dir = %v", err)
	}
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(file, h1, h2); err == nil {
		t.Fatal("Init over a file accepted")
	}
}

func TestOpen_Errors(t *testing.T) {
	t.Parallel()
	empty := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(empty); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Open empty = %v", err)
	}
	if _, err := os.Stat(filepath.Join(empty, VaultFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Open created a store file")
	}
	if _, err := Open(filepath.Join(empty, "missing")); err == nil {
		t.Fatal("Open of a missing directory succeeded")
	}

	s, dir, _, _ := newStore(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, VaultFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Open with 0644 file = %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, VaultFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Open with 0750 dir = %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	garbage := filepath.Join(t.TempDir(), "g")
	if err := os.Mkdir(garbage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(garbage, VaultFile), bytes.Repeat([]byte("x"), 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(garbage); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("Open of garbage = %v", err)
	}
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Mkdir(link, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(link, VaultFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("Open of a directory named vault.db = %v", err)
	}
}

// TestOpen_ForeignBolt: a bbolt file without the header is not a store.
func TestOpen_ForeignBolt(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(dir, VaultFile), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("Open of a foreign bbolt file = %v", err)
	}
}

func TestOpen_Schema(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	setSchema := func(v uint32) {
		t.Helper()
		db, err := bolt.Open(filepath.Join(dir, VaultFile), 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Update(func(tx *bolt.Tx) error {
			h, err := readHeader(tx)
			if err != nil {
				return err
			}
			h.schema = v
			return h.write(tx)
		}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	setSchema(SchemaVersion + 1)
	if _, err := Open(dir); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("newer schema = %v", err)
	}
	setSchema(0)
	s2 := mustOpen(t, dir)
	if s2.Schema() != SchemaVersion {
		t.Fatalf("schema after migration = %d", s2.Schema())
	}
	if err := s2.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(BucketBlocks, "k"); err != nil || string(v) != "v" {
		t.Fatalf("data after migration = %q, %v", v, err)
	}
}

func TestStore_LockedAndMissing(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if _, err := s.Get(BucketBlocks, "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing = %v", err)
	}
	if _, err := s.Get("nobucket", "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing bucket = %v", err)
	}
	if err := s.Delete(BucketBlocks, "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v", err)
	}
	if err := s.Put(BucketBlocks, "", []byte("v")); err == nil {
		t.Fatal("empty key accepted")
	}
	if err := s.Put("newbucket", "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if keys, err := s.Keys("nobucket"); err != nil || len(keys) != 0 {
		t.Fatalf("Keys of missing bucket = %v, %v", keys, err)
	}
	if err := s.ForEach("nobucket", func(string, []byte) error { return errors.New("called") }); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("newbucket", "k"); err != nil {
		t.Fatal(err)
	}
	// DeleteMany removes the listed keys in one write and skips the
	// missing ones and a missing bucket.
	for _, k := range []string{"a", "b", "c"} {
		if err := s.Put("many", k, []byte("v")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteMany("many", []string{"a", "c", "none"}); err != nil {
		t.Fatal(err)
	}
	if keys, err := s.Keys("many"); err != nil || len(keys) != 1 || keys[0] != "b" {
		t.Fatalf("Keys after DeleteMany = %v, %v", keys, err)
	}
	if err := s.DeleteMany("nobucket", []string{"a"}); err != nil {
		t.Fatalf("DeleteMany of a missing bucket = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	locked := mustOpen(t, dir)
	for name, err := range map[string]error{
		"put":        locked.Put(BucketBlocks, "k", nil),
		"delete":     locked.Delete(BucketBlocks, "k"),
		"deletemany": locked.DeleteMany(BucketBlocks, []string{"k"}),
		"foreach":    locked.ForEach(BucketBlocks, func(string, []byte) error { return nil }),
	} {
		if !errors.Is(err, ErrLocked) {
			t.Errorf("%s while locked = %v", name, err)
		}
	}
	if err := locked.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	// Unlocking again checks the key without changing the state.
	if err := locked.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if err := locked.Unlock(h2, h1); !errors.Is(err, ErrWrongKey) || locked.Locked() {
		t.Fatalf("wrong key on an unlocked store = %v, locked=%v", err, locked.Locked())
	}
}

func TestStore_PanicIsDamage(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	if err := s.view(func(*bolt.Tx) error { panic("bad page") }); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("view panic = %v", err)
	}
	if err := s.update(func(*bolt.Tx) error { panic("bad page") }); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("update panic = %v", err)
	}
}

// TestBackup_UnderLoad covers TESTING 56 (first half): a backup taken
// while records are written opens with the same halves.
func TestBackup_UnderLoad(t *testing.T) {
	t.Parallel()
	s, _, h1, h2 := newStore(t)
	for i := range 50 {
		if err := s.Put(BucketBlocks, fmt.Sprintf("before-%03d", i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(BucketReplica, "app", []byte("copy")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			if err := s.Put(BucketBlocks, fmt.Sprintf("during-%06d", i), bytes.Repeat([]byte("y"), 200)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var buf bytes.Buffer
	err := s.Backup(context.Background(), &buf)
	cancel()
	wg.Wait()
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(restored, 0o700); err != nil {
		t.Fatal(err)
	}
	extract(t, &buf, restored)
	r := mustOpen(t, restored)
	if r.ID() != s.ID() {
		t.Fatal("backup has another store id")
	}
	if err := r.Unlock(h1, h2); err != nil {
		t.Fatalf("Unlock backup: %v", err)
	}
	n := 0
	if err := r.ForEach(BucketBlocks, func(k string, _ []byte) error {
		if strings.HasPrefix(k, "before-") {
			n++
		}
		return nil
	}); err != nil {
		t.Fatalf("ForEach backup: %v", err)
	}
	if n != 50 {
		t.Fatalf("backup has %d of 50 records", n)
	}
	if v, err := r.Get(BucketReplica, "app"); err != nil || string(v) != "copy" {
		t.Fatalf("backup replica record = %q, %v", v, err)
	}
	if err := s.Backup(ctx, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("Backup with canceled context = %v", err)
	}
}

func extract(t *testing.T, r io.Reader, dir string) {
	t.Helper()
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if (h.Name != VaultFile && h.Name != ReplicaFile && h.Name != DirectoryFile) || h.Mode != 0o600 {
			t.Fatalf("unexpected entry %s %o", h.Name, h.Mode)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, h.Name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRekey_KeepsData covers TESTING 56 (second half).
func TestRekey_KeepsData(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("unchanged")); err != nil {
		t.Fatal(err)
	}
	var before []byte
	_ = s.db.View(func(tx *bolt.Tx) error {
		before = bytes.Clone(tx.Bucket([]byte(BucketBlocks)).Get([]byte("k")))
		return nil
	})
	n1, n2 := testHalves(t)
	if err := s.Rekey(n1, h2, n1, n2); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("Rekey with wrong old key = %v", err)
	}
	if err := s.Rekey(h1, h2, n1[:5], n2); err == nil {
		t.Fatal("short new half accepted")
	}
	if err := s.Rekey(h1, h2, n1, n2[:5]); err == nil {
		t.Fatal("short new half2 accepted")
	}
	if err := s.Rekey(h1, h2, n1, n2); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	var after []byte
	_ = s.db.View(func(tx *bolt.Tx) error {
		after = bytes.Clone(tx.Bucket([]byte(BucketBlocks)).Get([]byte("k")))
		return nil
	})
	if !bytes.Equal(before, after) {
		t.Fatal("rekey re-encrypted a record")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r := mustOpen(t, dir)
	if err := r.Unlock(h1, h2); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("old key after rekey = %v", err)
	}
	if err := r.Unlock(n1, n2); err != nil {
		t.Fatalf("new key: %v", err)
	}
	if v, err := r.Get(BucketBlocks, "k"); err != nil || string(v) != "unchanged" {
		t.Fatalf("data after rekey = %q, %v", v, err)
	}
}

func TestParseHalf(t *testing.T) {
	t.Parallel()
	good, err := NewHalf()
	if err != nil {
		t.Fatal(err)
	}
	if good[len(good)-1] != '\n' {
		t.Fatal("NewHalf without trailing newline")
	}
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"generated", string(good), true},
		{"blanks", "  " + strings.TrimSpace(string(good)) + " \r\n", true},
		{"short", "AAAA", false},
		{"no_padding", strings.TrimRight(strings.TrimSpace(string(good)), "="), false},
		{"url_alphabet", strings.Repeat("-_", 22) + "AA==", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, err := ParseHalf([]byte(tt.in))
			if (err == nil) != tt.ok {
				t.Fatalf("ParseHalf = %v", err)
			}
			if err != nil && strings.Contains(err.Error(), tt.in) && tt.in != "" {
				t.Fatal("error reveals the input")
			}
			if tt.ok && len(h) != HalfBytes {
				t.Fatalf("len = %d", len(h))
			}
		})
	}
	if !IsKeyError(fmt.Errorf("x: %w", ErrWrongKey)) || IsKeyError(ErrCorrupted) {
		t.Fatal("IsKeyError")
	}
}

// TestUpdate_OneTransaction: Update stores and removes records in one
// transaction, and a locked store refuses it.
func TestUpdate_OneTransaction(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	if err := s.PutMany(BucketConsoleConfig, map[string][]byte{"value/a": []byte("1"), "draft/x": []byte("d")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(BucketConsoleConfig, map[string][]byte{"value/b": []byte("2"), "value/a": []byte("3")}, []string{"draft/x", "value/a", "absent"}); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	if err := s.ForEach(BucketConsoleConfig, func(k string, v []byte) error {
		got[k] = string(v)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["value/a"] != "3" || got["value/b"] != "2" {
		t.Errorf("records = %v", got)
	}
	if err := s.Update(BucketConsoleConfig, map[string][]byte{"": []byte("x")}, nil); err == nil {
		t.Error("an empty key is stored")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(BucketConsoleConfig, nil, []string{"value/a"}); err == nil {
		t.Error("a closed store is changed")
	}
}
