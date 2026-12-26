package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// newDirStore is newStore with the own directory open.
func newDirStore(t *testing.T) (s *Store, dir string, h1, h2 []byte) {
	t.Helper()
	s, dir, h1, h2 = newStore(t)
	if err := s.OpenDirectory(); err != nil {
		t.Fatalf("OpenDirectory: %v", err)
	}
	return s, dir, h1, h2
}

func dirPut(t *testing.T, s *Store, bucket, key, value string) {
	t.Helper()
	if err := s.DirectoryUpdate(func(tx *DirTx) error { return tx.Put(bucket, key, []byte(value)) }); err != nil {
		t.Fatalf("Put %s/%s: %v", bucket, key, err)
	}
}

func dirGet(s *Store, bucket, key string) (string, error) {
	var out []byte
	err := s.DirectoryView(func(tx *DirTx) error {
		v, err := tx.Get(bucket, key)
		out = v
		return err
	})
	return string(out), err
}

// TestDirectory_NotOpenedByOpen covers SPEC §25.1: Open and every use of
// the store outside the standalone mode leave directory.db alone.
func TestDirectory_NotOpenedByOpen(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newStore(t)
	if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(context.Background(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := DirectoryExists(dir); ok || err != nil {
		t.Fatalf("DirectoryExists = %v, %v; want no file", ok, err)
	}
	if s.HasDirectory() {
		t.Fatal("HasDirectory without OpenDirectory")
	}
	if err := s.DirectoryView(func(*DirTx) error { return nil }); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("DirectoryView = %v, want ErrNoDirectory", err)
	}
}

// TestDirectory_Create checks the file, its mode and a second open.
func TestDirectory_Create(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newDirStore(t)
	fi, err := os.Stat(filepath.Join(dir, DirectoryFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 0600", fi.Mode().Perm())
	}
	if err := s.OpenDirectory(); err != nil {
		t.Fatalf("second OpenDirectory: %v", err)
	}
	dirPut(t, s, BucketDirEntries, "e1", "entry one")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r := mustOpen(t, dir)
	if err := r.OpenDirectory(); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := dirGet(r, BucketDirEntries, "e1"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get while locked = %v, want ErrLocked", err)
	}
	if err := r.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := dirGet(r, BucketDirEntries, "e1"); err != nil || v != "entry one" {
		t.Fatalf("Get after reopen = %q, %v", v, err)
	}
}

// TestDirTx_Records covers the transaction API.
func TestDirTx_Records(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newDirStore(t)
	for i := range 3 {
		dirPut(t, s, BucketDirHistory, "a/"+strconv.Itoa(i), "h"+strconv.Itoa(i))
	}
	dirPut(t, s, BucketDirHistory, "b/0", "other")
	var keys []string
	err := s.DirectoryView(func(tx *DirTx) error {
		return tx.ForEachPrefix(BucketDirHistory, "a/", func(k string, v []byte) error {
			keys = append(keys, k+"="+string(v))
			return nil
		})
	})
	if err != nil || fmt.Sprint(keys) != "[a/0=h0 a/1=h1 a/2=h2]" {
		t.Fatalf("ForEachPrefix = %v, %v", keys, err)
	}
	n := 0
	if err := s.DirectoryView(func(tx *DirTx) error {
		return tx.ForEach(BucketDirHistory, func(string, []byte) error { n++; return nil })
	}); err != nil || n != 4 {
		t.Fatalf("ForEach = %d, %v", n, err)
	}
	// A failing transaction writes nothing.
	boom := errors.New("boom")
	err = s.DirectoryUpdate(func(tx *DirTx) error {
		if err := tx.Put(BucketDirMeta, "x", []byte("1")); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("DirectoryUpdate = %v", err)
	}
	if _, err := dirGet(s, BucketDirMeta, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rolled back record = %v, want ErrNotFound", err)
	}
	err = s.DirectoryUpdate(func(tx *DirTx) error {
		if err := tx.Delete(BucketDirHistory, "b/0"); err != nil {
			return err
		}
		if err := tx.Delete(BucketDirHistory, "b/0"); !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("second delete = %w", err)
		}
		if err := tx.Put(BucketDirMeta, "", nil); err == nil {
			return errors.New("empty key accepted")
		}
		for _, b := range []string{BucketBlocks, bucketDirHeader, "nope"} {
			if err := tx.Put(b, "k", nil); !errors.Is(err, errDirBucket) {
				return fmt.Errorf("Put into %s = %w", b, err)
			}
			if _, err := tx.Get(b, "k"); !errors.Is(err, errDirBucket) {
				return fmt.Errorf("Get from %s = %w", b, err)
			}
			if err := tx.Delete(b, "k"); !errors.Is(err, errDirBucket) {
				return fmt.Errorf("Delete from %s = %w", b, err)
			}
			if err := tx.ForEach(b, nil); !errors.Is(err, errDirBucket) {
				return fmt.Errorf("ForEach of %s = %w", b, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// rawDirectory returns the bytes of directory.db as they are on disk.
func rawDirectory(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, DirectoryFile))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDirectory_Sealed covers the owner decision of 2026-12-12: no value
// is written to directory.db in clear. It fails if Put stores the plain
// value.
func TestDirectory_Sealed(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newDirStore(t)
	const value = "Olena Kovalenko olena.kovalenko@example.org"
	dirPut(t, s, BucketDirEntries, "e1", value)
	raw := rawDirectory(t, dir)
	if bytes.Contains(raw, []byte(value)) || bytes.Contains(raw, []byte("Kovalenko")) {
		t.Fatal("directory.db holds a value in clear")
	}
	var sealed []byte
	err := s.ddb.View(func(tx *bolt.Tx) error {
		sealed = bytes.Clone(tx.Bucket([]byte(BucketDirEntries)).Get([]byte("e1")))
		return nil
	})
	if err != nil || len(sealed) == 0 || sealed[0] != sealVersion {
		t.Fatalf("stored value is not sealed: %x, %v", sealed, err)
	}
}

// TestDirectory_MovedRecordDoesNotOpen covers the additional data: a
// sealed value copied to another bucket or another key fails to open.
func TestDirectory_MovedRecordDoesNotOpen(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newDirStore(t)
	dirPut(t, s, BucketDirEntries, "e1", "secret entry")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(dir, DirectoryFile), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		v := bytes.Clone(tx.Bucket([]byte(BucketDirEntries)).Get([]byte("e1")))
		if err := tx.Bucket([]byte(BucketDirEntries)).Put([]byte("e2"), v); err != nil {
			return err
		}
		return tx.Bucket([]byte(BucketDirMeta)).Put([]byte("e1"), v)
	})
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	r := mustOpen(t, dir)
	if err := r.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := r.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := dirGet(r, BucketDirEntries, "e1"); err != nil || v != "secret entry" {
		t.Fatalf("original record = %q, %v", v, err)
	}
	for _, at := range [][2]string{{BucketDirEntries, "e2"}, {BucketDirMeta, "e1"}} {
		if _, err := dirGet(r, at[0], at[1]); !errors.Is(err, ErrCorrupted) {
			t.Errorf("record moved to %s/%s = %v, want ErrCorrupted", at[0], at[1], err)
		}
	}
	if err := r.DirectoryView(func(tx *DirTx) error {
		return tx.ForEach(BucketDirEntries, func(string, []byte) error { return nil })
	}); !errors.Is(err, ErrCorrupted) {
		t.Errorf("ForEach over a moved record = %v, want ErrCorrupted", err)
	}
}

// TestDirectory_OlderFormat: a file made before the chain of the history
// or the log of values gains the bucket and keeps its records; a file
// whose format has the bucket and that lacks it is damaged.
func TestDirectory_OlderFormat(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		format uint32
		gone   []string
		want   error
	}{
		{"first", 1, []string{BucketDirChain, BucketDirValues, BucketDirValuesChain}, nil},
		{"before_values", 2, []string{BucketDirValues, BucketDirValuesChain}, nil},
		{"before_chain_of_values", 3, []string{BucketDirValuesChain}, nil},
		{"damaged_chain", 2, []string{BucketDirChain, BucketDirValues, BucketDirValuesChain}, ErrCorrupted},
		{"damaged_values", 3, []string{BucketDirValues, BucketDirValuesChain}, ErrCorrupted},
		{"damaged_chain_of_values", directoryFormat, []string{BucketDirValuesChain}, ErrCorrupted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, dir, h1, h2 := newDirStore(t)
			dirPut(t, s, BucketDirHistory, "e1/1", "a record")
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			db, err := bolt.Open(filepath.Join(dir, DirectoryFile), 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = db.Update(func(tx *bolt.Tx) error {
				for _, b := range tt.gone {
					if err := tx.DeleteBucket([]byte(b)); err != nil {
						return err
					}
				}
				return tx.Bucket([]byte(bucketDirHeader)).Put([]byte(dirHeaderFormat), binary.BigEndian.AppendUint32(nil, tt.format))
			})
			if cerr := db.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				t.Fatal(err)
			}
			for range 2 { // the second opening finds the new format
				r := mustOpen(t, dir)
				if err := r.OpenDirectory(); !errors.Is(err, tt.want) {
					t.Fatalf("open = %v, want %v", err, tt.want)
				}
				if tt.want == nil {
					if err := r.Unlock(h1, h2); err != nil {
						t.Fatal(err)
					}
					dirPut(t, r, BucketDirChain, "1", "a link")
					dirPut(t, r, BucketDirValues, "e1/1", "a value")
					dirPut(t, r, BucketDirValuesChain, "1", "a link")
					if v, err := dirGet(r, BucketDirHistory, "e1/1"); err != nil || v != "a record" {
						t.Fatalf("record = %q, %v", v, err)
					}
				}
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestData_Transaction: a transaction over vault.db writes several
// buckets or none, lists the keys of a bucket and takes no bucket of
// another file; a locked store has none.
func TestData_Transaction(t *testing.T) {
	t.Parallel()
	s, dir, _, _ := newStore(t)
	fail := errors.New("fail")
	put := func(end error) error {
		return s.DataUpdate(func(tx *Tx) error {
			if err := tx.Put(BucketPrivacyLog, "k", []byte("entry")); err != nil {
				return err
			}
			if err := tx.Put(BucketPrivacyChain, "1", []byte("link")); err != nil {
				return err
			}
			return end
		})
	}
	keys := func(bucket string) (out []string, err error) {
		err = s.DataView(func(tx *Tx) error { out, err = tx.Keys(bucket); return err })
		return out, err
	}
	if err := put(fail); !errors.Is(err, fail) {
		t.Fatalf("failed transaction = %v", err)
	}
	if got, err := keys(BucketPrivacyLog); err != nil || len(got) != 0 {
		t.Fatalf("after a failed transaction: %v, %v", got, err)
	}
	if err := put(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := keys(BucketPrivacyChain); err != nil || len(got) != 1 || got[0] != "1" {
		t.Fatalf("keys = %v, %v", got, err)
	}
	if v, err := s.Get(BucketPrivacyLog, "k"); err != nil || string(v) != "entry" {
		t.Fatalf("record = %q, %v", v, err)
	}
	for _, b := range []string{BucketDirHistory, BucketReplica, "elsewhere"} {
		if _, err := keys(b); !errors.Is(err, errDirBucket) {
			t.Errorf("%s = %v", b, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	locked := mustOpen(t, dir)
	for name, err := range map[string]error{"view": locked.DataView(func(*Tx) error { return nil }), "update": locked.DataUpdate(func(*Tx) error { return nil })} {
		if !errors.Is(err, ErrLocked) {
			t.Errorf("%s of a locked store = %v", name, err)
		}
	}
}

// TestDirectory_Refusals covers a file of another store, of a newer
// format, a damaged header and a file that is not regular.
func TestDirectory_Refusals(t *testing.T) {
	t.Parallel()
	t.Run("foreign", func(t *testing.T) {
		t.Parallel()
		a, dirA, _, _ := newDirStore(t)
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		b, dirB, _, _ := newStore(t)
		copyFile(t, filepath.Join(dirA, DirectoryFile), filepath.Join(dirB, DirectoryFile))
		if err := b.OpenDirectory(); !errors.Is(err, ErrForeignDirectory) {
			t.Fatalf("foreign directory.db = %v", err)
		}
	})
	edit := func(t *testing.T, fn func(tx *bolt.Tx) error) error {
		t.Helper()
		s, dir, _, _ := newDirStore(t)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		db, err := bolt.Open(filepath.Join(dir, DirectoryFile), 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Update(fn); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		return mustOpen(t, dir).OpenDirectory()
	}
	t.Run("newer", func(t *testing.T) {
		t.Parallel()
		err := edit(t, func(tx *bolt.Tx) error {
			return tx.Bucket([]byte(bucketDirHeader)).Put([]byte(dirHeaderFormat), binary.BigEndian.AppendUint32(nil, directoryFormat+1))
		})
		if !errors.Is(err, ErrNewerSchema) {
			t.Fatalf("newer format = %v", err)
		}
	})
	t.Run("no_header", func(t *testing.T) {
		t.Parallel()
		if err := edit(t, func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte(bucketDirHeader)) }); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("no header = %v", err)
		}
	})
	t.Run("bad_format", func(t *testing.T) {
		t.Parallel()
		if err := edit(t, func(tx *bolt.Tx) error {
			return tx.Bucket([]byte(bucketDirHeader)).Put([]byte(dirHeaderFormat), []byte{1})
		}); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("bad format = %v", err)
		}
	})
	t.Run("no_bucket", func(t *testing.T) {
		t.Parallel()
		if err := edit(t, func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte(BucketDirMeta)) }); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("missing bucket = %v", err)
		}
	})
	t.Run("not_regular", func(t *testing.T) {
		t.Parallel()
		s, dir, _, _ := newStore(t)
		if err := os.Mkdir(filepath.Join(dir, DirectoryFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := s.OpenDirectory(); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("directory instead of a file = %v", err)
		}
	})
	t.Run("open_mode", func(t *testing.T) {
		t.Parallel()
		s, dir, _, _ := newDirStore(t)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, DirectoryFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := mustOpen(t, dir).OpenDirectory(); !errors.Is(err, ErrPermissions) {
			t.Fatalf("mode 0644 = %v", err)
		}
	})
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDirectory_OtherMode covers SPEC §25.1 (one instance, one mode): the
// own directory is not created in a store that holds records of accounts
// of a copied directory; a store with only the settings is fine.
func TestDirectory_OtherMode(t *testing.T) {
	t.Parallel()
	for _, bucket := range append(append([]string(nil), accountBuckets...), BucketReplica) {
		t.Run(bucket, func(t *testing.T) {
			t.Parallel()
			s, dir, _, _ := newStore(t)
			if err := s.Put(bucket, "0123456789abcdef0123456789abcdef", []byte("x")); err != nil {
				t.Fatal(err)
			}
			if err := s.OpenDirectory(); !errors.Is(err, ErrOtherMode) {
				t.Fatalf("OpenDirectory = %v, want ErrOtherMode", err)
			}
			if ok, _ := DirectoryExists(dir); ok {
				t.Fatal("directory.db was created")
			}
		})
	}
	s, _, _, _ := newStore(t)
	if err := s.Put(BucketSettings, "policy", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := s.OpenDirectory(); err != nil {
		t.Fatalf("store with settings only: %v", err)
	}
	// Once the directory exists, records of its accounts are allowed.
	if err := s.Put(BucketPasswords, "k", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestDirectory_Backup covers the owner decision of 2026-12-12: the backup
// holds directory.db; restoring the files returns the whole directory; the
// files of the copy belong to one moment; without both key halves the copy
// does not open.
func TestDirectory_Backup(t *testing.T) {
	t.Parallel()
	s, _, h1, h2 := newDirStore(t)
	for i := range 20 {
		dirPut(t, s, BucketDirEntries, fmt.Sprintf("entry-%02d", i), fmt.Sprintf("value %d", i))
	}
	// The writer puts the same counter into vault.db and then into
	// directory.db. In a copy of one moment the counter of directory.db is
	// the one of vault.db or one less; a copy that read the files one
	// after the other would see directory.db ahead.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	write := func(i int) error {
		n := strconv.Itoa(i)
		if err := s.Put(BucketSettings, "counter", []byte(n)); err != nil {
			return err
		}
		if err := s.Put(BucketBlocks, fmt.Sprintf("pad-%06d", i), bytes.Repeat([]byte("p"), 512)); err != nil {
			return err
		}
		return s.DirectoryUpdate(func(tx *DirTx) error { return tx.Put(BucketDirMeta, "counter", []byte(n)) })
	}
	var next atomic.Int64
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			if err := write(int(next.Add(1))); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var copies []bytes.Buffer
	for range 3 {
		var buf bytes.Buffer
		if err := s.Backup(context.Background(), &buf); err != nil {
			t.Fatalf("Backup: %v", err)
		}
		copies = append(copies, buf)
	}
	cancel()
	wg.Wait()
	// Deterministic part: a complete write between the copy of vault.db
	// and the copy of directory.db. Writes that wait for the copy (a file
	// that grows while it is read) are let through after it.
	var late sync.WaitGroup
	s.afterBackupFile = func(name string) {
		if name != VaultFile {
			return
		}
		done := make(chan error, 1)
		late.Add(1)
		go func() {
			defer late.Done()
			done <- write(int(next.Add(1)))
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	var buf bytes.Buffer
	if err := s.Backup(context.Background(), &buf); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	late.Wait()
	s.afterBackupFile = nil
	copies = append(copies, buf)
	for i := range copies {
		restored := filepath.Join(t.TempDir(), "restored")
		if err := os.Mkdir(restored, 0o700); err != nil {
			t.Fatal(err)
		}
		extract(t, &copies[i], restored)
		r := mustOpen(t, restored)
		if err := r.OpenDirectory(); err != nil {
			t.Fatalf("restored directory: %v", err)
		}
		if err := r.Unlock(h1, h2); err != nil {
			t.Fatal(err)
		}
		for j := range 20 {
			if v, err := dirGet(r, BucketDirEntries, fmt.Sprintf("entry-%02d", j)); err != nil || v != fmt.Sprintf("value %d", j) {
				t.Fatalf("restored entry %d = %q, %v", j, v, err)
			}
		}
		vc, verr := r.Get(BucketSettings, "counter")
		dc, derr := dirGet(r, BucketDirMeta, "counter")
		vn, _ := strconv.Atoi(string(vc))
		dn, _ := strconv.Atoi(dc)
		if errors.Is(verr, ErrNotFound) {
			vn = 0
		}
		if errors.Is(derr, ErrNotFound) {
			dn = 0
		}
		if dn > vn || vn > dn+1 {
			t.Errorf("copy %d: vault.db counter %d, directory.db counter %d: the files are not of one moment", i, vn, dn)
		}
	}
	// Without both halves the copy does not open.
	restored := filepath.Join(t.TempDir(), "nokey")
	if err := os.Mkdir(restored, 0o700); err != nil {
		t.Fatal(err)
	}
	var last bytes.Buffer
	if err := s.Backup(context.Background(), &last); err != nil {
		t.Fatal(err)
	}
	extract(t, &last, restored)
	r := mustOpen(t, restored)
	if err := r.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	other1, other2 := testHalves(t)
	for _, halves := range [][2][]byte{{h1, other2}, {other1, h2}, {other1, other2}} {
		if err := r.Unlock(halves[0], halves[1]); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("Unlock with a wrong half = %v, want ErrWrongKey", err)
		}
	}
	if _, err := dirGet(r, BucketDirEntries, "entry-00"); !errors.Is(err, ErrLocked) {
		t.Fatalf("entry of a copy without the key = %v, want ErrLocked", err)
	}
	if bytes.Contains(rawDirectory(t, restored), []byte("value 1")) {
		t.Fatal("the copy holds a value in clear")
	}
}

// TestDirectory_Rekey: a re-key keeps the data key and the store
// identifier, so directory.db opens with the new halves only, unchanged.
func TestDirectory_Rekey(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newDirStore(t)
	dirPut(t, s, BucketDirEntries, "e1", "kept through a re-key")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// aldapctl store rekey opens the store without the own directory.
	r := mustOpen(t, dir)
	n1, n2 := testHalves(t)
	if err := r.Rekey(h1, h2, n1, n2); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	o := mustOpen(t, dir)
	if err := o.OpenDirectory(); err != nil {
		t.Fatalf("OpenDirectory after a re-key: %v", err)
	}
	if err := o.Unlock(h1, h2); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("previous halves = %v", err)
	}
	if err := o.Unlock(n1, n2); err != nil {
		t.Fatal(err)
	}
	if v, err := dirGet(o, BucketDirEntries, "e1"); err != nil || v != "kept through a re-key" {
		t.Fatalf("entry after a re-key = %q, %v", v, err)
	}
}
