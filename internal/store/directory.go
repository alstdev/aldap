package store

// This file: directory.db, the own directory of server.mode = standalone
// (SPEC §16.1, §25). It is a bbolt file of the store directory like
// vault.db and replica.db, mode 0600, and every value is sealed with the
// data key of the store and the additional data «bucket ‖ record key»
// (seal, unseal): the file holds no name, mail or other value in clear.
// It is created only by OpenDirectory, which only the standalone mode
// calls; Open never touches it.

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	bolt "go.etcd.io/bbolt"
)

// DirectoryFile is the file of the own directory.
const DirectoryFile = "directory.db"

// Buckets of directory.db. Their names never meet a bucket of vault.db.
const (
	// BucketDirEntries holds the entries (organizational units, users,
	// groups), keyed by entryUUID.
	BucketDirEntries = "dir_entries"
	// BucketDirHistory holds the history of changes of the entries, keyed
	// by entryUUID and a sequence number.
	BucketDirHistory = "dir_history"
	// BucketDirMeta holds the state of the directory itself (counters,
	// the first-start mark), keyed by name.
	BucketDirMeta = "dir_meta"
	// BucketDirChain holds the chain of the history (SPEC §42.4): the
	// links that hold the hash of every record and of the link before,
	// keyed by number (format 2).
	BucketDirChain = "dir_chain"
	// BucketDirValues holds the log of values of the users (SPEC §42.3):
	// the value of a field before and after a change, keyed by the
	// entryUUID of the user and a number.
	BucketDirValues = "dir_values"
	// BucketDirValuesChain holds the chain of that log (SPEC §43.6), keyed
	// by number (format 4).
	BucketDirValuesChain = "dir_values_chain"
	// bucketDirHeader is the open header of the file: the store it
	// belongs to and its format. Nothing in it is a value of a person.
	bucketDirHeader = "dir_header"
)

// directoryFormat is the format of directory.db this binary reads and
// writes; a newer one is refused, migrations only add.
const directoryFormat = 4

// Keys of the open header of directory.db.
const (
	dirHeaderStore  = "store_id"
	dirHeaderFormat = "format"
)

// dirBuckets are the sealed buckets of directory.db.
var dirBuckets = []string{BucketDirEntries, BucketDirHistory, BucketDirMeta, BucketDirChain, BucketDirValues, BucketDirValuesChain}

// dirBucketSince is the first format with a bucket that came after the
// first one.
var dirBucketSince = map[string]uint32{BucketDirChain: 2, BucketDirValues: 3, BucketDirValuesChain: 4}

// Errors of the own directory.
var (
	// ErrNoDirectory reports a call on a store without an open
	// directory.db.
	ErrNoDirectory = errors.New("the store has no own directory open")
	// ErrForeignDirectory reports a directory.db of another store: its
	// values would never open with this key.
	ErrForeignDirectory = errors.New("directory.db belongs to another store")
	// ErrOtherMode reports a store that already holds the records of
	// accounts of another directory, when the own directory would be
	// created in it (SPEC §25.1: one instance, one mode).
	ErrOtherMode = errors.New("the store holds the records of accounts of another directory (server.mode proxy or vault): the own directory needs a store of its own")
	// errDirBucket reports a bucket outside the file of a transaction.
	errDirBucket = errors.New("not a bucket of this file")
)

// DirectoryExists reports whether the store directory dir holds a
// directory.db; it opens nothing.
func DirectoryExists(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, DirectoryFile))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("%s: %w", DirectoryFile, err)
	}
}

// OpenDirectory opens directory.db of the store, creating it (0600) on the
// first call. A new file is refused when the store already holds records
// of accounts (ErrOtherMode). It works while the store is locked: the
// header is open, the values are read after Unlock.
func (s *Store) OpenDirectory() error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if s.ddb != nil {
		return nil
	}
	path := filepath.Join(s.dir, DirectoryFile)
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		db, err := s.createDirectory(path)
		if err != nil {
			return err
		}
		s.ddb = db
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", path, err)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s: not a regular file: %w", path, ErrCorrupted)
	}
	if err := checkFileMode(path, fi); err != nil {
		return err
	}
	db, err := openBolt(path, fi.Size())
	if err != nil {
		return fmt.Errorf("%w (restore %s from a backup)", err, DirectoryFile)
	}
	if err := s.checkDirectoryHeader(db); err != nil {
		_ = db.Close() //nolint:errcheck // the header error is the one to report
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := migrateDirectory(db); err != nil {
		_ = db.Close() //nolint:errcheck // the migration error is the one to report
		return fmt.Errorf("%s: %w", path, err)
	}
	s.ddb = db
	return nil
}

// createDirectory creates directory.db with its header and buckets. The
// caller holds s.fmu for writing.
func (s *Store) createDirectory(path string) (*bolt.DB, error) {
	if err := s.refuseOtherMode(); err != nil {
		return nil, err
	}
	db, err := openFile(path, openExclusive)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		h, err := tx.CreateBucket([]byte(bucketDirHeader))
		if err != nil {
			return err
		}
		if err := h.Put([]byte(dirHeaderStore), s.hdr.id[:]); err != nil {
			return err
		}
		if err := h.Put([]byte(dirHeaderFormat), binary.BigEndian.AppendUint32(nil, directoryFormat)); err != nil {
			return err
		}
		for _, b := range dirBuckets {
			if _, err := tx.CreateBucket([]byte(b)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()      //nolint:errcheck // the create error is the one to report
		_ = os.Remove(path) //nolint:errcheck // the file this call created a moment ago
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	return db, nil
}

// accountBuckets hold records keyed by the accounts of a directory.
var accountBuckets = []string{BucketBlocks, BucketAdmins, BucketPasswords, BucketLinks, BucketTOTP, BucketConsolePasswords, BucketConsoleLinks, BucketAppPasswords, BucketTOTPLinks, BucketBrowsers, BucketSystems}

// refuseOtherMode returns ErrOtherMode when vault.db or replica.db hold a
// record of an account or a directory copy. Record keys are readable
// while the store is locked. The caller holds s.fmu.
func (s *Store) refuseOtherMode() (err error) {
	defer recoverCorrupted(&err)
	held := false
	check := func(db *bolt.DB, buckets []string) error {
		return db.View(func(tx *bolt.Tx) error {
			for _, name := range buckets {
				if b := tx.Bucket([]byte(name)); b != nil {
					if k, _ := b.Cursor().First(); k != nil {
						held = true
					}
				}
			}
			return nil
		})
	}
	if err := check(s.db, accountBuckets); err != nil {
		return err
	}
	if err := check(s.rdb, []string{BucketReplica}); err != nil {
		return err
	}
	if held {
		return ErrOtherMode
	}
	return nil
}

// checkDirectoryHeader refuses a directory.db of another store or of a
// newer format.
func (s *Store) checkDirectoryHeader(db *bolt.DB) (err error) {
	defer recoverCorrupted(&err)
	return db.View(func(tx *bolt.Tx) error {
		h := tx.Bucket([]byte(bucketDirHeader))
		if h == nil {
			return ErrCorrupted
		}
		id, format := h.Get([]byte(dirHeaderStore)), h.Get([]byte(dirHeaderFormat))
		if len(format) != 4 {
			return ErrCorrupted
		}
		if f := binary.BigEndian.Uint32(format); f > directoryFormat {
			return fmt.Errorf("format %d, this binary reads up to %d: %w", f, directoryFormat, ErrNewerSchema)
		}
		if !bytes.Equal(id, s.hdr.id[:]) {
			return ErrForeignDirectory
		}
		for _, b := range dirBuckets {
			if tx.Bucket([]byte(b)) == nil && binary.BigEndian.Uint32(format) >= dirBucketSince[b] {
				return ErrCorrupted
			}
		}
		return nil
	})
}

// migrateDirectory brings a file of an older format up to
// directoryFormat; it only adds.
func migrateDirectory(db *bolt.DB) (err error) {
	defer recoverCorrupted(&err)
	return db.Update(func(tx *bolt.Tx) error {
		h := tx.Bucket([]byte(bucketDirHeader))
		if binary.BigEndian.Uint32(h.Get([]byte(dirHeaderFormat))) == directoryFormat {
			return nil
		}
		for b := range dirBucketSince {
			if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
				return err
			}
		}
		return h.Put([]byte(dirHeaderFormat), binary.BigEndian.AppendUint32(nil, directoryFormat))
	})
}

// HasDirectory reports whether directory.db is open.
func (s *Store) HasDirectory() bool {
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	return s.ddb != nil
}

// Tx is one transaction over the records of a file of the store: every
// value it reads or writes is sealed.
type Tx struct {
	tx      *bolt.Tx
	aead    cipher.AEAD
	buckets []string
}

// DirTx is a transaction over the records of directory.db.
type DirTx = Tx

// DataView runs fn in a read transaction of vault.db.
func (s *Store) DataView(fn func(*Tx) error) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	return s.view(func(tx *bolt.Tx) error { return fn(&Tx{tx: tx, aead: aead, buckets: dataBuckets}) })
}

// DataUpdate runs fn in a write transaction of vault.db, over any of its
// buckets: every change of fn is written, or none when it returns an
// error.
func (s *Store) DataUpdate(fn func(*Tx) error) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	return s.update(func(tx *bolt.Tx) error { return fn(&Tx{tx: tx, aead: aead, buckets: dataBuckets}) })
}

// DirectoryView runs fn in a read transaction of directory.db.
func (s *Store) DirectoryView(fn func(*DirTx) error) error {
	return s.directoryTx(false, fn)
}

// DirectoryUpdate runs fn in a write transaction of directory.db: every
// change of fn is written, or none when it returns an error.
func (s *Store) DirectoryUpdate(fn func(*DirTx) error) error {
	return s.directoryTx(true, fn)
}

func (s *Store) directoryTx(write bool, fn func(*DirTx) error) (err error) {
	aead, err := s.key()
	if err != nil {
		return err
	}
	defer recoverCorrupted(&err)
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	if s.ddb == nil {
		return ErrNoDirectory
	}
	run := func(tx *bolt.Tx) error { return fn(&Tx{tx: tx, aead: aead, buckets: dirBuckets}) }
	if !write {
		return s.ddb.View(run)
	}
	s.wmu.RLock()
	defer s.wmu.RUnlock()
	return s.ddb.Update(run)
}

func (t *Tx) bucket(name string) (*bolt.Bucket, error) {
	for _, b := range t.buckets {
		if b == name {
			if bk := t.tx.Bucket([]byte(name)); bk != nil {
				return bk, nil
			}
			return nil, ErrCorrupted
		}
	}
	return nil, fmt.Errorf("%s: %w", name, errDirBucket)
}

// Get returns the value of key in bucket (ErrNotFound when there is none).
func (t *Tx) Get(bucket, key string) ([]byte, error) {
	b, err := t.bucket(bucket)
	if err != nil {
		return nil, err
	}
	v := b.Get([]byte(key))
	if v == nil {
		return nil, ErrNotFound
	}
	return unseal(t.aead, bucket, key, v)
}

// Put seals value and stores it under key in bucket.
func (t *Tx) Put(bucket, key string, value []byte) error {
	b, err := t.bucket(bucket)
	if err != nil {
		return err
	}
	if key == "" {
		return errors.New("empty record key")
	}
	sealed, err := seal(t.aead, bucket, key, value)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), sealed)
}

// Delete removes key from bucket; a missing key is ErrNotFound.
func (t *Tx) Delete(bucket, key string) error {
	b, err := t.bucket(bucket)
	if err != nil {
		return err
	}
	if b.Get([]byte(key)) == nil {
		return ErrNotFound
	}
	return b.Delete([]byte(key))
}

// Keys lists the keys of bucket in order; it opens no value.
func (t *Tx) Keys(bucket string) ([]string, error) {
	b, err := t.bucket(bucket)
	if err != nil {
		return nil, err
	}
	var out []string
	err = b.ForEach(func(k, v []byte) error {
		if v != nil {
			out = append(out, string(k))
		}
		return nil
	})
	return out, err
}

// Count returns how many records bucket has; it opens no value.
func (t *Tx) Count(bucket string) (int, error) {
	b, err := t.bucket(bucket)
	if err != nil {
		return 0, err
	}
	n := 0
	err = b.ForEach(func(_, v []byte) error {
		if v != nil {
			n++
		}
		return nil
	})
	return n, err
}

// ForEach calls fn with every record of bucket in key order. A record that
// does not open stops the walk with ErrCorrupted.
func (t *Tx) ForEach(bucket string, fn func(key string, value []byte) error) error {
	return t.ForEachPrefix(bucket, "", fn)
}

// ForEachPrefix is ForEach for the keys that start with prefix.
func (t *Tx) ForEachPrefix(bucket, prefix string, fn func(key string, value []byte) error) error {
	return t.walk(bucket, prefix, prefix, fn)
}

// ForEachFrom is ForEach for the keys from from on.
func (t *Tx) ForEachFrom(bucket, from string, fn func(key string, value []byte) error) error {
	return t.walk(bucket, from, "", fn)
}

func (t *Tx) walk(bucket, from, prefix string, fn func(key string, value []byte) error) error {
	b, err := t.bucket(bucket)
	if err != nil {
		return err
	}
	c := b.Cursor()
	p := []byte(prefix)
	for k, v := c.Seek([]byte(from)); k != nil && bytes.HasPrefix(k, p); k, v = c.Next() {
		if v == nil {
			continue // nested bucket
		}
		pt, err := unseal(t.aead, bucket, string(k), v)
		if err != nil {
			return err
		}
		if err := fn(string(k), pt); err != nil {
			return err
		}
	}
	return nil
}
