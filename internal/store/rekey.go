package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	bolt "go.etcd.io/bbolt"
)

// rekeySuffix names the file Rekey writes the new vault.db to.
const rekeySuffix = ".rekey"

// rekeyTxBytes bounds one write transaction of the copy.
const rekeyTxBytes = 4 << 20

// replaceVault puts a new vault.db with the header h in place of the open
// one. The records are copied to vault.db.rekey, which never holds the
// previous header, and the copy replaces vault.db by rename. The caller
// holds s.fmu for writing. Until the rename vault.db is untouched and the
// error wraps ErrKeyUnchanged.
func (s *Store) replaceVault(h header) error {
	path := filepath.Join(s.dir, VaultFile)
	tmp := path + rekeySuffix
	if err := writeRekeyed(tmp, s.db, h); err != nil {
		return fmt.Errorf("%w: %w", ErrKeyUnchanged, err)
	}
	old := s.db
	windows := runtime.GOOS == "windows"
	if windows {
		// Windows replaces no file that is open; elsewhere the lock of the
		// old file is kept until the new one is open.
		_ = old.Close() //nolint:errcheck // the rename reports what matters
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // the copy this call wrote
		if windows {
			if db, oerr := safeOpen(path); oerr == nil {
				s.db = db
			}
		}
		return fmt.Errorf("%w: replace %s: %w", ErrKeyUnchanged, path, err)
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()  //nolint:errcheck // not supported everywhere
		_ = d.Close() //nolint:errcheck // read-only handle
	}
	db, err := safeOpen(path)
	if !windows {
		_ = old.Close() //nolint:errcheck // the file is no longer in the store directory
	}
	if err != nil {
		return fmt.Errorf("%s has the new key, but it does not open again: %w", path, err)
	}
	s.db, s.hdr = db, h
	return nil
}

// writeRekeyed writes the header h and every other bucket of src to a new
// file at path and syncs it; a file already there is neither used nor
// replaced.
func writeRekeyed(path string, src *bolt.DB, h header) (err error) {
	dst, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: lockTimeout, OpenFile: openExclusive, NoSync: true})
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists: an earlier re-key was interrupted; remove the file and run the re-key again", path)
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if cerr := dst.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path) //nolint:errcheck // the incomplete copy this call created
		}
	}()
	err = func() (err error) {
		defer recoverCorrupted(&err)
		return src.View(func(tx *bolt.Tx) error { return copyRekeyed(dst, tx, h) })
	}()
	if err != nil {
		return fmt.Errorf("copy to %s: %w", path, err)
	}
	return dst.Sync()
}

// copyRekeyed copies every bucket of src to dst in transactions of at most
// rekeyTxBytes; the header comes from h. The store has no nested buckets,
// and one would not be copied: it stops the copy.
func copyRekeyed(dst *bolt.DB, src *bolt.Tx, h header) error {
	tx, err := dst.Begin(true)
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback() //nolint:errcheck // after Commit it only reports the closed transaction
		}
	}()
	if err := h.write(tx); err != nil {
		return err
	}
	size := 0
	err = src.ForEach(func(name []byte, b *bolt.Bucket) error {
		if bytes.Equal(name, bucketMeta) {
			return nil
		}
		nb, err := tx.CreateBucket(name)
		if err != nil {
			return err
		}
		if err := nb.SetSequence(b.Sequence()); err != nil {
			return err
		}
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return fmt.Errorf("bucket %s holds a nested bucket, which a re-key does not copy", name)
			}
			if size += len(k) + len(v); size > rekeyTxBytes {
				if err := tx.Commit(); err != nil {
					return err
				}
				if tx, err = dst.Begin(true); err != nil {
					return err
				}
				size = len(k) + len(v)
			}
			return tx.Bucket(name).Put(k, v)
		})
	})
	if err != nil {
		return err
	}
	return tx.Commit()
}
