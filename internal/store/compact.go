package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	bolt "go.etcd.io/bbolt"
)

// This file: erasure for good (SPEC §27.5). bbolt keeps the pages a
// deletion frees with their old bytes until it reuses them, so a deleted
// value could still be read from the file and its copies. Compact writes
// the file anew with the live records only and replaces it.

// compactSuffix names the file Compact writes a store file to.
const compactSuffix = ".compact"

// compactTxBytes bounds one write transaction of the copy.
const compactTxBytes = 4 << 20

// Compact writes vault.db and, while it is open, directory.db anew with
// the records they hold now, and replaces each by rename: the bytes of
// deleted values are in neither file afterwards. replica.db holds the
// copies of the directory, which every sync replaces, and is not
// rewritten. Every use of the files waits meanwhile. A failure before a
// rename leaves that file as it was.
func (s *Store) Compact() error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	db, err := compactFile(filepath.Join(s.dir, VaultFile), s.db)
	if db != nil {
		s.db = db
	}
	if err != nil {
		return err
	}
	if s.ddb == nil {
		return nil
	}
	db, err = compactFile(filepath.Join(s.dir, DirectoryFile), s.ddb)
	if db != nil {
		s.ddb = db
	}
	return err
}

// compactFile copies src, the open file at path, to a new file and
// renames it over path. It returns the database to use from then on: the
// new one, or nil when src stays in use. The caller holds s.fmu for
// writing.
func compactFile(path string, src *bolt.DB) (*bolt.DB, error) {
	tmp := path + compactSuffix
	// A copy left by an interrupted run holds nothing the file does not.
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove %s: %w", tmp, err)
	}
	if err := writeCompact(tmp, src); err != nil {
		return nil, err
	}
	windows := runtime.GOOS == "windows"
	if windows {
		// Windows replaces no file that is open; elsewhere the lock of the
		// old file is kept until the new one is open.
		_ = src.Close() //nolint:errcheck // the rename reports what matters
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // the copy this call wrote
		if windows {
			db, oerr := safeOpen(path)
			if oerr != nil {
				return nil, fmt.Errorf("replace %s: %w; it does not open again: %w", path, err, oerr)
			}
			return db, fmt.Errorf("replace %s: %w", path, err)
		}
		return nil, fmt.Errorf("replace %s: %w", path, err)
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()  //nolint:errcheck // not supported everywhere
		_ = d.Close() //nolint:errcheck // read-only handle
	}
	db, err := safeOpen(path)
	if !windows {
		_ = src.Close() //nolint:errcheck // the file is no longer in the store directory
	}
	if err != nil {
		return nil, fmt.Errorf("%s was written anew, but it does not open again: %w", path, err)
	}
	return db, nil
}

// writeCompact copies every bucket of src to a new file at path and syncs
// it.
func writeCompact(path string, src *bolt.DB) (err error) {
	dst, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: lockTimeout, OpenFile: openExclusive, NoSync: true})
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
		return bolt.Compact(dst, src, compactTxBytes)
	}()
	if err != nil {
		return fmt.Errorf("copy to %s: %w", path, err)
	}
	return dst.Sync()
}
