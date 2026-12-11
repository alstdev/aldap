package store

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Backup writes a consistent copy of the store files (vault.db, then
// replica.db) as a tar stream (SPEC §16.1) while the store keeps serving:
// each file is read in one bbolt read transaction. The copy is sealed with the same key; it works
// locked too. Restoring is replacing the files while the core is stopped.
func (s *Store) Backup(ctx context.Context, w io.Writer) error {
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	tw := tar.NewWriter(w)
	for _, f := range []struct {
		name string
		db   *bolt.DB
	}{{VaultFile, s.db}, {ReplicaFile, s.rdb}} {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		if err := backupFile(tw, f.name, f.db); err != nil {
			return err
		}
	}
	return tw.Close()
}

// backupFile writes one bbolt file, read in one transaction, to tw.
func backupFile(tw *tar.Writer, name string, db *bolt.DB) (err error) {
	defer recoverCorrupted(&err)
	err = db.View(func(tx *bolt.Tx) error {
		hdr := &tar.Header{
			Name: name, Mode: 0o600, Size: tx.Size(),
			ModTime: time.Now().UTC().Truncate(time.Second), Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		n, err := tx.WriteTo(tw)
		if err != nil {
			return err
		}
		if n != hdr.Size {
			return fmt.Errorf("backup: wrote %d of %d bytes", n, hdr.Size)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("backup %s: %w", name, err)
	}
	return nil
}
