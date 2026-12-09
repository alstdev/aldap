package store

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Backup writes a consistent copy of the store files as a tar stream
// (SPEC §16.1) while the store keeps serving: each file is read in one
// bbolt read transaction. The copy is sealed with the same key; it works
// locked too. Restoring is replacing the files while the core is stopped.
func (s *Store) Backup(ctx context.Context, w io.Writer) error {
	tw := tar.NewWriter(w)
	if err := ctxErr(ctx); err != nil {
		return err
	}
	err := s.view(func(tx *bolt.Tx) error {
		hdr := &tar.Header{
			Name: VaultFile, Mode: 0o600, Size: tx.Size(),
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
		return fmt.Errorf("backup %s: %w", VaultFile, err)
	}
	return tw.Close()
}
