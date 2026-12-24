package store

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Backup writes a consistent copy of the store files (vault.db,
// replica.db and, in server.mode = standalone, directory.db) as a tar
// stream (SPEC §16.1) while the store keeps serving. The read transactions
// of all files start together between two writes, so the files of the copy
// belong to one moment. The copy is sealed with the same key; it works
// locked too. Restoring is replacing the files while the core is stopped.
//
// The copy is complete in the store directory before the first byte goes
// to w: a slow reader of w holds nothing of the store.
func (s *Store) Backup(ctx context.Context, w io.Writer) (err error) {
	f, err := s.createCopy()
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	defer removeCopy(f)
	if err := s.writeCopy(ctx, f); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	if _, err := io.Copy(w, &ctxReader{ctx: ctx, r: f}); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	return nil
}

// copyPattern names the file a copy is collected in.
const copyPattern = "store-copy-*.tmp"

// createCopy creates the file (0600) a copy is collected in. Its name is
// gone at once where the system allows it, so a stopped core leaves none.
func (s *Store) createCopy() (*os.File, error) {
	f, err := os.CreateTemp(s.dir, copyPattern)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(f.Name()) //nolint:errcheck // refused on Windows while the file is open: removeCopy
	return f, nil
}

func removeCopy(f *os.File) {
	_ = f.Close() //nolint:errcheck // nothing of it is kept
	if _, err := os.Lstat(f.Name()); err == nil {
		_ = os.Remove(f.Name()) //nolint:errcheck // the next start removes it
	}
}

// removeCopies removes what a stopped core left of its copies. The caller
// holds the lock of vault.db: no other process collects one.
func removeCopies(dir string) {
	left, err := filepath.Glob(filepath.Join(dir, copyPattern))
	if err != nil {
		return
	}
	for _, p := range left {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(p) //nolint:errcheck // tried again at the next start
		}
	}
}

// ctxReader ends a copy with its context.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// writeCopy writes the archive to w, a local file.
func (s *Store) writeCopy(ctx context.Context, w io.Writer) (err error) {
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	files := []struct {
		name string
		db   *bolt.DB
	}{{VaultFile, s.db}, {ReplicaFile, s.rdb}}
	if s.ddb != nil {
		files = append(files, struct {
			name string
			db   *bolt.DB
		}{DirectoryFile, s.ddb})
	}
	txs := make([]*bolt.Tx, 0, len(files))
	defer func() {
		for _, tx := range txs {
			_ = tx.Rollback() //nolint:errcheck // read transactions: nothing to undo
		}
	}()
	if err := s.beginAll(files, &txs); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	tw := tar.NewWriter(w)
	for i, f := range files {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		if err := backupFile(tw, f.name, txs[i]); err != nil {
			return err
		}
		if s.afterBackupFile != nil {
			s.afterBackupFile(f.name)
		}
	}
	return tw.Close()
}

// beginAll starts a read transaction of every file while no write runs.
func (s *Store) beginAll(files []struct {
	name string
	db   *bolt.DB
}, txs *[]*bolt.Tx) (err error) {
	defer recoverCorrupted(&err)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for _, f := range files {
		tx, err := f.db.Begin(false)
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		*txs = append(*txs, tx)
	}
	return nil
}

// backupFile writes one bbolt file, as its read transaction sees it, to tw.
func backupFile(tw *tar.Writer, name string, tx *bolt.Tx) (err error) {
	defer recoverCorrupted(&err)
	hdr := &tar.Header{
		Name: name, Mode: 0o600, Size: tx.Size(),
		ModTime: time.Now().UTC().Truncate(time.Second), Typeflag: tar.TypeReg, Format: tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("backup %s: %w", name, err)
	}
	n, err := tx.WriteTo(tw)
	if err != nil {
		return fmt.Errorf("backup %s: %w", name, err)
	}
	if n != hdr.Size {
		return fmt.Errorf("backup %s: wrote %d of %d bytes", name, n, hdr.Size)
	}
	return nil
}
