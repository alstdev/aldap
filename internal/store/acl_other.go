//go:build !windows

package store

import (
	"fmt"
	"io/fs"
	"os"
)

// mkPrivate creates dir and its parents for their owner alone. A directory
// that exists is not changed.
func mkPrivate(dir string) error { return os.MkdirAll(dir, 0o700) }

// secretsDir creates dir as mkPrivate does; one that exists may be wider,
// because every secret file has a mode of its own.
func secretsDir(dir string) error { return mkPrivate(dir) }

// descriptorOf reads the owner and the access control list of a path on
// Windows; elsewhere files have a mode.
var descriptorOf func(path string) (string, error)

// checkAccess refuses a directory or a file that group or others can reach.
func checkAccess(path string, fi fs.FileInfo) error {
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if fi.IsDir() {
		return fmt.Errorf("%s has mode %04o, want 0700 (chmod 700): %w", path, fi.Mode().Perm(), ErrPermissions)
	}
	return fmt.Errorf("%s has mode %04o, want 0600 (chmod 600): %w", path, fi.Mode().Perm(), ErrPermissions)
}
