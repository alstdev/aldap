package store

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"
)

// checkDir refuses a store directory that others can reach or that lies
// on a network file system (SPEC §16.1: a local disk, mode 0700).
func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("store directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("store directory %s is not a directory", dir)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("store directory %s has mode %04o, want 0700 (chmod 700): %w", dir, fi.Mode().Perm(), ErrPermissions)
	}
	name, remote, err := networkFS(dir)
	if err != nil {
		return fmt.Errorf("store directory %s: its file system cannot be read, so a network file system cannot be ruled out: %w", dir, err)
	}
	if remote {
		return fmt.Errorf("store directory %s is on %s; use a local disk: %w", dir, name, ErrNetworkFS)
	}
	return nil
}

// checkFileMode refuses a store file that group or others can read.
func checkFileMode(path string, fi fs.FileInfo) error {
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o, want 0600 (chmod 600): %w", path, fi.Mode().Perm(), ErrPermissions)
	}
	return nil
}
