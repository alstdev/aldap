package store

import (
	"fmt"
	"io/fs"
	"os"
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
	if err := checkAccess(dir, fi); err != nil {
		return fmt.Errorf("store directory %w", err)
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

// checkFileMode refuses a store file that others can read.
func checkFileMode(path string, fi fs.FileInfo) error { return checkAccess(path, fi) }

// SecretsDir creates a directory for the files with the halves of the key
// and other secrets, which only its owner can reach; on Windows only the
// system and the administrators, and one that exists must be such already.
func SecretsDir(dir string) error { return secretsDir(dir) }
