//go:build windows

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// aclHint is the command that gives a directory the list Insigno expects.
const aclHint = `icacls "%s" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F`

// mkPrivate creates dir with the list of privateSDDL; its parents get the
// list of theirs. A directory that exists is not changed.
func mkPrivate(dir string) error {
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	if err := windows.CreateDirectory(name, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &fs.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	return nil
}

// secretsDir creates dir as mkPrivate does; one that exists must let in
// nobody else.
func secretsDir(dir string) error {
	if err := mkPrivate(dir); err != nil {
		return err
	}
	return checkAccess(dir, nil)
}

// checkAccess refuses a directory or a file others can reach.
func checkAccess(path string, _ fs.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: its access control list cannot be read: %w", path, err)
	}
	if err := checkSDDL(sd.String()); err != nil {
		return fmt.Errorf("%s: %w (%s): %w", path, err, fmt.Sprintf(aclHint, path), ErrPermissions)
	}
	return nil
}
