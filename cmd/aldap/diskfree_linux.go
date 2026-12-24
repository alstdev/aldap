package main

import (
	"errors"
	"os"
	"syscall"
)

// diskFree reads the share of free space, in percent, of the volume that
// holds dir, and the number of that volume. It may block for as long as a
// network volume does not answer.
func diskFree(dir string) (percent float64, volume uint64, err error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("the volume of the directory is not known")
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return 0, 0, err
	}
	// As df counts it: the part a service without special rights may use.
	total := fs.Blocks - fs.Bfree + fs.Bavail
	if fs.Blocks == 0 || total == 0 {
		return 0, 0, errDiskUnknown
	}
	return float64(fs.Bavail) * 100 / float64(total), uint64(st.Dev), nil //nolint:unconvert // the type differs between platforms
}
