//go:build !linux

package main

// diskFree is read on Linux only; docs/config.md says so.
func diskFree(string) (percent float64, volume uint64, err error) { return 0, 0, errDiskUnknown }
