//go:build !linux

package store

// networkFS is not detected outside Linux; docs/vault.md asks for a local disk.
func networkFS(string) (string, bool, error) { return "", false, nil }
