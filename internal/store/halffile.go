package store

import (
	"path/filepath"

	"aldap/internal/secret"
)

// ReadHalf reads the half of the key in the file path; r reads the file.
// On Windows, where files have an access control list instead of a mode, a
// file others can reach is refused, and one in such a directory (SPEC
// §42.10); elsewhere a wide mode is a warning, as for every secret file:
// the secrets of a container are readable for everybody in it.
func ReadHalf(r secret.Resolver, path string) ([]byte, []secret.Warning, error) {
	if path != "" && descriptorOf != nil {
		for _, p := range []string{filepath.Dir(path), path} {
			if err := checkReach(p); err != nil {
				return nil, nil, err
			}
		}
	}
	v, warns, err := r.Resolve(secret.Source{File: path})
	if err != nil {
		return nil, warns, err
	}
	text := v.Bytes()
	v.Wipe()
	defer clear(text)
	h, err := ParseHalf(text)
	return h, warns, err
}
