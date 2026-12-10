package store

import (
	"path/filepath"
	"testing"
)

// TestAudit25e_NetworkFS_Magics: a store directory on a network or cluster
// file system is refused, as docs/vault.md says (finding E-10; SPEC §16.1:
// a local disk, one owner process): their locks are not reliable, so two
// hosts could open the same vault.db. The values are those of the Linux
// uapi header linux/magic.h (golang.org/x/sys/unix) and, for the three
// cluster file systems that are not in the kernel tree, of GNU coreutils
// stat.
func TestAudit25e_NetworkFS_Magics(t *testing.T) {
	t.Parallel()
	for name, magic := range map[string]int64{
		"9P (v9fs)":                     0x01021997,
		"kAFS":                          0x6b414653,
		"Lustre":                        0x0bd00bd0, //nolint:misspell // the name of the file system
		"GPFS":                          0x47504653,
		"BeeGFS":                        0x19830326,
		"Coda":                          0x73757245,
		"NCP":                           0x564c,
		"FUSE (sshfs, glusterfs, s3fs)": 0x65735546,
	} {
		if _, ok := remoteFS[magic]; !ok {
			t.Errorf("%s (statfs type %#x) is not refused as a network file system", name, magic)
		}
	}
}

// TestAudit25e_NetworkFS_StatfsError: when the file system of the store
// directory cannot be read, the store is not opened (finding E-10): a
// failed statfs must not count as a local disk. checkDir returns the error
// of networkFS.
func TestAudit25e_NetworkFS_StatfsError(t *testing.T) {
	t.Parallel()
	if _, remote, err := networkFS(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Errorf("a statfs error passes as a local disk (remote = %v)", remote)
	}
}
