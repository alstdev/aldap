//go:build linux

package store

import "syscall"

// remoteFS are the statfs magic numbers of network and cluster file
// systems, on which the file lock that keeps a second process out is not
// reliable. The values are those of the Linux header linux/magic.h; the
// three cluster file systems that are not in the kernel tree have the
// values of GNU coreutils stat. FUSE covers sshfs, glusterfs, s3fs and the
// like: a local FUSE file system cannot be told from them.
var remoteFS = map[int64]string{
	0x6969:     "NFS",
	0x517b:     "SMB",
	0xff534d42: "CIFS",
	0xfe534d42: "SMB2",
	0x5346414f: "AFS",
	0x6b414653: "kAFS",
	0x00c36400: "Ceph",
	0x01021997: "9P",
	0x0bd00bd0: "Lustre", //nolint:misspell // the name of the file system
	0x47504653: "GPFS",
	0x19830326: "BeeGFS",
	0x73757245: "Coda",
	0x564c:     "NCP",
	0x65735546: "FUSE",
}

// networkFS reports the network file system dir lies on; an error means
// that its file system could not be read.
func networkFS(dir string) (string, bool, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return "", false, err
	}
	name, ok := remoteFS[int64(st.Type)] //nolint:unconvert // the field is int32 on some platforms
	return name, ok, nil
}
