//go:build linux

package store

import "syscall"

// remoteFS are the statfs magic numbers of network file systems, on which
// the file lock that keeps a second process out is not reliable.
var remoteFS = map[int64]string{
	0x6969:     "NFS",
	0x517b:     "SMB",
	0xff534d42: "CIFS",
	0xfe534d42: "SMB2",
	0x5346414f: "AFS",
	0x00c36400: "Ceph",
}

func networkFS(dir string) (string, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return "", false
	}
	name, ok := remoteFS[int64(st.Type)] //nolint:unconvert // the field is int32 on some platforms
	return name, ok
}
