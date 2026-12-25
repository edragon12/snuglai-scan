//go:build linux

package scan

import "syscall"

// fsRemote reports the file-system type name when path is on a network or FUSE file system.
func fsRemote(path string) (string, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return "", false
	}
	names := map[uint32]string{
		0x6969: "nfs", 0x517B: "smb", 0xFF534D42: "cifs", 0xFE534D42: "smb2", 0x65735546: "fuse",
		0x5346414F: "afs", 0x73757245: "coda", 0x01021997: "9p", 0x00C36400: "ceph", 0x7461636f: "ocfs2", 0x61636673: "acfs",
	}
	if n, ok := names[uint32(st.Type)]; ok {
		return n, true
	}
	return "", false
}
