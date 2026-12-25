//go:build darwin

package scan

import "strings"
import "syscall"

// fsRemote reports the file-system type name when path is on a network or FUSE file system.
func fsRemote(path string) (string, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return "", false
	}
	b := make([]byte, 0, len(st.Fstypename))
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	name := strings.ToLower(string(b))
	switch {
	case name == "nfs", name == "smbfs", name == "afpfs", name == "webdav", name == "ftp", name == "autofs", name == "cifs",
		strings.Contains(name, "fuse"), strings.HasPrefix(name, "macfuse"), strings.HasPrefix(name, "osxfuse"):
		return name, true
	}
	return "", false
}
