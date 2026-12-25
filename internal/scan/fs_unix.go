//go:build linux || darwin

package scan

import (
	"os"
	"syscall"
)

// osCanWrite asks the operating system whether the current user could write to path, with
// access(2): nothing is opened or written. Run as root the answer is always "yes", so it is
// reported as unknown instead.
func osCanWrite(path string) (can, known bool) {
	if os.Geteuid() == 0 {
		return false, false
	}
	return syscall.Access(path, 2) == nil, true
}

// fileOwnerUID returns the numeric owner of a file.
func fileOwnerUID(st os.FileInfo) (uid int, ok bool) {
	if t, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(t.Uid), true
	}
	return 0, false
}
