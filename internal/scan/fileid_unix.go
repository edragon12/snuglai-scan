//go:build linux || darwin

package scan

import (
	"fmt"
	"os"
	"syscall"
)

// fileIdentity returns a device+inode key so hard-linked files are only checked once.
func fileIdentity(st os.FileInfo) (string, bool) {
	if t, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", uint64(t.Dev), uint64(t.Ino)), true
	}
	return "", false
}
