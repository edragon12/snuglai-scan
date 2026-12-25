//go:build !linux && !darwin

package scan

import "os"

// Windows ACLs are not evaluated (that needs platform APIs), so write access is reported as unknown.
func osCanWrite(path string) (can, known bool) { return false, false }

func fileOwnerUID(st os.FileInfo) (uid int, ok bool) { return 0, false }
