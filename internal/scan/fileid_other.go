//go:build !linux && !darwin

package scan

import "os"

// fileIdentity is not available on this OS; files are de-duplicated by resolved path only.
func fileIdentity(st os.FileInfo) (string, bool) { return "", false }
