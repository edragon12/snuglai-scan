//go:build !linux && !darwin

package scan

// fsRemote is not implemented on this OS: nothing is treated as a remote file system.
func fsRemote(path string) (string, bool) { return "", false }
