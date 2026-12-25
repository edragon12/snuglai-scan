package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Default limits for the "a scan must never hang" safety nets (v0.2.3).
const (
	defaultDirTimeout = 3 * time.Second // opening one directory (or reading one file) may take this long
	defaultGrace      = 5 * time.Second // after --timeout fires, how long to wait for the scan to wrap up
	maxBlockedProbes  = 16              // leaked goroutines stuck in a blocked open are bounded by this
)

// macProtected are the macOS TCC-protected folders directly under the home directory. Opening
// them from a process without consent blocks until a (possibly invisible) prompt is answered.
var macProtected = []string{"Desktop", "Documents", "Downloads"}

// protectedSkipNote is the coverage note recorded when those folders were skipped.
func protectedSkipNote(names []string) string {
	return fmt.Sprintf("macOS privacy-protected folders skipped (%s); rerun with --include-protected-folders from Terminal to include them (macOS may ask permission)", strings.Join(names, ", "))
}

// skipsProtected reports whether protected macOS folders are skipped in this scan.
func (s *Scanner) skipsProtected() bool { return s.cfg.OS == "darwin" && !s.cfg.IncludeProtected }

// isProtectedPath reports whether p is (inside) a protected macOS folder that is being skipped.
func (s *Scanner) isProtectedPath(p string) bool {
	if !s.skipsProtected() || s.cfg.Home == "" {
		return false
	}
	for _, n := range macProtected {
		d := filepath.Join(s.cfg.Home, n)
		if p == d || strings.HasPrefix(p, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// ---- guarded filesystem access ------------------------------------------------------------------

func (s *Scanner) dirTimeout() time.Duration {
	if s.cfg.DirTimeout > 0 {
		return s.cfg.DirTimeout
	}
	return defaultDirTimeout
}

// defaultOpenDir is the real directory open used by the guard.
func defaultOpenDir(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	return f.Close()
}

type probeResult struct {
	err    error
	remote string // file-system type name when the directory is on a network/remote file system
}

// dirState classifies one guarded directory probe.
type dirState int

const (
	dirOK dirState = iota
	dirTimedOut
	dirRemote
	dirError
)

// probeDir opens a directory (and asks which file system it is on) in a goroutine and gives up
// after the timeout, so a blocked open (macOS privacy prompt, dead NFS server...) cannot hang
// the scan. The goroutine of a timed-out probe is leaked; their number is bounded (see
// tooManyBlocked).
func (s *Scanner) probeDir(p string) (dirState, string) {
	open := s.cfg.OpenDir
	if open == nil {
		open = defaultOpenDir
	}
	remote := s.cfg.FSRemote
	if remote == nil {
		remote = fsRemote
	}
	ch := make(chan probeResult, 1)
	go func() {
		var r probeResult
		r.err = open(p)
		if r.err == nil {
			r.remote, _ = remote(p)
		}
		ch <- r
	}()
	t := time.NewTimer(s.dirTimeout())
	defer t.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			s.readable(r.err)
			return dirError, ""
		}
		if r.remote != "" {
			return dirRemote, r.remote
		}
		return dirOK, ""
	case <-t.C:
		atomic.AddInt32(&s.blocked, 1)
		return dirTimedOut, ""
	}
}

func (s *Scanner) tooManyBlocked() bool { return atomic.LoadInt32(&s.blocked) >= maxBlockedProbes }

// noteTimedOut records a path whose open did not return in time.
func (s *Scanner) noteTimedOut(p string) {
	s.mu.Lock()
	s.rep.Coverage.TimedOutPaths++
	s.rep.Coverage.UnreadablePaths++
	s.mu.Unlock()
	s.note(fmt.Sprintf("skipped %s: opening it did not return within %s (blocked by a permission prompt or an unresponsive mount?)", s.display(p), s.dirTimeout()))
}

// noteRemote records a network/remote file system that was skipped.
func (s *Scanner) noteRemote(p, fstype string) {
	s.mu.Lock()
	s.rep.Coverage.SkippedMounts++
	s.mu.Unlock()
	s.note(fmt.Sprintf("skipped %s: network/remote file system (%s)", s.display(p), fstype))
}

// readFileGuarded reads a file but gives up after the directory timeout (same reasons as probeDir).
func (s *Scanner) readFileGuarded(p string) ([]byte, error) {
	type res struct {
		b   []byte
		err error
	}
	read := s.cfg.ReadFile
	if read == nil {
		read = os.ReadFile
	}
	ch := make(chan res, 1)
	go func() { b, err := read(p); ch <- res{b, err} }()
	t := time.NewTimer(2 * s.dirTimeout())
	defer t.Stop()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-t.C:
		atomic.AddInt32(&s.blocked, 1)
		s.noteTimedOut(p)
		return nil, os.ErrDeadlineExceeded
	}
}

// ---- cancellation (watchdog) ---------------------------------------------------------------------

func (s *Scanner) cancelled() bool {
	select {
	case <-s.cancel:
		return true
	default:
		return false
	}
}

// guardDir probes a directory before the walk descends into it. It returns false when the
// directory must be skipped (blocked open, unreadable, or a network file system); the reason is
// recorded in the coverage section. A network home directory is scanned (the user chose it);
// network mounts below a local home are skipped.
func (s *Scanner) guardDir(p string) bool {
	st, name := s.probeDir(p)
	switch st {
	case dirOK:
		return true
	case dirTimedOut:
		s.noteTimedOut(p)
	case dirRemote:
		if name == s.homeRemote {
			return true
		}
		s.noteRemote(p, name)
	}
	return false
}

// stopWalk is checked at every walk step: it is true after the watchdog fired or when too many
// opens are stuck (so leaked goroutines stay bounded).
func (s *Scanner) stopWalk() bool {
	if s.cancelled() {
		return true
	}
	if s.tooManyBlocked() {
		s.mu.Lock()
		first := !s.rep.Coverage.WalkTruncated
		s.rep.Coverage.WalkTruncated = true
		s.mu.Unlock()
		if first {
			s.note(fmt.Sprintf("file walk stopped: %d directory opens are blocked", maxBlockedProbes))
		}
		return true
	}
	return false
}
