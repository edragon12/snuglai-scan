package scan

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"snuglai-scan/internal/model"
)

const alnumT = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func fakeKey(seed int64) string {
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, 100)
	for i := range b {
		b[i] = alnumT[r.Intn(len(alnumT))]
	}
	return "sk-proj-" + string(b)
}

// guardHome makes a temp home with a planted fake key in <dir>/.env for every given dir.
func guardHome(t *testing.T, dirs ...string) string {
	t.Helper()
	home := t.TempDir()
	for i, d := range dirs {
		p := filepath.Join(home, d)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, ".env"), []byte("OPENAI_API_KEY="+fakeKey(int64(i+1))+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func guardCfg(home, goos string) Config {
	return Config{Home: home, SysRoot: t0(home), OS: goos, Env: func(string) string { return "" }, NoDocker: true,
		Listeners: func() ([]RawListener, error) { return nil, nil }, MaxDepth: 6}
}

// t0 gives every test its own empty system root (a sibling dir, so it is not inside the home).
func t0(home string) string {
	d := home + "-sys"
	_ = os.MkdirAll(d, 0o755)
	return d
}

func secretPaths(r *model.Report) map[string]bool {
	m := map[string]bool{}
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Rule, "secret.") {
			m[f.Path] = true
		}
	}
	return m
}

func hasNote(r *model.Report, sub string) bool {
	for _, n := range r.Coverage.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func TestDarwinProtectedFoldersSkippedByDefault(t *testing.T) {
	home := guardHome(t, "Desktop/p", "Documents/p", "Downloads/p", "projects/p")
	var mu sync.Mutex
	var opened []string
	cfg := guardCfg(home, "darwin")
	cfg.OpenDir = func(p string) error {
		mu.Lock()
		opened = append(opened, p)
		mu.Unlock()
		return defaultOpenDir(p)
	}
	r := Run(cfg)
	got := secretPaths(r)
	if !got["~/projects/p/.env"] {
		t.Fatalf("normal project folder must still be scanned: %v", got)
	}
	for _, d := range []string{"Desktop", "Documents", "Downloads"} {
		if got["~/"+d+"/p/.env"] {
			t.Errorf("%s must be skipped by default on macOS", d)
		}
	}
	for _, p := range opened {
		for _, d := range macProtected {
			if strings.HasPrefix(p, filepath.Join(home, d)) {
				t.Errorf("protected folder was opened: %s", p)
			}
		}
	}
	want := "macOS privacy-protected folders skipped (Desktop, Documents, Downloads); rerun with --include-protected-folders from Terminal to include them (macOS may ask permission)"
	if !hasNote(r, want) {
		t.Errorf("coverage note missing: %v", r.Coverage.Notes)
	}

	// opt in
	cfg = guardCfg(home, "darwin")
	cfg.IncludeProtected = true
	r = Run(cfg)
	got = secretPaths(r)
	for _, d := range []string{"Desktop", "Documents", "Downloads"} {
		if !got["~/"+d+"/p/.env"] {
			t.Errorf("--include-protected-folders must scan %s", d)
		}
	}
	if hasNote(r, "privacy-protected folders skipped") {
		t.Error("no skip note expected when included")
	}

	// other OSes never skip them
	r = Run(guardCfg(home, "linux"))
	if !secretPaths(r)["~/Documents/p/.env"] || hasNote(r, "privacy-protected") {
		t.Error("linux must scan Documents and not mention protected folders")
	}
}

func TestHangingDirectoryIsSkippedAndScanContinues(t *testing.T) {
	home := guardHome(t, "hang/sub", "ok/sub")
	release := make(chan struct{})
	defer close(release)
	cfg := guardCfg(home, "linux")
	cfg.DirTimeout = 150 * time.Millisecond
	cfg.OpenDir = func(p string) error {
		if filepath.Base(p) == "hang" {
			<-release // simulates a macOS permission prompt / dead mount: never returns
		}
		return defaultOpenDir(p)
	}
	start := time.Now()
	r := Run(cfg)
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("scan took %s", d)
	}
	got := secretPaths(r)
	if !got["~/ok/sub/.env"] || got["~/hang/sub/.env"] {
		t.Errorf("want ok scanned and hang skipped: %v", got)
	}
	if r.Coverage.TimedOutPaths != 1 || !hasNote(r, "~/hang: opening it did not return within") {
		t.Errorf("timed-out path not recorded: %d %v", r.Coverage.TimedOutPaths, r.Coverage.Notes)
	}
	if r.Coverage.UnreadablePaths < 1 {
		t.Error("timed-out path must count as unreadable")
	}
	if r.Coverage.Partial {
		t.Error("a skipped folder is not a partial (timed-out) report")
	}
}

func TestTooManyBlockedOpensStopsTheWalk(t *testing.T) {
	var dirs []string
	for i := 0; i < 40; i++ {
		dirs = append(dirs, fmt.Sprintf("hang%02d/x", i))
	}
	home := guardHome(t, dirs...)
	release := make(chan struct{})
	defer close(release)
	var mu sync.Mutex
	hangOpens := 0
	cfg := guardCfg(home, "linux")
	cfg.DirTimeout = 20 * time.Millisecond
	cfg.OpenDir = func(p string) error {
		if strings.HasPrefix(filepath.Base(p), "hang") {
			mu.Lock()
			hangOpens++
			mu.Unlock()
			<-release
		}
		return defaultOpenDir(p)
	}
	r := Run(cfg)
	mu.Lock()
	defer mu.Unlock()
	if hangOpens > maxBlockedProbes+2 { // the secrets walk may probe a couple more before it sees the limit
		t.Errorf("blocked goroutines not bounded: %d opens", hangOpens)
	}
	if !r.Coverage.WalkTruncated || !hasNote(r, "file walk stopped") {
		t.Errorf("walk must report it stopped: %v", r.Coverage.Notes)
	}
}

func TestNetworkMountsAreSkipped(t *testing.T) {
	home := guardHome(t, "mnt/share", "local/p")
	remote := func(p string) (string, bool) {
		if filepath.Base(p) == "mnt" {
			return "nfs", true
		}
		return "", false
	}
	cfg := guardCfg(home, "linux")
	cfg.FSRemote = remote
	r := Run(cfg)
	got := secretPaths(r)
	if got["~/mnt/share/.env"] || !got["~/local/p/.env"] {
		t.Errorf("remote mount must be skipped, local scanned: %v", got)
	}
	if r.Coverage.SkippedMounts != 1 || !hasNote(r, "~/mnt: network/remote file system (nfs)") {
		t.Errorf("mount skip not recorded: %d %v", r.Coverage.SkippedMounts, r.Coverage.Notes)
	}

	// a home directory that is itself on NFS (e.g. a corporate home) is still scanned
	cfg = guardCfg(home, "linux")
	cfg.FSRemote = func(p string) (string, bool) { return "nfs", true }
	r = Run(cfg)
	got = secretPaths(r)
	if !got["~/mnt/share/.env"] || !got["~/local/p/.env"] || !hasNote(r, "home directory is on a network file system (nfs)") {
		t.Errorf("an NFS home must still be scanned: %v %v", got, r.Coverage.Notes)
	}
}

func TestBlockedFileReadIsSkipped(t *testing.T) {
	home := guardHome(t, "a/x", "b/x")
	release := make(chan struct{})
	defer close(release)
	cfg := guardCfg(home, "linux")
	cfg.DirTimeout = 50 * time.Millisecond
	cfg.ReadFile = func(p string) ([]byte, error) {
		if strings.Contains(p, string(filepath.Separator)+"a"+string(filepath.Separator)) {
			<-release
		}
		return os.ReadFile(p)
	}
	r := Run(cfg)
	got := secretPaths(r)
	if got["~/a/x/.env"] || !got["~/b/x/.env"] || r.Coverage.TimedOutPaths < 1 {
		t.Errorf("blocked file must be skipped, others read: %v timedOut=%d", got, r.Coverage.TimedOutPaths)
	}
}

func TestWatchdogWritesPartialReport(t *testing.T) {
	home := guardHome(t, "ok/p")
	block := make(chan struct{}) // never closed: the services check hangs forever
	cfg := guardCfg(home, "linux")
	cfg.Listeners = func() ([]RawListener, error) { <-block; return nil, nil }
	cfg.Timeout = 300 * time.Millisecond
	cfg.WatchdogGrace = 200 * time.Millisecond
	start := time.Now()
	r := Run(cfg)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("watchdog did not fire: %s", d)
	}
	if !r.Coverage.Partial || !hasNote(r, "PARTIAL REPORT") {
		t.Errorf("partial flag/note missing: %+v", r.Coverage)
	}
	for _, c := range r.Coverage.ChecksRun {
		if c == "services" || c == "secrets" {
			t.Errorf("check %q cannot have completed", c)
		}
	}
	if r.Score == 0 && r.Grade == "" {
		t.Error("report must still be finalized (score and grade)")
	}
	if r.Schema != "snuglai-scan/1" || r.Counts == nil {
		t.Error("partial report must be a normal report")
	}
}

func TestWatchdogCooperativeStopOfAWalk(t *testing.T) {
	// a slow (but not stuck) walk: the cancel flag lets the scan finish inside the grace period.
	var dirs []string
	for i := 0; i < 30; i++ {
		dirs = append(dirs, fmt.Sprintf("d%02d/x", i))
	}
	home := guardHome(t, dirs...)
	cfg := guardCfg(home, "linux")
	cfg.OpenDir = func(p string) error { time.Sleep(20 * time.Millisecond); return defaultOpenDir(p) }
	cfg.Timeout = 200 * time.Millisecond
	cfg.WatchdogGrace = 5 * time.Second
	start := time.Now()
	r := Run(cfg)
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("cooperative stop took %s", d)
	}
	if !r.Coverage.Partial || !hasNote(r, "PARTIAL REPORT") {
		t.Errorf("a scan cut short by --timeout must be marked partial: %v", r.Coverage.Notes)
	}
	if !hasNote(r, "check skipped because the scan timeout was reached") {
		t.Errorf("skipped checks must be listed: %v", r.Coverage.Notes)
	}
	if len(secretPaths(r)) >= len(dirs) {
		t.Error("the walk should have stopped early")
	}
}

func TestNoTimeoutMeansNoWatchdog(t *testing.T) {
	home := guardHome(t, "p/x")
	r := Run(guardCfg(home, "linux"))
	if r.Coverage.Partial || !secretPaths(r)["~/p/x/.env"] {
		t.Error("plain scan broken")
	}
	if len(r.Coverage.ChecksRun) != 13 || r.Coverage.ChecksRun[0] != "apps" {
		t.Errorf("checks_run changed: %v", r.Coverage.ChecksRun)
	}
}
