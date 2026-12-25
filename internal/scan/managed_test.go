package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func managedScan(t *testing.T, goos string, setup func(home, sys string), cw func(string) (bool, bool)) *model.Report {
	t.Helper()
	dir := t.TempDir()
	home, sys := filepath.Join(dir, "home"), filepath.Join(dir, "sys")
	must(t, os.MkdirAll(home, 0o755))
	must(t, os.MkdirAll(sys, 0o755))
	setup(home, sys)
	return Run(Config{Home: home, SysRoot: sys, OS: goos, Arch: "test", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, CanWrite: cw, NoDocker: true})
}

func installClaudeCode(home string) { _ = os.MkdirAll(filepath.Join(home, ".claude"), 0o755) }

func writeManaged(t *testing.T, sys, rel, body string, fileMode, dirMode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(sys, rel)
	must(t, os.MkdirAll(dir, 0o755))
	must(t, os.Chmod(dir, dirMode))
	f := filepath.Join(dir, "managed-settings.json")
	must(t, os.WriteFile(f, []byte(body), fileMode))
	must(t, os.Chmod(f, fileMode))
	return f
}

func TestManagedSettingsPathsPerOS(t *testing.T) {
	// production paths (SysRoot "/"), verified against code.claude.com/docs/en/managed-settings on 2 Dec 2026
	for goos, want := range map[string]string{
		"darwin":  "/Library/Application Support/ClaudeCode",
		"linux":   "/etc/claude-code",
		"windows": `C:\Program Files\ClaudeCode`,
	} {
		s := &Scanner{cfg: Config{OS: goos, SysRoot: "/", Home: "/home/x"}}
		if got := s.managedDirClaude(); filepath.ToSlash(got) != filepath.ToSlash(want) && got != want {
			t.Errorf("%s: managed dir %q, want %q", goos, got, want)
		}
	}
}

func TestManagedSettingsMissing(t *testing.T) {
	for goos, dir := range map[string]string{"linux": "/etc/claude-code/managed-settings.json", "darwin": "/Library/Application Support/ClaudeCode/managed-settings.json", "windows": "/Program Files/ClaudeCode/managed-settings.json"} {
		// Claude Code present -> Low "missing" finding with fix steps
		r := managedScan(t, goos, func(home, sys string) { installClaudeCode(home) }, nil)
		f := findAt(r, "agent.managed-settings-missing", "managed-settings.json")
		if f == nil || f.Severity != model.Low || filepath.ToSlash(f.Path) != dir {
			t.Fatalf("[%s] missing finding: %+v (want path %s)", goos, f, dir)
		}
		rem := strings.Join(f.Remediation, "\n")
		for _, want := range []string{"disableBypassPermissionsMode", "/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json", `C:\Program Files\ClaudeCode\managed-settings.json`, "root", "/status"} {
			if !strings.Contains(rem, want) {
				t.Errorf("[%s] fix guidance lacks %q:\n%s", goos, want, rem)
			}
		}
		if !strings.Contains(evJoin(f), "registry") {
			t.Errorf("[%s] limits of the check not stated: %s", goos, evJoin(f))
		}
		// Claude Code not on the machine -> nothing is shown
		r = managedScan(t, goos, func(home, sys string) {}, nil)
		if len(find(r, "agent.managed-settings-missing")) != 0 || len(assetsOf(r, model.AssetManagedPolicy)) != 0 {
			t.Errorf("[%s] missing finding shown without Claude Code", goos)
		}
	}
}

func TestManagedSettingsLockedAndSummarized(t *testing.T) {
	skipPOSIXPerm(t)
	body := `{"permissions":{"defaultMode":"acceptEdits","disableBypassPermissionsMode":"disable","deny":["Read(./.env)","Read(~/.private-zz9/**)"]},"allowManagedPermissionRulesOnly":true,"env":{"API_TOKEN":"fake-value-never-print-9f8e7d"},"apiKeyHelper":"/opt/secret/helper.sh"}`
	cannotWrite := func(string) (bool, bool) { return false, true }
	r := managedScan(t, "linux", func(home, sys string) {
		installClaudeCode(home)
		writeManaged(t, sys, "etc/claude-code", body, 0o644, 0o755)
	}, cannotWrite)
	f := findAt(r, "agent.managed-settings", "managed-settings.json")
	if f == nil || f.Severity != model.Info {
		t.Fatalf("locked, complete policy should be Info: %+v", f)
	}
	ev := evJoin(f)
	for _, want := range []string{"permissions.defaultMode: acceptEdits", `disableBypassPermissionsMode = "disable": yes`, "deny rules present: yes (2)", "allowManagedPermissionRulesOnly: yes", "current user can write to the file: no", "current user can write to the folder: no"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence lacks %q:\n%s", want, ev)
		}
	}
	if len(find(r, "agent.managed-settings-writable")) != 0 || len(find(r, "agent.managed-settings-missing")) != 0 {
		t.Errorf("locked policy reported as writable/missing: %v", rulesOf(r))
	}
	out := reportBytes(t, r)
	for _, secret := range []string{"fake-value-never-print-9f8e7d", "/opt/secret/helper.sh", "Read(~/.private-zz9/**)"} {
		if strings.Contains(out, secret) {
			t.Errorf("managed-settings value %q was copied into the report", secret)
		}
	}
	a := assetAt(t, r, model.AssetManagedPolicy, "/etc/claude-code/managed-settings.json")
	if a.Scope != "system" || a.Tool != "Claude Code" {
		t.Errorf("asset: %+v", a)
	}
}

func TestManagedSettingsGapsAndWritable(t *testing.T) {
	// bypass not disabled, odd defaultMode value is not echoed; the user can write to the file
	r := managedScan(t, "linux", func(home, sys string) {
		installClaudeCode(home)
		writeManaged(t, sys, "etc/claude-code", `{"permissions":{"defaultMode":"my-secret-mode-xyz"}}`, 0o644, 0o755)
	}, func(p string) (bool, bool) { return strings.HasSuffix(p, "managed-settings.json"), true })
	f := findAt(r, "agent.managed-settings", "managed-settings.json")
	if f == nil || f.Severity != model.Low || !strings.Contains(f.Title, "do not disable bypass-permissions") {
		t.Fatalf("gap finding: %+v", f)
	}
	if !strings.Contains(evJoin(f), "set (non-standard value)") || strings.Contains(reportBytes(t, r), "my-secret-mode-xyz") {
		t.Errorf("unexpected defaultMode value echoed")
	}
	w := findAt(r, "agent.managed-settings-writable", "managed-settings.json")
	if w == nil || w.Severity != model.Medium || !strings.Contains(evJoin(w), "current user can write to the file: yes") {
		t.Fatalf("writable finding: %+v", w)
	}
	if !strings.Contains(strings.Join(w.Remediation, "\n"), "chown") {
		t.Error("writable remediation lacks chown")
	}
	// world-writable folder is flagged even when the OS check says the user cannot write
	if runtime.GOOS != "windows" {
		r = managedScan(t, "linux", func(home, sys string) {
			installClaudeCode(home)
			writeManaged(t, sys, "etc/claude-code", `{"permissions":{"disableBypassPermissionsMode":"disable"}}`, 0o644, 0o777)
		}, func(string) (bool, bool) { return false, true })
		if w := findAt(r, "agent.managed-settings-writable", "managed-settings.json"); w == nil || !strings.Contains(evJoin(w), "writable by any local user") {
			t.Errorf("world-writable folder not flagged: %v", rulesOf(r))
		}
	}
	// write access unknown (Windows, or run as root): no writable claim, and the evidence says so
	r = managedScan(t, "windows", func(home, sys string) {
		installClaudeCode(home)
		writeManaged(t, sys, "Program Files/ClaudeCode", `{"permissions":{"disableBypassPermissionsMode":"disable"}}`, 0o644, 0o755)
	}, func(string) (bool, bool) { return false, false })
	if len(find(r, "agent.managed-settings-writable")) != 0 {
		t.Error("writable finding without knowledge")
	}
	if f := findAt(r, "agent.managed-settings", "managed-settings.json"); f == nil || !strings.Contains(evJoin(f), "could not be determined") {
		t.Errorf("unknown write access not stated: %+v", f)
	}
}

func TestManagedSettingsOtherDeliveries(t *testing.T) {
	// legacy Windows ProgramData file: not read by Claude Code, reported
	r := managedScan(t, "windows", func(home, sys string) {
		installClaudeCode(home)
		writeManaged(t, sys, "ProgramData/ClaudeCode", `{}`, 0o644, 0o755)
	}, nil)
	if f := findAt(r, "agent.managed-settings-legacy-path", "managed-settings.json"); f == nil || f.Severity != model.Low || !strings.Contains(f.Impact, "ignores") {
		t.Errorf("legacy path: %+v", f)
	}
	// macOS configuration profile: reported as managed, no "missing"
	r = managedScan(t, "darwin", func(home, sys string) {
		installClaudeCode(home)
		d := filepath.Join(sys, "Library/Managed Preferences")
		must(t, os.MkdirAll(d, 0o755))
		must(t, os.WriteFile(filepath.Join(d, "com.anthropic.claudecode.plist"), []byte("<plist/>"), 0o644))
	}, nil)
	if len(find(r, "agent.managed-settings-missing")) != 0 || len(find(r, "agent.managed-settings")) != 1 {
		t.Errorf("mdm profile: %v", rulesOf(r))
	}
	// drop-in directory only
	r = managedScan(t, "linux", func(home, sys string) {
		installClaudeCode(home)
		d := filepath.Join(sys, "etc/claude-code/managed-settings.d")
		must(t, os.MkdirAll(d, 0o755))
		must(t, os.WriteFile(filepath.Join(d, "10-deny.json"), []byte(`{}`), 0o644))
	}, func(string) (bool, bool) { return false, true })
	if f := findAt(r, "agent.managed-settings", "managed-settings.d"); f == nil || !strings.Contains(evJoin(f), "drop-in files: 1") {
		t.Errorf("drop-in only: %v", rulesOf(r))
	}
}

// The default write-access check asks the OS (access(2)); it must never create or change a file.
func TestOSCanWriteReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows write access is reported as unknown; ACLs are not evaluated")
	}
	if os.Geteuid() == 0 {
		can, known := osCanWrite("/tmp")
		if known || can {
			t.Error("as root the answer must be unknown")
		}
		return
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "managed-settings.json")
	must(t, os.WriteFile(f, []byte("{}"), 0o444))
	if can, known := osCanWrite(f); !known || can {
		t.Errorf("read-only file: can=%v known=%v", can, known)
	}
	must(t, os.Chmod(f, 0o644))
	if can, known := osCanWrite(f); !known || !can {
		t.Errorf("writable file: can=%v known=%v", can, known)
	}
	if st, _ := os.Stat(f); st.Size() != 2 {
		t.Error("file changed")
	}
	if _, known := osCanWrite(filepath.Join(dir, "nope")); !known {
		t.Error("missing path should be answered (no)")
	}
}
