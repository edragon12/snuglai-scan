package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"snuglai-scan/internal/fixture"
	"snuglai-scan/internal/model"
)

func skipPOSIXPerm(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not available on Windows")
	}
}

func TestPermSeverityTable(t *testing.T) {
	cases := []struct {
		name      string
		goos      string
		file, dir os.FileMode
		haveDir   bool
		want      model.Severity
		evid      string
	}{
		{"600 in 700", "linux", 0o600, 0o700, true, model.Medium, "severity lowered from High to Medium"},
		{"600 in 755", "linux", 0o600, 0o755, true, model.Medium, "file mode 0600 (owner-only)"},
		{"400 in 700", "darwin", 0o400, 0o700, true, model.Medium, "file mode 0400 (owner-only)"},
		{"644 world-readable", "linux", 0o644, 0o755, true, model.High, "readable by every local user"},
		{"640 group-readable", "linux", 0o640, 0o750, true, model.High, "readable by other members of the file's group"},
		{"600 in group-writable dir", "linux", 0o600, 0o775, true, model.High, "writable by group/other"},
		{"600 in world-writable dir", "linux", 0o600, 0o777, true, model.High, "mode 0777"},
		{"600 dir unknown", "linux", 0o600, 0, false, model.High, "could not be checked"},
		{"windows stays High", "windows", 0o666, 0o777, true, model.High, "ACLs"},
	}
	for _, c := range cases {
		sev, ev := permSeverity(c.goos, c.file, c.dir, c.haveDir)
		if sev != c.want {
			t.Errorf("%s: severity %s, want %s", c.name, sev, c.want)
		}
		if !strings.Contains(strings.Join(ev, " "), c.evid) {
			t.Errorf("%s: evidence %q lacks %q", c.name, ev, c.evid)
		}
	}
}

// scanHome builds the standard fixture, lets the caller change permissions, and scans it.
func scanHome(t *testing.T, tweak func(home string)) *model.Report {
	t.Helper()
	p, err := fixture.Build(t.TempDir(), "linux")
	if err != nil {
		t.Fatal(err)
	}
	tweak(p.Home)
	return Run(Config{Home: p.Home, SysRoot: p.SysRoot, OS: "linux", Env: func(string) string { return "" }})
}

func secretFinding(t *testing.T, r *model.Report, path string) model.Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Path == path && strings.HasPrefix(f.Rule, "secret.") {
			return f
		}
	}
	t.Fatalf("no secret finding for %s", path)
	return model.Finding{}
}

func TestSecretSeverityFollowsPermissions(t *testing.T) {
	skipPOSIXPerm(t)
	// Case 1: owner-only file in a normal (755) folder -> Medium, with reason and rotate advice kept.
	r := scanHome(t, func(home string) {
		_ = os.Chmod(filepath.Join(home, "projects/app/.env"), 0o600) // was 0644 (High)
	})
	f := secretFinding(t, r, "~/projects/app/.env")
	if f.Severity != model.Medium {
		t.Fatalf("0600 file in 755 dir: severity %s, want Medium", f.Severity)
	}
	ev := strings.Join(f.Evidence, "\n")
	if !strings.Contains(ev, "file mode 0600 (owner-only)") || !strings.Contains(ev, "directory with mode 0755") || !strings.Contains(ev, "severity lowered from High to Medium") {
		t.Errorf("evidence must state modes and the reason: %v", f.Evidence)
	}
	if !strings.Contains(strings.ToLower(f.Fix), "rotate") || !strings.Contains(f.Fix, "secret manager") {
		t.Errorf("fix text must still say rotate / secret manager: %q", f.Fix)
	}
	if !strings.Contains(strings.ToLower(f.Remediation[0]), "rotate") {
		t.Errorf("first remediation step must be rotation: %q", f.Remediation[0])
	}

	// Case 2: the default stays High: world-readable file...
	f = secretFinding(t, r, "~/.zshrc")
	if f.Severity != model.High || !strings.Contains(strings.Join(f.Evidence, " "), "readable by every local user") {
		t.Errorf("0644 file must stay High with its mode in the evidence: %s %v", f.Severity, f.Evidence)
	}
	// ...and an owner-only file in a group/other-writable folder.
	f = secretFinding(t, r, "~/projects/shared/.env")
	if f.Severity != model.High || !strings.Contains(strings.Join(f.Evidence, " "), "writable by group/other") {
		t.Errorf("0600 file in a 777 dir must stay High: %s %v", f.Severity, f.Evidence)
	}
	// group-readable file
	r = scanHome(t, func(home string) { _ = os.Chmod(filepath.Join(home, ".config/someapp/config.json"), 0o640) })
	if f = secretFinding(t, r, "~/.config/someapp/config.json"); f.Severity != model.High {
		t.Errorf("0640 file must be High, got %s", f.Severity)
	}
	// dropping group write on the dir turns the shared case Medium
	r = scanHome(t, func(home string) { _ = os.Chmod(filepath.Join(home, "projects/shared"), 0o700) })
	if f = secretFinding(t, r, "~/projects/shared/.env"); f.Severity != model.Medium {
		t.Errorf("0600 file in a 700 dir must be Medium, got %s", f.Severity)
	}
}

func TestMCPPlaintextSecretSeverityFollowsPermissions(t *testing.T) {
	skipPOSIXPerm(t)
	sevOf := func(r *model.Report) model.Severity {
		for _, f := range r.Findings {
			if f.Rule == "mcp.plaintext-secret" && strings.Contains(f.Title, `"github"`) {
				return f.Severity
			}
		}
		t.Fatal("github MCP secret not found")
		return 0
	}
	r := scanHome(t, func(home string) {}) // fixture: mcp.json is 0644
	if sevOf(r) != model.High {
		t.Errorf("0644 mcp.json: want High")
	}
	r = scanHome(t, func(home string) { _ = os.Chmod(filepath.Join(home, ".cursor/mcp.json"), 0o600) })
	if sevOf(r) != model.Medium {
		t.Errorf("0600 mcp.json: want Medium (the secrets check must not raise it back to High)")
	}
}
