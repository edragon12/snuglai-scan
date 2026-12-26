package scan

import (
	"os"
	"path/filepath"
	"testing"

	"snuglai-scan/internal/model"
)

func TestVersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"MAGNITUDE-001", "0.1.3", true},
		{"MAGNITUDE-001", "0.0.15", true},
		{"MAGNITUDE-001", "0.1.4", false},
		{"MAGNITUDE-001", "0.3.31", false},
		{"AIJAIL-001", "3.7.9", false},
		{"AIJAIL-001", "3.8.0", true},
		{"AIJAIL-001", "3.10.1", true},
		{"AIJAIL-001", "3.10.2", false},
		{"AIJAIL-001", "3.11.0", false},
		{"LLMDROUTER-001", "0.3.9", false},
		{"LLMDROUTER-001", "0.4.0", true},
		{"LLMDROUTER-001", "1.1.0", true},
		{"LLMDROUTER-001", "1.1.1", false},
		{"LLMDROUTER-001", "1.2.0", false},
	}
	for _, c := range cases {
		e, ok := byID[c.id]
		if !ok {
			t.Fatalf("missing entry %s", c.id)
		}
		if got := versionAffected(c.ver, e); got != c.want {
			t.Errorf("%s %s affected=%v want %v (introduced=%s fixed=%s)", c.id, c.ver, got, c.want, e.IntroducedIn, e.FixedIn)
		}
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDec26CLIVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".magnitude", "cli", "0.1.3", "magnitude"), "cli")
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@magnitudedev", "cli", "package.json"),
		`{"name":"@magnitudedev/cli","version":"0.0.15"}`)
	writeFile(t, filepath.Join(home, ".cargo", ".crates2.json"),
		`{"installs":{"ai-jail 3.10.1 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["ai-jail"]}}}`)
	writeFile(t, filepath.Join(home, ".config", "ai-jail", "config.toml"), "protect_git_metadata = true\n")

	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})

	if n := len(find(r, "vuln.MAGNITUDE-001")); n < 1 {
		t.Errorf("magnitude vuln missing: %v", rulesOf(r))
	}
	if n := len(find(r, "vuln.AIJAIL-001")); n != 1 {
		t.Errorf("ai-jail vuln findings = %d: %v", n, rulesOf(r))
	}
	has(t, r, "app.magnitude", "Magnitude CLI", model.Info)
	has(t, r, "app.ai-jail", "ai-jail", model.Info)

	// fixed / out-of-range versions must not fire
	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".magnitude", "cli", "0.1.4", "magnitude"), "cli")
	writeFile(t, filepath.Join(home2, ".cargo", ".crates2.json"),
		`{"installs":{"ai-jail 3.10.2 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["ai-jail"]}}}`)
	writeFile(t, filepath.Join(home2, ".cargo", ".crates.toml"),
		"[v1]\n\"ai-jail 3.7.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"ai-jail\"]\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.MAGNITUDE-001")); n != 0 {
		t.Errorf("fixed magnitude flagged: %v", rulesOf(r2))
	}
	// 3.10.2 is fixed; 3.7.0 is before introduced_in
	if n := len(find(r2, "vuln.AIJAIL-001")); n != 0 {
		t.Errorf("ai-jail false positive: %v", rulesOf(r2))
	}
}

func TestLLMDRouterContainerVersionBounds(t *testing.T) {
	cases := []struct {
		image string
		want  bool
	}{
		{"ghcr.io/llm-d/llm-d-router-disagg-sidecar:v0.3.9", false},
		{"ghcr.io/llm-d/llm-d-router-disagg-sidecar:v0.4.0", true},
		{"ghcr.io/llm-d/llm-d-router-disagg-sidecar:v1.1.0", true},
		{"ghcr.io/llm-d/llm-d-router-disagg-sidecar:1.1.0", true},
		{"ghcr.io/llm-d/llm-d-router-disagg-sidecar:v1.1.1", false},
		{"ghcr.io/llm-d/llm-d-router-disagg-sidecar:v1.2.0", false},
	}
	for _, c := range cases {
		home := t.TempDir()
		r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return nil, nil },
			Docker:    func() (string, error) { return c.image + "|sidecar|127.0.0.1:8000->8000/tcp\n", nil }})
		got := len(find(r, "vuln.LLMDROUTER-001")) > 0
		if got != c.want {
			t.Errorf("%s: flagged=%v want %v (%v)", c.image, got, c.want, rulesOf(r))
		}
		if c.want {
			fs := find(r, "vuln.LLMDROUTER-001")
			if fs[0].Severity != model.High {
				t.Errorf("%s: severity %s", c.image, fs[0].Severity)
			}
			if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160128" {
				t.Errorf("%s: refs %v", c.image, fs[0].Refs)
			}
			if len(fs[0].Remediation) < 2 {
				t.Errorf("%s: missing remediation", c.image)
			}
		}
	}
}

func TestMagnitudeProbeReadsHealthVersion(t *testing.T) {
	srv := corsServer("null", 0)
	defer srv.Close()
	r := defaultProber(newProbeClient())(portOf(t, srv), []string{"magnitude"})
	if r.Service != "magnitude" || r.Version != "0.1.3" {
		t.Errorf("magnitude probe: %+v", r)
	}
}
