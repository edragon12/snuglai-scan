package scan

import (
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func TestDec30VersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"PULUMIMCP-001", "0.1.5", false},
		{"PULUMIMCP-001", "0.1.6", true},
		{"PULUMIMCP-001", "0.2.0", true},
		{"PULUMIMCP-001", "v0.2.0", true},
		{"PULUMIMCP-001", "0.3.0", false},
		{"PULUMIMCP-001", "0.3.1", false},
		{"PULUMIMCP-002", "0.1.0", true},
		{"PULUMIMCP-002", "0.1.5", true},
		{"PULUMIMCP-002", "0.1.6", true},
		{"PULUMIMCP-002", "0.2.0", true},
		{"PULUMIMCP-002", "0.3.0", false},
		{"PULUMIMCP-002", "0.3.1", false},
		{"BENTOML-001", "1.3.9", false},
		{"BENTOML-001", "1.3.10", true},
		{"BENTOML-001", "1.4.0", true},
		{"BENTOML-001", "1.4.30", true},
		{"BENTOML-001", "1.4.40", true},
		{"BENTOML-001", "v1.4.40", true},
		{"BENTOML-001", "1.4.41", false},
		{"BENTOML-001", "1.5.0", false},
		{"BENTOML-002", "1.4.30", false},
		{"BENTOML-002", "1.4.31", true},
		{"BENTOML-002", "1.4.35", true},
		{"BENTOML-002", "1.4.40", true},
		{"BENTOML-002", "1.4.41", false},
		{"BENTOML-003", "1.4.30", false},
		{"BENTOML-003", "1.4.31", true},
		{"BENTOML-003", "1.4.32", false},
		{"BENTOML-003", "1.4.35", false},
		{"BENTOML-003", "1.4.36", false},
		{"BENTOML-004", "1.4.31", false},
		{"BENTOML-004", "1.4.35", false},
		{"BENTOML-004", "1.4.36", true},
		{"BENTOML-004", "1.4.40", true},
		{"BENTOML-004", "1.4.41", false},
	}
	for _, c := range cases {
		e, ok := byID[c.id]
		if !ok {
			t.Fatalf("missing entry %s", c.id)
		}
		if got := versionAffected(c.ver, e); got != c.want {
			t.Errorf("%s %s affected=%v want %v (introduced=%s last=%s fixed=%s)", c.id, c.ver, got, c.want, e.IntroducedIn, e.LastAffected, e.FixedIn)
		}
	}
}

func TestPulumiMCPPackageDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.2.0"}`)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.PULUMIMCP-001")
	if len(fs) != 1 {
		t.Fatalf("pulumi rce findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.Critical {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-82515" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if n := len(find(r, "vuln.PULUMIMCP-002")); n != 1 {
		t.Errorf("pulumi argument injection missing: %v", rulesOf(r))
	}
	if !strings.Contains(fs[0].Fix, "0.3.0") || !strings.Contains(fs[0].Fix, "127.0.0.1") {
		t.Errorf("fix: %s", fs[0].Fix)
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.1.5"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.PULUMIMCP-001")); n != 0 {
		t.Errorf("0.1.5 should be outside CVE-2026-82515: %v", rulesOf(r2))
	}
	if n := len(find(r2, "vuln.PULUMIMCP-002")); n != 1 {
		t.Errorf("0.1.5 should match CVE-2026-82516: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, ".npm-global", "lib", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.3.0"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.PULUMIMCP-001")) + len(find(r3, "vuln.PULUMIMCP-002")); n != 0 {
		t.Errorf("fixed 0.3.0 flagged: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, ".npm", "_npx", "pulumi1", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.1.6"}`)
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.PULUMIMCP-001")); n != 1 {
		t.Errorf("npx pulumi 0.1.6 missing: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, "projects", "iac", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.2.0"}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.PULUMIMCP-001")); n != 1 {
		t.Errorf("project node_modules pulumi missing: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, ".cursor", "mcp.json"),
		`{"mcpServers":{"pulumi":{"command":"npx","args":["-y","@pulumi/mcp-server@0.2.0","stdio"]}}}`)
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.PULUMIMCP-001")); n != 1 {
		t.Errorf("pinned MCP pulumi 0.2.0 missing: %v", rulesOf(r6))
	}

	home7 := t.TempDir()
	writeFile(t, filepath.Join(home7, ".cursor", "mcp.json"),
		`{"mcpServers":{"pulumi":{"command":"npx","args":["-y","@pulumi/mcp-server@0.3.0","stdio"]}}}`)
	r7 := Run(Config{Home: home7, SysRoot: home7, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r7, "vuln.PULUMIMCP-001")) + len(find(r7, "vuln.PULUMIMCP-002")); n != 0 {
		t.Errorf("pinned MCP pulumi 0.3.0 flagged: %v", rulesOf(r7))
	}

	home8 := t.TempDir()
	writeFile(t, filepath.Join(home8, ".cursor", "mcp.json"),
		`{"mcpServers":{"pulumi":{"command":"npx","args":["-y","@pulumi/mcp-server","stdio"]}}}`)
	r8 := Run(Config{Home: home8, SysRoot: home8, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r8, "vuln.PULUMIMCP-001")) + len(find(r8, "vuln.PULUMIMCP-002")); n != 0 {
		t.Errorf("unpinned MCP pulumi should not assume a vulnerable version: %v", rulesOf(r8))
	}
}

func TestPulumiMCPListenerExposure(t *testing.T) {
	run := func(home string, ls []RawListener, probe bool, prober func(int, []string) ProbeResult) *model.Report {
		return Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return ls, nil }, NoDocker: true, Probe: probe, Prober: prober})
	}

	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.2.0"}`)
	loop := run(home, []RawListener{{
		Addr: "127.0.0.1", Port: 3000, PID: 21, Process: "node",
		Cmdline: "node /usr/lib/node_modules/@pulumi/mcp-server/dist/index.js http",
	}}, false, nil)
	fs := find(loop, "service.pulumi-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Info {
		t.Fatalf("loopback pulumi: %+v rules=%v", fs, rulesOf(loop))
	}

	exposed := run(home, []RawListener{{
		Addr: "0.0.0.0", Port: 3000, PID: 22, Process: "node",
		Cmdline: "npx @pulumi/mcp-server http",
	}}, false, nil)
	fs = find(exposed, "service.pulumi-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("exposed pulumi: %+v", fs)
	}
	if !strings.Contains(fs[0].Fix, "rotate") {
		t.Errorf("exposed fix: %s", fs[0].Fix)
	}

	v6 := run(home, []RawListener{{
		Addr: "::", Port: 3001, PID: 23, Process: "pulumi-mcp-server",
		Cmdline: "pulumi-mcp-server http --host ::",
	}}, false, nil)
	fs = find(v6, "service.pulumi-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("ipv6 exposed pulumi: %+v", fs)
	}

	other := run(home, []RawListener{{
		Addr: "0.0.0.0", Port: 3000, PID: 24, Process: "node",
		Cmdline: "node server.js",
	}}, false, nil)
	if n := len(find(other, "service.pulumi-mcp")); n != 0 {
		t.Errorf("generic node listener flagged: %v", rulesOf(other))
	}

	called := false
	noProbe := run(home, []RawListener{{
		Addr: "127.0.0.1", Port: 3000, PID: 25, Process: "node",
		Cmdline: "npx @pulumi/mcp-server http",
	}}, false, func(int, []string) ProbeResult {
		called = true
		return ProbeResult{}
	})
	if called {
		t.Error("probe ran with Probe=false")
	}
	if n := len(find(noProbe, "service.pulumi-mcp")); n != 1 {
		t.Errorf("cmdline detection should work with --no-probe: %v", rulesOf(noProbe))
	}

	fixedHome := t.TempDir()
	writeFile(t, filepath.Join(fixedHome, ".npm-global", "lib", "node_modules", "@pulumi", "mcp-server", "package.json"),
		`{"name":"@pulumi/mcp-server","version":"0.3.0"}`)
	fixed := run(fixedHome, []RawListener{{
		Addr: "0.0.0.0", Port: 3000, PID: 26, Process: "node",
		Cmdline: "npx @pulumi/mcp-server http",
	}}, false, nil)
	if n := len(find(fixed, "service.pulumi-mcp")); n != 0 {
		t.Errorf("fixed 0.3.0 listener flagged: %v", rulesOf(fixed))
	}

	unknown := t.TempDir()
	probedHit := run(unknown, []RawListener{{
		Addr: "0.0.0.0", Port: 3002, PID: 27, Process: "node",
		Cmdline: "node mystery-pulumi-mcp.js",
	}}, true, func(port int, cands []string) ProbeResult {
		if port != 3002 {
			t.Errorf("probe port %d", port)
		}
		return ProbeResult{Service: "pulumi-mcp", Reached: true}
	})
	fs = find(probedHit, "service.pulumi-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("probe-identified exposed pulumi: %+v rules=%v", fs, rulesOf(probedHit))
	}
}

func TestBentoMLPackageDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "bentoml-1.4.40.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.4.40\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	for _, rule := range []string{"vuln.BENTOML-001", "vuln.BENTOML-002", "vuln.BENTOML-004"} {
		fs := find(r, rule)
		if len(fs) != 1 {
			t.Fatalf("%s findings = %d: %v", rule, len(fs), rulesOf(r))
		}
		if fs[0].Severity != model.High {
			t.Errorf("%s severity %s", rule, fs[0].Severity)
		}
		if !strings.Contains(strings.ToLower(fs[0].Impact), "untrusted bento") {
			t.Errorf("%s impact missing untrusted Bento: %s", rule, fs[0].Impact)
		}
		if strings.Contains(strings.ToLower(fs[0].Fix), "upgrade bentoml to 1.4.41") {
			t.Errorf("%s claimed an unverified fix: %s", rule, fs[0].Fix)
		}
	}
	if n := len(find(r, "vuln.BENTOML-003")); n != 0 {
		t.Errorf("1.4.40 should not match the 1.4.31-only CVE-2026-162155 entry: %v", rulesOf(r))
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "bentoml-1.3.9.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.3.9\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.BENTOML-001")) + len(find(r2, "vuln.BENTOML-002")) + len(find(r2, "vuln.BENTOML-003")) + len(find(r2, "vuln.BENTOML-004")); n != 0 {
		t.Errorf("bentoml 1.3.9 flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "bentoml-1.3.10.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.3.10\n")
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.BENTOML-001")); n != 1 {
		t.Errorf("bentoml 1.3.10 missing CVE-2026-162158: %v", rulesOf(r3))
	}
	if n := len(find(r3, "vuln.BENTOML-002")) + len(find(r3, "vuln.BENTOML-003")) + len(find(r3, "vuln.BENTOML-004")); n != 0 {
		t.Errorf("bentoml 1.3.10 should only match CVE-2026-162158: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "bentoml-1.4.31.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.4.31\n")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.BENTOML-001")) + len(find(r4, "vuln.BENTOML-002")) + len(find(r4, "vuln.BENTOML-003")); n != 3 {
		t.Errorf("bentoml 1.4.31 findings: %v", rulesOf(r4))
	}
	if n := len(find(r4, "vuln.BENTOML-004")); n != 0 {
		t.Errorf("1.4.31 should not match the 1.4.36+ CVE-2026-162155 entry: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "bentoml-1.4.32.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.4.32\n")
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.BENTOML-003")) + len(find(r5, "vuln.BENTOML-004")); n != 0 {
		t.Errorf("1.4.32 should be outside CVE-2026-162155: %v", rulesOf(r5))
	}
	if n := len(find(r5, "vuln.BENTOML-001")) + len(find(r5, "vuln.BENTOML-002")); n != 2 {
		t.Errorf("1.4.32 should still match 162158 and 162157: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, ".local", "share", "uv", "tools", "bentoml", "lib", "python3.12", "site-packages", "bentoml-1.4.36.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.4.36\n")
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.BENTOML-004")); n != 1 {
		t.Errorf("uv tool bentoml 1.4.36 missing CVE-2026-162155: %v", rulesOf(r6))
	}

	home7 := t.TempDir()
	writeFile(t, filepath.Join(home7, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "bentoml-1.4.41.dist-info", "METADATA"),
		"Name: bentoml\nVersion: 1.4.41\n")
	r7 := Run(Config{Home: home7, SysRoot: home7, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r7, "vuln.BENTOML-001")) + len(find(r7, "vuln.BENTOML-002")) + len(find(r7, "vuln.BENTOML-003")) + len(find(r7, "vuln.BENTOML-004")); n != 0 {
		t.Errorf("bentoml 1.4.41 flagged without a confirmed advisory range: %v", rulesOf(r7))
	}
}
