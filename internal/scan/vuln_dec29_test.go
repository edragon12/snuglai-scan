package scan

import (
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func TestDec29VersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"UITARS-001", "1.2.4", true},
		{"UITARS-001", "1.2.29", true},
		{"UITARS-001", "0.0.1", true},
		{"UITARS-001", "9.9.9", true},
		{"UITARS-001", "unpinned", true},
		{"UITARS-001", "", false},
		{"MCPSDK-001", "1.9.9", false},
		{"MCPSDK-001", "1.10.0", true},
		{"MCPSDK-001", "1.20.0", true},
		{"MCPSDK-001", "1.30.0", true},
		{"MCPSDK-001", "v1.30.0", true},
		{"MCPSDK-001", "1.30.1", false},
		{"MCPSDK-001", "1.31.0", false},
		{"MCPSDK-001", "2.0.0", false},
		{"MCPSDK-002", "1.30.1", false},
		{"MCPSDK-002", "2.0.0", true},
		{"MCPSDK-002", "2.0.5", true},
		{"MCPSDK-002", "v2.0.0", true},
		{"MCPSDK-002", "2.1.0", false},
		{"MCPSDK-002", "2.1.1", false},
		{"MCPSDK-002", "1.10.0", false},
		{"GMAILMCP-001", "1.1.9", false},
		{"GMAILMCP-001", "1.1.10", true},
		{"GMAILMCP-001", "1.1.11", true},
		{"GMAILMCP-001", "v1.1.11", true},
		{"GMAILMCP-001", "1.1.12", false},
		{"GMAILMCP-001", "1.2.0", false},
		{"ADALFLOW-001", "1.1.4", false},
		{"ADALFLOW-001", "1.1.5", true},
		{"ADALFLOW-001", "1.1.9", true},
		{"ADALFLOW-001", "1.1.13", true},
		{"ADALFLOW-001", "v1.1.13", true},
		{"ADALFLOW-001", "1.1.14", false},
		{"ADALFLOW-001", "1.2.0", false},
		{"ADALFLOWRT-001", "0.0.1", true},
		{"ADALFLOWRT-001", "1.1.5", true},
		{"ADALFLOWCM-001", "1.0.0", true},
		{"ADALFLOWCM-001", "", false},
	}
	for _, c := range cases {
		e, ok := byID[c.id]
		if !ok {
			t.Fatalf("missing entry %s", c.id)
		}
		if got := versionAffected(c.ver, e); got != c.want {
			t.Errorf("%s %s affected=%v want %v (introduced=%s fixed=%s any=%v)", c.id, c.ver, got, c.want, e.IntroducedIn, e.FixedIn, e.AnyVersion)
		}
	}
}

func TestUITARSPackageDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "mcp-http-server", "package.json"),
		`{"name":"mcp-http-server","version":"1.2.4"}`)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.UITARS-001")
	if len(fs) != 1 {
		t.Fatalf("ui-tars vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.Critical {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) < 2 || fs[0].Refs[0] != "CVE-2026-81735" || fs[0].Refs[1] != "GHSA-h392-jwjc-v348" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "127.0.0.1") {
		t.Errorf("fix: %s", fs[0].Fix)
	}
	if len(fs[0].Remediation) < 2 {
		t.Errorf("missing remediation")
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "@agent-infra", "mcp-server-commands", "package.json"),
		`{"name":"@agent-infra/mcp-server-commands","version":"1.2.29"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.UITARS-001")); n != 1 {
		t.Errorf("commands package missing: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, ".npm", "_npx", "abc123", "node_modules", "@agent-infra", "mcp-server-filesystem", "package.json"),
		`{"name":"@agent-infra/mcp-server-filesystem","version":"1.2.20"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.UITARS-001")); n != 1 {
		t.Errorf("npx filesystem package missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, ".cursor", "mcp.json"),
		`{"mcpServers":{"fs":{"command":"npx","args":["-y","@agent-infra/mcp-server-filesystem"]}}}`)
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.UITARS-001")); n != 1 {
		t.Errorf("unpinned MCP UI-TARS missing: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, "projects", "agent", "node_modules", "mcp-http-server", "package.json"),
		`{"name":"mcp-http-server","version":"1.2.4"}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.UITARS-001")); n != 1 {
		t.Errorf("project node_modules UI-TARS missing: %v", rulesOf(r5))
	}
}

func TestUITARSListenerExposure(t *testing.T) {
	run := func(ls []RawListener, probe bool, prober func(int, []string) ProbeResult) *model.Report {
		home := t.TempDir()
		return Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return ls, nil }, NoDocker: true, Probe: probe, Prober: prober})
	}

	loop := run([]RawListener{{
		Addr: "127.0.0.1", Port: 8090, PID: 11, Process: "node",
		Cmdline: "node /usr/lib/node_modules/mcp-http-server/dist/index.js",
	}}, false, nil)
	fs := find(loop, "service.ui-tars-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Info {
		t.Fatalf("loopback ui-tars: %+v rules=%v", fs, rulesOf(loop))
	}

	exposed := run([]RawListener{{
		Addr: "0.0.0.0", Port: 8090, PID: 12, Process: "node",
		Cmdline: "npx @agent-infra/mcp-server-commands",
	}}, false, nil)
	fs = find(exposed, "service.ui-tars-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("exposed ui-tars: %+v", fs)
	}

	v6 := run([]RawListener{{
		Addr: "::", Port: 8091, PID: 13, Process: "mcp-http-server",
		Cmdline: "mcp-http-server --host ::",
	}}, false, nil)
	fs = find(v6, "service.ui-tars-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("ipv6 exposed ui-tars: %+v", fs)
	}

	other := run([]RawListener{{
		Addr: "0.0.0.0", Port: 8090, PID: 14, Process: "node",
		Cmdline: "node server.js",
	}}, false, nil)
	if n := len(find(other, "service.ui-tars-mcp")); n != 0 {
		t.Errorf("generic node listener flagged: %v", rulesOf(other))
	}

	called := false
	noProbe := run([]RawListener{{
		Addr: "127.0.0.1", Port: 8090, PID: 15, Process: "node",
		Cmdline: "npx mcp-http-server",
	}}, false, func(int, []string) ProbeResult {
		called = true
		return ProbeResult{}
	})
	if called {
		t.Error("probe ran with Probe=false")
	}
	if n := len(find(noProbe, "service.ui-tars-mcp")); n != 1 {
		t.Errorf("cmdline detection should work with --no-probe: %v", rulesOf(noProbe))
	}

	probed := run([]RawListener{{
		Addr: "0.0.0.0", Port: 8092, PID: 16, Process: "node",
		Cmdline: "node mystery.js",
	}}, true, func(port int, cands []string) ProbeResult {
		if port != 8092 {
			t.Errorf("probe port %d", port)
		}
		return ProbeResult{}
	})
	if n := len(find(probed, "service.ui-tars-mcp")); n != 0 {
		t.Errorf("unrelated node mystery.js should not match without a UI-TARS hint: %v", rulesOf(probed))
	}

	probedHit := run([]RawListener{{
		Addr: "0.0.0.0", Port: 8093, PID: 17, Process: "node",
		Cmdline: "npx @agent-infra/mcp-http-bridge",
	}}, true, func(port int, cands []string) ProbeResult {
		return ProbeResult{Service: "ui-tars-mcp", Reached: true}
	})
	fs = find(probedHit, "service.ui-tars-mcp")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("probe-identified exposed ui-tars: %+v rules=%v", fs, rulesOf(probedHit))
	}
}

func TestMCPSDKVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@modelcontextprotocol", "sdk", "package.json"),
		`{"name":"@modelcontextprotocol/sdk","version":"1.30.0"}`)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.MCPSDK-001")
	if len(fs) != 1 {
		t.Fatalf("mcp sdk 1.x findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160880" {
		t.Errorf("refs %v", fs[0].Refs)
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "@modelcontextprotocol", "sdk", "package.json"),
		`{"name":"@modelcontextprotocol/sdk","version":"1.30.1"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.MCPSDK-001")) + len(find(r2, "vuln.MCPSDK-002")); n != 0 {
		t.Errorf("fixed 1.30.1 flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "projects", "mcp-app", "node_modules", "@modelcontextprotocol", "sdk", "package.json"),
		`{"name":"@modelcontextprotocol/sdk","version":"2.0.0"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.MCPSDK-002")); n != 1 {
		t.Errorf("project node_modules sdk 2.0.0 missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "projects", "mcp-app", "node_modules", "@modelcontextprotocol", "sdk", "package.json"),
		`{"name":"@modelcontextprotocol/sdk","version":"2.1.0"}`)
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.MCPSDK-001")) + len(find(r4, "vuln.MCPSDK-002")); n != 0 {
		t.Errorf("fixed 2.1.0 flagged: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, ".npm-global", "lib", "node_modules", "@modelcontextprotocol", "sdk", "package.json"),
		`{"name":"@modelcontextprotocol/sdk","version":"1.9.0"}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.MCPSDK-001")) + len(find(r5, "vuln.MCPSDK-002")); n != 0 {
		t.Errorf("sdk 1.9.0 flagged: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, ".cursor", "mcp.json"),
		`{"mcpServers":{"sdk":{"command":"npx","args":["-y","@modelcontextprotocol/sdk@1.29.0"]}}}`)
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.MCPSDK-001")); n != 1 {
		t.Errorf("MCP pin sdk missing: %v", rulesOf(r6))
	}
}

func TestGmailMCPVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@gongrzhe", "server-gmail-autoauth-mcp", "package.json"),
		`{"name":"@gongrzhe/server-gmail-autoauth-mcp","version":"1.1.11"}`)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.GMAILMCP-001")
	if len(fs) != 1 {
		t.Fatalf("gmail vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-161558" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "download_attachment") {
		t.Errorf("fix: %s", fs[0].Fix)
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "@gongrzhe", "server-gmail-autoauth-mcp", "package.json"),
		`{"name":"@gongrzhe/server-gmail-autoauth-mcp","version":"1.1.9"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.GMAILMCP-001")); n != 0 {
		t.Errorf("gmail 1.1.9 flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		`{"mcpServers":{"gmail":{"command":"npx","args":["-y","@gongrzhe/server-gmail-autoauth-mcp@1.1.10"]}}}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "darwin", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.GMAILMCP-001")); n != 1 {
		t.Errorf("Claude Desktop gmail pin missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, ".cursor", "mcp.json"),
		`{"mcpServers":{"gmail":{"command":"npx","args":["-y","@gongrzhe/server-gmail-autoauth-mcp"]}}}`)
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.GMAILMCP-001")); n != 1 {
		t.Errorf("unpinned Cursor gmail MCP missing: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, ".npm-global", "lib", "node_modules", "@gongrzhe", "server-gmail-autoauth-mcp", "package.json"),
		`{"name":"@gongrzhe/server-gmail-autoauth-mcp","version":"1.1.12"}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.GMAILMCP-001")); n != 0 {
		t.Errorf("gmail 1.1.12 flagged: %v", rulesOf(r5))
	}
}

func TestAdalflowVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "adalflow-1.1.13.dist-info", "METADATA"),
		"Name: adalflow\nVersion: 1.1.13\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.ADALFLOW-001")
	if len(fs) != 1 {
		t.Fatalf("adalflow vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.Critical {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if !strings.Contains(fs[0].Fix, "1.1.4") || !strings.Contains(strings.ToLower(fs[0].Fix), "rotate") {
		t.Errorf("fix: %s", fs[0].Fix)
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "adalflow-1.1.4.dist-info", "METADATA"),
		"Name: adalflow\nVersion: 1.1.4\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.ADALFLOW-001")); n != 0 {
		t.Errorf("clean adalflow 1.1.4 flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "adalflow-1.1.5.dist-info", "METADATA"),
		"Name: adalflow\nVersion: 1.1.5\n")
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.ADALFLOW-001")); n != 1 {
		t.Errorf("adalflow 1.1.5 missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "adalflow-1.1.14.dist-info", "METADATA"),
		"Name: adalflow\nVersion: 1.1.14\n")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.ADALFLOW-001")); n != 0 {
		t.Errorf("adalflow 1.1.14 flagged: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, ".local", "share", "uv", "tools", "adalflow", "lib", "python3.12", "site-packages", "adalflow-1.1.8.dist-info", "METADATA"),
		"Name: adalflow\nVersion: 1.1.8\n")
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.ADALFLOW-001")); n != 1 {
		t.Errorf("uv tool adalflow missing: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "adalflow_runtime-0.1.0.dist-info", "METADATA"),
		"Name: adalflow-runtime\nVersion: 0.1.0\n")
	writeFile(t, filepath.Join(home6, "projects", "ml", "venv", "lib", "python3.11", "site-packages", "adalflow_common-0.1.0.dist-info", "METADATA"),
		"Name: adalflow-common\nVersion: 0.1.0\n")
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.ADALFLOWRT-001")); n != 1 {
		t.Errorf("adalflow-runtime missing: %v", rulesOf(r6))
	}
	if n := len(find(r6, "vuln.ADALFLOWCM-001")); n != 1 {
		t.Errorf("adalflow-common missing: %v", rulesOf(r6))
	}
	if fs := find(r6, "vuln.ADALFLOWRT-001"); len(fs) == 1 && fs[0].Severity != model.Critical {
		t.Errorf("runtime severity %s", fs[0].Severity)
	}
}
