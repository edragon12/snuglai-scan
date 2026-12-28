package scan

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func TestDec28VersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"VIBEKANBAN-001", "0.1.46", true},
		{"VIBEKANBAN-001", "0.1.44", true},
		{"VIBEKANBAN-001", "v0.1.33", true},
		{"VIBEKANBAN-001", "0.1.47", false},
		{"VIBEKANBAN-001", "0.1.48", false},
		{"VIBEKANBAN-001", "garbage", false},
		{"JUPYTERMCP-001", "0.22.0", false},
		{"JUPYTERMCP-001", "0.22.1", true},
		{"JUPYTERMCP-001", "1.0.0", true},
		{"JUPYTERMCP-001", "2.2.5", true},
		{"JUPYTERMCP-001", "v2.2.5", true},
		{"JUPYTERMCP-001", "2.2.6", false},
		{"JUPYTERMCP-001", "2.3.3", false},
		{"OBSIDIANMCP-001", "0.13.3", true},
		{"OBSIDIANMCP-001", "0.12.0", true},
		{"OBSIDIANMCP-001", "0.13.4", false},
		{"OBSIDIANMCP-001", "0.14.0", false},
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

func TestVibeKanbanVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "vibe-kanban", "package.json"),
		`{"name":"vibe-kanban","version":"0.1.46"}`)
	writeFile(t, filepath.Join(home, ".vibe-kanban", "package.json"), `{"name":"vibe-kanban","version":"0.1.46"}`)

	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.VIBEKANBAN-001")
	if len(fs) != 1 {
		t.Fatalf("vibe-kanban vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160695" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "0.1.47") {
		t.Errorf("fix: %s", fs[0].Fix)
	}
	if len(fs[0].Remediation) < 2 {
		t.Errorf("missing remediation")
	}
	has(t, r, "app.vibe-kanban", "Vibe Kanban", model.Info)

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "vibe-kanban", "package.json"),
		`{"name":"vibe-kanban","version":"0.1.47"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.VIBEKANBAN-001")); n != 0 {
		t.Errorf("fixed vibe-kanban flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, ".npm", "_npx", "abc123", "node_modules", "vibe-kanban", "package.json"),
		`{"name":"vibe-kanban","version":"0.1.44"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.VIBEKANBAN-001")); n != 1 {
		t.Errorf("npx cache vibe-kanban missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "opt", "homebrew", "Cellar", "vibe-kanban", "0.1.48", "INSTALL_RECEIPT.json"), "{}")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.VIBEKANBAN-001")); n != 0 {
		t.Errorf("homebrew 0.1.48 flagged: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, ".cargo", ".crates2.json"),
		`{"installs":{"vibe-kanban 0.1.42 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["vibe-kanban"]}}}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.VIBEKANBAN-001")); n != 1 {
		t.Errorf("cargo vibe-kanban missing: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, ".vibe-kanban", "readme.txt"), "present but no version metadata\n")
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.VIBEKANBAN-001")); n != 0 {
		t.Errorf("unversioned vibe-kanban install flagged: %v", rulesOf(r6))
	}
	has(t, r6, "app.vibe-kanban", "Vibe Kanban", model.Info)

	home7 := t.TempDir()
	writeFile(t, filepath.Join(home7, ".cursor", "mcp.json"),
		`{"mcpServers":{"vk":{"command":"npx","args":["-y","vibe-kanban@0.1.46"]}}}`)
	r7 := Run(Config{Home: home7, SysRoot: home7, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r7, "vuln.VIBEKANBAN-001")); n != 1 {
		t.Errorf("MCP pin vibe-kanban missing: %v", rulesOf(r7))
	}
}

func TestJupyterMCPVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "projects", "ai-stack", "venv", "lib", "python3.11", "site-packages", "jupyter_mcp_server-2.2.5.dist-info", "METADATA"),
		"Name: jupyter-mcp-server\nVersion: 2.2.5\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.JUPYTERMCP-001")
	if len(fs) != 1 {
		t.Fatalf("jupyter vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160650" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "2.2.6") {
		t.Errorf("fix: %s", fs[0].Fix)
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "projects", "ai-stack", "venv", "lib", "python3.11", "site-packages", "jupyter_mcp_server-2.2.6.dist-info", "METADATA"),
		"Name: jupyter-mcp-server\nVersion: 2.2.6\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.JUPYTERMCP-001")); n != 0 {
		t.Errorf("fixed jupyter flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "projects", "ai-stack", "venv", "lib", "python3.11", "site-packages", "jupyter_mcp_server-0.22.0.dist-info", "METADATA"),
		"Name: jupyter-mcp-server\nVersion: 0.22.0\n")
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.JUPYTERMCP-001")); n != 0 {
		t.Errorf("jupyter 0.22.0 flagged: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, ".local", "share", "uv", "tools", "jupyter-mcp-server", "lib", "python3.12", "site-packages", "jupyter_mcp_server-0.22.1.dist-info", "METADATA"),
		"Name: jupyter-mcp-server\nVersion: 0.22.1\n")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.JUPYTERMCP-001")); n != 1 {
		t.Errorf("uv tool jupyter missing: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, ".cursor", "mcp.json"),
		`{"mcpServers":{"jupyter":{"command":"uvx","args":["jupyter-mcp-server==2.2.5"]}}}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.JUPYTERMCP-001")); n != 1 {
		t.Errorf("MCP pin jupyter missing: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, ".cursor", "mcp.json"),
		`{"mcpServers":{"jupyter":{"command":"uvx","args":["jupyter-mcp-server@latest"]}}}`)
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.JUPYTERMCP-001")); n != 0 {
		t.Errorf("unpinned jupyter MCP flagged as vulnerable version: %v", rulesOf(r6))
	}

	home7 := t.TempDir()
	r7 := Run(Config{Home: home7, SysRoot: home7, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil },
		Docker: func() (string, error) {
			return "datalayer/jupyter-mcp-server:2.2.5|jupyter|127.0.0.1:4040->4040/tcp\n", nil
		}})
	if n := len(find(r7, "vuln.JUPYTERMCP-001")); n != 1 {
		t.Errorf("docker jupyter 2.2.5 missing: %v", rulesOf(r7))
	}

	home8 := t.TempDir()
	r8 := Run(Config{Home: home8, SysRoot: home8, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil },
		Docker: func() (string, error) {
			return "datalayer/jupyter-mcp-server:2.2.6|jupyter|127.0.0.1:4040->4040/tcp\n", nil
		}})
	if n := len(find(r8, "vuln.JUPYTERMCP-001")); n != 0 {
		t.Errorf("docker jupyter 2.2.6 flagged: %v", rulesOf(r8))
	}

	home9 := t.TempDir()
	writeFile(t, filepath.Join(home9, "projects", "ai", "docker-compose.yml"),
		"services:\n  jupyter:\n    image: datalayer/jupyter-mcp-server:2.2.4\n")
	r9 := Run(Config{Home: home9, SysRoot: home9, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r9, "vuln.JUPYTERMCP-001")); n != 1 {
		t.Errorf("compose jupyter missing: %v", rulesOf(r9))
	}

	home10 := t.TempDir()
	writeFile(t, filepath.Join(home10, "jupyter-mcp-server", "pyproject.toml"),
		"[project]\nname = \"jupyter_mcp_server\"\nversion = \"2.2.5\"\n")
	r10 := Run(Config{Home: home10, SysRoot: home10, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r10, "vuln.JUPYTERMCP-001")); n != 1 {
		t.Errorf("checkout jupyter missing: %v", rulesOf(r10))
	}
}

func TestObsidianMCPVersionDetection(t *testing.T) {
	home := t.TempDir()
	vault := filepath.Join(home, "Documents", "Notes")
	writeFile(t, filepath.Join(vault, ".obsidian", "plugins", "semantic-vault-mcp", "manifest.json"),
		`{"id":"semantic-vault-mcp","name":"Semantic Notes Vault MCP","version":"0.13.3"}`)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.OBSIDIANMCP-001")
	if len(fs) != 1 {
		t.Fatalf("obsidian vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160654" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "0.13.4") {
		t.Errorf("fix: %s", fs[0].Fix)
	}
	has(t, r, "app.obsidian-mcp", "Semantic Notes Vault MCP", model.Info)

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "Documents", "Notes", ".obsidian", "plugins", "semantic-vault-mcp", "manifest.json"),
		`{"id":"semantic-vault-mcp","name":"Semantic Notes Vault MCP","version":"0.13.4"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.OBSIDIANMCP-001")); n != 0 {
		t.Errorf("fixed obsidian plugin flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, ".config", "obsidian", "obsidian.json"),
		`{"vaults":{"abc":{"path":"`+filepath.ToSlash(filepath.Join(home3, "vaults", "work"))+`"}}}`)
	writeFile(t, filepath.Join(home3, "vaults", "work", ".obsidian", "plugins", "semantic-vault-mcp", "manifest.json"),
		`{"id":"semantic-vault-mcp","name":"Semantic Notes Vault MCP","version":"0.12.1"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.OBSIDIANMCP-001")); n != 1 {
		t.Errorf("obsidian.json vault plugin missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "Documents", "Notes", ".obsidian", "plugins", "obsidian-mcp-plugin", "manifest.json"),
		`{"id":"obsidian-mcp-plugin","name":"Obsidian MCP Plugin","version":"0.1.4"}`)
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.OBSIDIANMCP-001")); n != 0 {
		t.Errorf("unrelated obsidian-mcp-plugin flagged: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, "Documents", "Notes", ".obsidian", "plugins", "semantic-vault-mcp", "manifest.json"),
		`{"id":"semantic-vault-mcp","name":"Semantic Notes Vault MCP"}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.OBSIDIANMCP-001")); n != 0 {
		t.Errorf("unversioned plugin flagged: %v", rulesOf(r5))
	}
}

func TestVibeKanbanListenerAndHostOrigin(t *testing.T) {
	run := func(ls []RawListener, probe bool, prober func(int, []string) ProbeResult, hostProbe func(int) VibeHostResult) *model.Report {
		home := t.TempDir()
		cfg := Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return ls, nil }, NoDocker: true, Probe: probe, Prober: prober, VibeHostProbe: hostProbe}
		return Run(cfg)
	}

	loop := run([]RawListener{{
		Addr: "127.0.0.1", Port: 41234, PID: 42, Process: "vibe-kanban",
		Cmdline: "vibe-kanban",
	}}, false, nil, nil)
	fs := find(loop, "service.vibe-kanban")
	if len(fs) != 1 || fs[0].Severity != model.Info {
		t.Fatalf("loopback vibe: %+v rules=%v", fs, rulesOf(loop))
	}

	exposed := run([]RawListener{{
		Addr: "0.0.0.0", Port: 41234, PID: 42, Process: "node",
		Cmdline: "node /usr/lib/node_modules/vibe-kanban/bin/cli.js",
	}}, false, nil, nil)
	fs = find(exposed, "service.vibe-kanban")
	if len(fs) != 1 || fs[0].Severity != model.High {
		t.Fatalf("exposed vibe: %+v", fs)
	}

	other := run([]RawListener{{
		Addr: "127.0.0.1", Port: 41234, PID: 3, Process: "node",
		Cmdline: "node server.js",
	}}, false, nil, nil)
	if n := len(find(other, "service.vibe-kanban")); n != 0 {
		t.Errorf("generic node listener flagged: %v", rulesOf(other))
	}

	calledProbe, calledHost := false, false
	noProbe := run([]RawListener{{
		Addr: "127.0.0.1", Port: 41234, PID: 5, Process: "vibe-kanban",
		Cmdline: "npx vibe-kanban",
	}}, false, func(int, []string) ProbeResult {
		calledProbe = true
		return ProbeResult{}
	}, func(int) VibeHostResult {
		calledHost = true
		return VibeHostResult{}
	})
	if calledProbe || calledHost {
		t.Error("probe ran with Probe=false")
	}
	if n := len(find(noProbe, "service.vibe-kanban")); n != 1 {
		t.Errorf("cmdline detection should work with --no-probe: %v", rulesOf(noProbe))
	}
	if n := len(find(noProbe, "service.vibe-kanban-host-origin")); n != 0 {
		t.Errorf("host/origin finding with probes disabled: %v", rulesOf(noProbe))
	}

	probed := run([]RawListener{{
		Addr: "127.0.0.1", Port: 41234, PID: 6, Process: "vibe-kanban",
	}}, true, func(port int, cands []string) ProbeResult {
		if port != 41234 {
			t.Errorf("probe port %d", port)
		}
		return ProbeResult{Service: "vibe-kanban", Version: "0.1.46", Reached: true}
	}, func(port int) VibeHostResult {
		if port != 41234 {
			t.Errorf("host probe port %d", port)
		}
		return VibeHostResult{Reached: true, Vulnerable: true, Status: 200, Path: "/api/info"}
	})
	if n := len(find(probed, "service.vibe-kanban")); n != 1 {
		t.Errorf("probe identification missing: %v", rulesOf(probed))
	}
	if n := len(find(probed, "vuln.VIBEKANBAN-001")); n != 1 {
		t.Errorf("probe version should feed vuln check: %v", rulesOf(probed))
	}
	host := find(probed, "service.vibe-kanban-host-origin")
	if len(host) != 1 || host[0].Severity != model.High {
		t.Fatalf("host/origin finding: %+v", host)
	}
	if len(host[0].Remediation) < 2 {
		t.Errorf("missing host/origin remediation")
	}

	patched := run([]RawListener{{
		Addr: "127.0.0.1", Port: 41235, PID: 7, Process: "vibe-kanban",
	}}, true, func(int, []string) ProbeResult {
		return ProbeResult{Service: "vibe-kanban", Version: "0.1.47", Reached: true}
	}, func(int) VibeHostResult {
		return VibeHostResult{Reached: true, Vulnerable: false, Status: 403, Path: "/api/info"}
	})
	if n := len(find(patched, "vuln.VIBEKANBAN-001")); n != 0 {
		t.Errorf("fixed probe version flagged: %v", rulesOf(patched))
	}
	if n := len(find(patched, "service.vibe-kanban-host-origin")); n != 0 {
		t.Errorf("patched host check flagged: %v", rulesOf(patched))
	}
}

func TestVibeKanbanProbeReadsAPIInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/info" {
			w.Header().Set("content-type", "application/json")
			_, _ = w.Write(vibeInfoJSON("0.1.46"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	r := defaultProber(newProbeClient())(portOf(t, srv), []string{"vibe-kanban"})
	if r.Service != "vibe-kanban" || r.Version != "0.1.46" {
		t.Errorf("vibe probe: %+v", r)
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer other.Close()
	r2 := defaultProber(newProbeClient())(portOf(t, other), []string{"vibe-kanban"})
	if r2.Service != "" {
		t.Errorf("unrelated service identified as vibe-kanban: %+v", r2)
	}
}

func TestVibeHostOriginProbe(t *testing.T) {
	var gotHost, gotOrigin, method, path string
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotOrigin, method, path = r.Host, r.Header.Get("Origin"), r.Method, r.URL.Path
		if r.Host == vibeRebindHost && r.Header.Get("Origin") == "http://"+vibeRebindHost {
			w.Header().Set("content-type", "application/json")
			_, _ = w.Write(vibeInfoJSON("0.1.46"))
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer vuln.Close()
	got := probeVibeHostOrigin(newVibeClient(), portOf(t, vuln))
	if !got.Reached || !got.Vulnerable || got.Status != 200 {
		t.Errorf("vulnerable host probe: %+v", got)
	}
	if method != http.MethodGet || path != "/api/info" {
		t.Errorf("probe %s %s", method, path)
	}
	if gotHost != vibeRebindHost || gotOrigin != "http://"+vibeRebindHost {
		t.Errorf("headers host=%q origin=%q", gotHost, gotOrigin)
	}

	patched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "VK_ALLOWED_HOSTS", http.StatusForbidden)
	}))
	defer patched.Close()
	got = probeVibeHostOrigin(newVibeClient(), portOf(t, patched))
	if !got.Reached || got.Vulnerable || got.Status != 403 {
		t.Errorf("patched host probe: %+v", got)
	}

	closed := httptest.NewServer(http.NotFoundHandler())
	p := portOf(t, closed)
	closed.Close()
	got = probeVibeHostOrigin(newVibeClient(), p)
	if got.Reached || got.Vulnerable {
		t.Errorf("closed port: %+v", got)
	}
}

func TestVibeAndJupyterHelpers(t *testing.T) {
	if vibeKanbanMatch("vibe-kanban", "") == "" {
		t.Error("process name should match")
	}
	if vibeKanbanMatch("node", "node server.js") != "" {
		t.Error("plain node should not match")
	}
	if !vibeKanbanBody(vibeInfoJSON("0.1.46")) {
		t.Error("wrapped /api/info should match")
	}
	if vibeKanbanBody([]byte(`{"ok":true}`)) {
		t.Error("unrelated body")
	}
	if prod, ver, ok := distProductVersion("jupyter-mcp-server-2.2.5"); !ok || prod != "jupyter-mcp-server" || ver != "2.2.5" {
		t.Errorf("hyphenated dist: %s %s %v", prod, ver, ok)
	}
	if prod, ver, ok := distProductVersion("jupyter_mcp_server-2.2.5"); !ok || prod != "jupyter-mcp-server" || ver != "2.2.5" {
		t.Errorf("underscore dist: %s %s %v", prod, ver, ok)
	}
	name, ver := pinnedMCPVersion("jupyter-mcp-server==2.2.5", "py")
	if name != "jupyter-mcp-server" || ver != "2.2.5" {
		t.Errorf("py pin: %s %s", name, ver)
	}
	name, ver = pinnedMCPVersion("vibe-kanban@0.1.46", "npm")
	if name != "vibe-kanban" || ver != "0.1.46" {
		t.Errorf("npm pin: %s %s", name, ver)
	}
	if _, ver := pinnedMCPVersion("jupyter-mcp-server@latest", "py"); ver != "" {
		t.Errorf("latest should not count as a version: %s", ver)
	}
	if !obsidianMCPManifest(obsidianManifest{ID: "semantic-vault-mcp", Name: "Semantic Notes Vault MCP", Version: "0.13.3"}) {
		t.Error("semantic-vault-mcp should match")
	}
	if obsidianMCPManifest(obsidianManifest{ID: "obsidian-mcp-plugin", Name: "Obsidian MCP Plugin", Version: "0.1.4"}) {
		t.Error("unrelated plugin should not match")
	}
}
