package scan

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func TestJan01VersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"KILOCLI-001", "7.0.0", true},
		{"KILOCLI-001", "7.4.0", true},
		{"KILOCLI-001", "v7.4.0", true},
		{"KILOCLI-001", "7.4.1", false},
		{"KILOCLI-001", "v7.4.1", false},
		{"KILOCLI-001", "7.4.2", false},
		{"KILOCLI-001", "7.11.3", false},
		{"KILOCLI-001", "garbage", false},
		{"GUAARDVARK-001", "3.5.2", true},
		{"GUAARDVARK-001", "3.5.9", true},
		{"GUAARDVARK-001", "v3.5.2", true},
		{"GUAARDVARK-001", "3.6.0", false},
		{"GUAARDVARK-001", "3.6.1", false},
		{"GUAARDVARK-001", "3.7.0", false},
		{"GUAARDVARK-002", "3.5.2", true},
		{"GUAARDVARK-002", "3.6.0", true},
		{"GUAARDVARK-002", "v3.6.0", true},
		{"GUAARDVARK-002", "3.6.9", true},
		{"GUAARDVARK-002", "3.7.0", false},
		{"GUAARDVARK-002", "3.7.1", false},
		{"GUAARDVARK-002", "3.12.3", false},
	}
	for _, c := range cases {
		e, ok := byID[c.id]
		if !ok {
			t.Fatalf("missing entry %s", c.id)
		}
		if got := versionAffected(c.ver, e); got != c.want {
			t.Errorf("%s %s affected=%v want %v (fixed=%s)", c.id, c.ver, got, c.want, e.FixedIn)
		}
	}
	if e := byID["KILOCLI-001"]; e.Severity != "high" || e.CVE != "CVE-2026-163694" || e.FixedIn != "7.4.1" || e.ExposedSeverity != "critical" {
		t.Errorf("KILOCLI-001 metadata: %+v", e)
	}
	if e := byID["GUAARDVARK-001"]; e.Severity != "critical" || e.CVE != "CVE-2026-163464" || e.FixedIn != "3.6.0" {
		t.Errorf("GUAARDVARK-001 metadata: %+v", e)
	}
	if e := byID["GUAARDVARK-002"]; e.Severity != "critical" || e.CVE != "CVE-2026-163465" || e.FixedIn != "3.7.0" {
		t.Errorf("GUAARDVARK-002 metadata: %+v", e)
	}
}

func TestKiloCLIPackageAndCheckoutDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@kilocode", "cli", "package.json"),
		`{"name":"@kilocode/cli","version":"7.4.0"}`)
	writeFile(t, filepath.Join(home, ".config", "kilo", "kilo.jsonc"), "{}\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.KILOCLI-001")
	if len(fs) != 1 {
		t.Fatalf("kilo npm findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-163694" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if len(fs[0].Remediation) < 2 {
		t.Errorf("missing remediation")
	}
	has(t, r, "app.kilo-cli", "Kilo CLI", model.Info)

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "@kilocode", "cli", "package.json"),
		`{"name":"@kilocode/cli","version":"7.4.1"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.KILOCLI-001")); n != 0 {
		t.Errorf("7.4.1 flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, ".npm", "_npx", "kilo1", "node_modules", "@kilocode", "cli", "package.json"),
		`{"name":"@kilocode/cli","version":"7.3.0"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.KILOCLI-001")); n != 1 {
		t.Errorf("npx cache missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "opt", "homebrew", "Cellar", "kilo", "7.4.0", "INSTALL_RECEIPT.json"), "{}")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.KILOCLI-001")); n != 1 {
		t.Errorf("homebrew kilo missing: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, "kilocode", "packages", "opencode", "package.json"),
		`{"name":"@kilocode/cli","version":"7.4.0"}`)
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.KILOCLI-001")); n != 1 {
		t.Errorf("checkout missing: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, "projects", "kilocode", "packages", "opencode", "package.json"),
		`{"name":"@kilocode/cli","version":"7.2.1"}`)
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.KILOCLI-001")); n != 1 {
		t.Errorf("walked checkout missing: %v", rulesOf(r6))
	}

	home7 := t.TempDir()
	writeFile(t, filepath.Join(home7, "kilocode", "package.json"), `{"name":"unrelated-cli","version":"7.4.0"}`)
	r7 := Run(Config{Home: home7, SysRoot: home7, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r7, "vuln.KILOCLI-001")); n != 0 {
		t.Errorf("unrelated package.json flagged: %v", rulesOf(r7))
	}

	home8 := t.TempDir()
	writeFile(t, filepath.Join(home8, ".config", "kilo", "kilo.jsonc"), "{}\n")
	r8 := Run(Config{Home: home8, SysRoot: home8, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r8, "vuln.KILOCLI-001")); n != 0 {
		t.Errorf("config dir without version flagged: %v", rulesOf(r8))
	}
	has(t, r8, "app.kilo-cli", "Kilo CLI", model.Info)
}

func TestKiloCLIDaemonListenerAndNoCredentials(t *testing.T) {
	secret := "kilo-daemon-password-never-print"
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@kilocode", "cli", "package.json"),
		`{"name":"@kilocode/cli","version":"7.4.0"}`)
	writeFile(t, filepath.Join(home, ".local", "share", "kilo", "daemon.json"),
		`{"username":"kilo","password":"`+secret+`","token":"a2lsbzp4","version":"7.4.0"}`)

	loop := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 4097, PID: 11, Process: "kilo", Cmdline: "kilo serve --port 4097"}}, nil
		},
		NoDocker: true, Probe: false})
	fs := find(loop, "service.kilo-cli")
	if len(fs) != 1 || fs[0].Severity != model.Info {
		t.Fatalf("loopback kilo daemon: %+v rules=%v", fs, rulesOf(loop))
	}
	if n := len(find(loop, "vuln.KILOCLI-001")); n != 1 {
		t.Fatalf("vuln missing with daemon: %v", rulesOf(loop))
	}
	if !strings.Contains(strings.Join(find(loop, "vuln.KILOCLI-001")[0].Evidence, "\n"), "credentials were not sent") {
		t.Errorf("vuln finding should note the daemon listener: %v", find(loop, "vuln.KILOCLI-001")[0].Evidence)
	}
	blob := findingBlob(loop)
	if strings.Contains(blob, secret) || strings.Contains(blob, "a2lsb") {
		t.Errorf("daemon secret leaked: %s", blob)
	}

	exposed := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "0.0.0.0", Port: 4100, PID: 12, Process: "kilo", Cmdline: "kilo serve --hostname 0.0.0.0 --port 4100"}}, nil
		},
		NoDocker: true, Probe: false})
	fs = find(exposed, "service.kilo-cli")
	if len(fs) != 1 || fs[0].Severity != model.High {
		t.Fatalf("exposed kilo daemon: %+v", fs)
	}
	vuln := find(exposed, "vuln.KILOCLI-001")
	if len(vuln) != 1 || vuln[0].Severity != model.Critical {
		t.Fatalf("exposed vuln severity: %+v", vuln)
	}

	other := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 4097, PID: 13, Process: "nginx", Cmdline: "nginx"}}, nil
		},
		NoDocker: true, Probe: false})
	if n := len(find(other, "service.kilo-cli")); n != 0 {
		t.Errorf("unrelated listener flagged: %v", rulesOf(other))
	}

	noProbe := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 4098, PID: 14, Process: "node", Cmdline: "node mystery.js"}}, nil
		},
		NoDocker: true, Probe: false,
		Prober: func(int, []string) ProbeResult {
			t.Fatal("probe ran despite --no-probe")
			return ProbeResult{}
		}})
	if n := len(find(noProbe, "service.kilo-cli")); n != 0 {
		t.Errorf("--no-probe identified an unnamed listener: %v", rulesOf(noProbe))
	}
}

func TestKiloCLIProbeDoesNotSendCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("probe used %s", r.Method)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("probe sent Authorization")
		}
		if r.URL.Path != "/global/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("content-type", "application/json")
		fmt.Fprint(w, `{"healthy":true,"version":"7.4.0"}`)
	}))
	defer srv.Close()
	port := portOf(t, srv)

	probed := defaultProber(newProbeClient())(port, []string{"kilo-cli"})
	if probed.Service != "kilo-cli" || probed.Version != "7.4.0" {
		t.Fatalf("probe identify: %+v", probed)
	}

	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 4097, Process: "node", Cmdline: "node mystery.js"}}, nil
		},
		NoDocker: true, Probe: true,
		Prober: func(p int, ids []string) ProbeResult {
			if p != 4097 {
				return ProbeResult{}
			}
			for _, id := range ids {
				if id == "kilo-cli" {
					return ProbeResult{Service: "kilo-cli", Version: "7.4.0", Reached: true}
				}
			}
			return ProbeResult{}
		}})
	if n := len(find(r, "service.kilo-cli")); n != 1 {
		t.Fatalf("probed daemon missing: %v", rulesOf(r))
	}
	if n := len(find(r, "vuln.KILOCLI-001")); n != 1 {
		t.Fatalf("probed version missing: %v", rulesOf(r))
	}

	other := defaultProber(newProbeClient())(port, []string{"open-webui"})
	if other.Service == "kilo-cli" {
		t.Errorf("Kilo probe ran for open-webui candidates: %+v", other)
	}
}

func TestGuaardvarkCheckoutDockerAndPythonDetection(t *testing.T) {
	secret := "guaardvark-api-key-never-print"
	home := t.TempDir()
	root := filepath.Join(home, "guaardvark")
	writeFile(t, filepath.Join(root, "VERSION"), "3.5.2\n")
	writeFile(t, filepath.Join(root, "start.sh"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(root, "backend", "app.py"), "# backend\n")
	writeFile(t, filepath.Join(root, ".env"), "GUAARDVARK_API_KEY="+secret+"\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	for _, rule := range []string{"vuln.GUAARDVARK-001", "vuln.GUAARDVARK-002"} {
		fs := find(r, rule)
		if len(fs) != 1 {
			t.Fatalf("%s findings = %d: %v", rule, len(fs), rulesOf(r))
		}
		if fs[0].Severity != model.Critical {
			t.Errorf("%s severity %s", rule, fs[0].Severity)
		}
		if len(fs[0].Remediation) < 2 {
			t.Errorf("%s missing remediation", rule)
		}
	}
	has(t, r, "app.guaardvark", "Guaardvark", model.Info)
	if strings.Contains(findingBlob(r), secret) {
		t.Errorf("API key leaked into report")
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "guaardvark", "VERSION"), "3.6.0\n")
	writeFile(t, filepath.Join(home2, "guaardvark", "start.sh"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(home2, "guaardvark", "backend", "app.py"), "# backend\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.GUAARDVARK-001")); n != 0 {
		t.Errorf("3.6.0 should not match swarm CVE: %v", rulesOf(r2))
	}
	if n := len(find(r2, "vuln.GUAARDVARK-002")); n != 1 {
		t.Errorf("3.6.0 should still match plugin CVE: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "guaardvark", "VERSION"), "3.7.0\n")
	writeFile(t, filepath.Join(home3, "guaardvark", "start.sh"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(home3, "guaardvark", "backend", "app.py"), "# backend\n")
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.GUAARDVARK-001")) + len(find(r3, "vuln.GUAARDVARK-002")); n != 0 {
		t.Errorf("3.7.0 flagged: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "projects", "guaardvark", "VERSION"), "3.5.0\n")
	writeFile(t, filepath.Join(home4, "projects", "guaardvark", "start.sh"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(home4, "projects", "guaardvark", "backend", "app.py"), "# backend\n")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.GUAARDVARK-001")); n != 1 {
		t.Errorf("walked checkout missing: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, "projects", "ml", "venv", "lib", "python3.12", "site-packages", "guaardvark-3.5.2.dist-info", "METADATA"),
		"Name: guaardvark\nVersion: 3.5.2\n")
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.GUAARDVARK-001")); n != 1 {
		t.Errorf("pip dist-info missing: %v", rulesOf(r5))
	}

	home6 := t.TempDir()
	writeFile(t, filepath.Join(home6, ".local", "share", "uv", "tools", "guaardvark", "lib", "python3.12", "site-packages", "guaardvark-3.6.0.dist-info", "METADATA"),
		"Name: guaardvark\nVersion: 3.6.0\n")
	r6 := Run(Config{Home: home6, SysRoot: home6, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r6, "vuln.GUAARDVARK-001")); n != 0 {
		t.Errorf("uv 3.6.0 should not match swarm CVE: %v", rulesOf(r6))
	}
	if n := len(find(r6, "vuln.GUAARDVARK-002")); n != 1 {
		t.Errorf("uv 3.6.0 missing plugin CVE: %v", rulesOf(r6))
	}

	home7 := t.TempDir()
	writeFile(t, filepath.Join(home7, "other", "VERSION"), "3.5.2\n")
	r7 := Run(Config{Home: home7, SysRoot: home7, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r7, "vuln.GUAARDVARK-001")); n != 0 {
		t.Errorf("unrelated VERSION flagged: %v", rulesOf(r7))
	}
}

func TestGuaardvarkDockerComposeAndProbe(t *testing.T) {
	cases := []struct {
		image string
		swarm bool
		plug  bool
	}{
		{"guaardvark/guaardvark:3.5.2", true, true},
		{"guaardvark/guaardvark:v3.6.0", false, true},
		{"guaardvark/guaardvark:3.7.0", false, false},
		{"guaardvark/guaardvark:latest", false, false},
	}
	for _, c := range cases {
		home := t.TempDir()
		r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return nil, nil },
			Docker:    func() (string, error) { return c.image + "|guaardvark|127.0.0.1:5000->5000/tcp\n", nil }})
		gotSwarm := len(find(r, "vuln.GUAARDVARK-001")) > 0
		gotPlug := len(find(r, "vuln.GUAARDVARK-002")) > 0
		if gotSwarm != c.swarm || gotPlug != c.plug {
			t.Errorf("%s: swarm=%v plugin=%v want swarm=%v plugin=%v (%v)", c.image, gotSwarm, gotPlug, c.swarm, c.plug, rulesOf(r))
		}
	}

	home := t.TempDir()
	writeFile(t, filepath.Join(home, "stack", "docker-compose.yml"),
		"services:\n  backend:\n    image: guaardvark/guaardvark:3.5.2\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r, "vuln.GUAARDVARK-001")); n != 1 {
		t.Fatalf("compose guaardvark 3.5.2 missing: %v", rulesOf(r))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			t.Errorf("probe used %s", req.Method)
		}
		if req.Header.Get("X-API-Key") != "" || req.Header.Get("Authorization") != "" {
			t.Errorf("probe sent credentials")
		}
		switch req.URL.Path {
		case "/api/health":
			w.Header().Set("content-type", "application/json")
			fmt.Fprint(w, `{"status":"ok","uptime_seconds":12.5,"version":"3.5.2","index_loaded":true}`)
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	port := portOf(t, srv)
	probed := defaultProber(newProbeClient())(port, []string{"guaardvark"})
	if probed.Service != "guaardvark" || probed.Version != "3.5.2" {
		t.Fatalf("probe identify: %+v", probed)
	}

	home2 := t.TempDir()
	exposed := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "0.0.0.0", Port: 5000, Process: "guaardvark"}}, nil
		},
		NoDocker: true, Probe: true,
		Prober: func(p int, ids []string) ProbeResult {
			if p != 5000 {
				return ProbeResult{}
			}
			return ProbeResult{Service: "guaardvark", Version: "3.5.2", Reached: true}
		}})
	fs := find(exposed, "vuln.GUAARDVARK-001")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("exposed probe finding: %+v rules=%v", fs, rulesOf(exposed))
	}
	if !strings.Contains(strings.Join(fs[0].Evidence, "\n"), "listening beyond localhost") {
		t.Errorf("exposed finding should mention exposure: %v", fs[0].Evidence)
	}

	noProbe := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 5000, Process: "guaardvark"}}, nil
		},
		NoDocker: true, Probe: false,
		Prober: func(int, []string) ProbeResult {
			t.Fatal("probe ran despite --no-probe")
			return ProbeResult{}
		}})
	if n := len(find(noProbe, "vuln.GUAARDVARK-001")); n != 0 {
		t.Errorf("--no-probe should not invent a version from the listener: %v", rulesOf(noProbe))
	}
	has(t, noProbe, "service.guaardvark", "Guaardvark", model.Info)
}
