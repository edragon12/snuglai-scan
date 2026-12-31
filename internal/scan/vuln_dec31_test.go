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

func TestDec31VersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"LIBRECHAT-001", "0.7.6", true},
		{"LIBRECHAT-001", "0.8.0", true},
		{"LIBRECHAT-001", "0.8.7", true},
		{"LIBRECHAT-001", "0.8.9", true},
		{"LIBRECHAT-001", "v0.8.9", true},
		{"LIBRECHAT-001", "0.9.0", false},
		{"LIBRECHAT-001", "v0.9.0", false},
		{"LIBRECHAT-001", "0.9.1", false},
		{"LIBRECHAT-002", "0.8.0", true},
		{"LIBRECHAT-002", "0.8.9", true},
		{"LIBRECHAT-002", "0.9.0", false},
		{"LIBRECHAT-002", "0.9.1", false},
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
	if e := byID["LIBRECHAT-001"]; e.Severity != "critical" || e.CVE != "CVE-2026-162891" || e.FixedIn != "0.9.0" {
		t.Errorf("LIBRECHAT-001 metadata: %+v", e)
	}
	if e := byID["LIBRECHAT-002"]; e.Severity != "medium" || e.CVE != "CVE-2026-162898" || e.FixedIn != "0.9.0" {
		t.Errorf("LIBRECHAT-002 metadata: %+v", e)
	}
}

func TestLibreChatCheckoutAndConfigDetection(t *testing.T) {
	secret := "discord-secret-never-print-9f3a"
	home := t.TempDir()
	root := filepath.Join(home, "LibreChat")
	writeFile(t, filepath.Join(root, "package.json"), `{"name":"LibreChat","version":"0.8.7"}`)
	writeFile(t, filepath.Join(root, ".env"),
		"ALLOW_SOCIAL_LOGIN=true\nDISCORD_CLIENT_ID=discord-client-never-print\nDISCORD_CLIENT_SECRET="+secret+"\nOPENID_ISSUER=https://idp.example\nOPENID_CLIENT_ID=openid-client-never-print\nAZURE_API_KEY=user_provided\n")
	writeFile(t, filepath.Join(root, "librechat.yaml"), "version: 1.2.1\nregistration:\n  socialLogins:\n    - discord\n    - openid\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	for _, rule := range []string{"vuln.LIBRECHAT-001", "vuln.LIBRECHAT-002"} {
		fs := find(r, rule)
		if len(fs) != 1 {
			t.Fatalf("%s findings = %d: %v", rule, len(fs), rulesOf(r))
		}
	}
	auth := find(r, "vuln.LIBRECHAT-001")[0]
	if auth.Severity != model.Critical {
		t.Errorf("auth severity %s", auth.Severity)
	}
	joined := strings.Join(auth.Evidence, "\n")
	if !strings.Contains(joined, "Discord login enabled") || !strings.Contains(joined, "OpenID login enabled") {
		t.Errorf("auth finding should mention Discord/OpenID enablement: %s", joined)
	}
	ssrf := find(r, "vuln.LIBRECHAT-002")[0]
	if ssrf.Severity != model.Medium {
		t.Errorf("ssrf severity %s", ssrf.Severity)
	}
	ssrfText := ssrf.Impact + " " + strings.Join(ssrf.Evidence, " ") + " " + strings.Join(ssrf.Remediation, " ")
	if !strings.Contains(strings.ToLower(ssrfText), "logged-in") {
		t.Errorf("ssrf finding should note a logged-in user: %s", ssrfText)
	}
	if !strings.Contains(strings.Join(ssrf.Evidence, "\n"), "user-provided Azure keys detected") {
		t.Errorf("ssrf finding should mention user-provided Azure keys: %v", ssrf.Evidence)
	}
	blob := findingBlob(r)
	for _, leak := range []string{secret, "discord-client-never-print", "openid-client-never-print", "https://idp.example"} {
		if strings.Contains(blob, leak) {
			t.Errorf("config value leaked into report: %s", leak)
		}
	}
	has(t, r, "app.librechat", "LibreChat", model.Info)

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "librechat", "package.json"), `{"name":"LibreChat","version":"0.8.9"}`)
	writeFile(t, filepath.Join(home2, "librechat", ".env"), "ALLOW_SOCIAL_LOGIN=false\nDISCORD_CLIENT_ID=\nOPENID_CLIENT_ID=\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r2, "vuln.LIBRECHAT-001")
	if len(fs) != 1 {
		t.Fatalf("0.8.9 should still be flagged: %v", rulesOf(r2))
	}
	if !strings.Contains(strings.Join(fs[0].Evidence, "\n"), "Discord login not enabled") {
		t.Errorf("disabled social login should be reported: %v", fs[0].Evidence)
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "LibreChat", "package.json"), `{"name":"LibreChat","version":"0.9.0"}`)
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.LIBRECHAT-001")) + len(find(r3, "vuln.LIBRECHAT-002")); n != 0 {
		t.Errorf("0.9.0 flagged: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "projects", "LibreChat", "package.json"), `{"name":"LibreChat","version":"0.8.1"}`)
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.LIBRECHAT-001")); n != 1 {
		t.Errorf("walked LibreChat checkout missing: %v", rulesOf(r4))
	}
}

func TestLibreChatDockerAndComposeDetection(t *testing.T) {
	cases := []struct {
		image string
		want  bool
	}{
		{"ghcr.io/danny-avila/librechat:v0.8.7", true},
		{"ghcr.io/danny-avila/librechat:0.8.9", true},
		{"registry.librechat.ai/danny-avila/librechat-dev:v0.8.0", true},
		{"ghcr.io/danny-avila/librechat:v0.9.0", false},
		{"ghcr.io/danny-avila/librechat:latest", false},
	}
	for _, c := range cases {
		home := t.TempDir()
		r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return nil, nil },
			Docker:    func() (string, error) { return c.image + "|librechat|127.0.0.1:3080->3080/tcp\n", nil }})
		got := len(find(r, "vuln.LIBRECHAT-001")) > 0
		if got != c.want {
			t.Errorf("%s: flagged=%v want %v (%v)", c.image, got, c.want, rulesOf(r))
		}
		if c.want && len(find(r, "vuln.LIBRECHAT-002")) != 1 {
			t.Errorf("%s: missing SSRF finding: %v", c.image, rulesOf(r))
		}
	}

	home := t.TempDir()
	writeFile(t, filepath.Join(home, "stack", "docker-compose.yml"),
		"services:\n  api:\n    image: ghcr.io/danny-avila/librechat:v0.8.8\n    env_file: .env\n")
	writeFile(t, filepath.Join(home, "stack", ".env"),
		"ALLOW_SOCIAL_LOGIN=true\nDISCORD_CLIENT_ID=compose-discord-never-print\nDISCORD_CLIENT_SECRET=compose-secret-never-print\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.LIBRECHAT-001")
	if len(fs) != 1 {
		t.Fatalf("compose librechat 0.8.8 missing: %v", rulesOf(r))
	}
	if !strings.Contains(strings.Join(fs[0].Evidence, "\n"), "Discord login enabled") {
		t.Errorf("compose .env Discord flag missing: %v", fs[0].Evidence)
	}
	blob := findingBlob(r)
	if strings.Contains(blob, "compose-discord-never-print") || strings.Contains(blob, "compose-secret-never-print") {
		t.Errorf("compose config values leaked: %s", blob)
	}
}

func TestLibreChatProbeAndNoProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("probe used %s", r.Method)
		}
		switch r.URL.Path {
		case "/api/config":
			w.Header().Set("content-type", "application/json")
			fmt.Fprint(w, `{"appTitle":"LibreChat","socialLogins":["discord"],"discordLoginEnabled":true,"openidLoginEnabled":false,"buildInfo":{"version":"0.8.7"}}`)
		case "/":
			fmt.Fprint(w, "<html><title>LibreChat</title></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	port := portOf(t, srv)

	probed := defaultProber(newProbeClient())(port, []string{"librechat"})
	if probed.Service != "librechat" || probed.Version != "0.8.7" {
		t.Fatalf("probe identify: %+v", probed)
	}

	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 3080, Process: "librechat"}}, nil
		},
		NoDocker: true, Probe: true,
		Prober: func(p int, ids []string) ProbeResult {
			if p != 3080 {
				return ProbeResult{}
			}
			return ProbeResult{Service: "librechat", Version: "0.8.7", Reached: true,
				Config: []byte(`{"appTitle":"LibreChat","discordLoginEnabled":true,"openidLoginEnabled":false}`)}
		}})
	if n := len(find(r, "vuln.LIBRECHAT-001")); n != 1 {
		t.Fatalf("probed version missing: %v", rulesOf(r))
	}
	joined := strings.Join(find(r, "vuln.LIBRECHAT-001")[0].Evidence, "\n")
	if !strings.Contains(joined, "Discord login enabled") || !strings.Contains(joined, "OpenID login not enabled") {
		t.Errorf("probe config flags missing: %s", joined)
	}

	noProbe := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 3080, Process: "librechat"}}, nil
		},
		NoDocker: true, Probe: false,
		Prober: func(int, []string) ProbeResult {
			t.Fatal("probe ran despite --no-probe")
			return ProbeResult{}
		}})
	if n := len(find(noProbe, "vuln.LIBRECHAT-001")); n != 0 {
		t.Errorf("--no-probe should not invent a version from the listener: %v", rulesOf(noProbe))
	}
	has(t, noProbe, "service.librechat", "LibreChat", model.Info)

	other := defaultProber(newProbeClient())(port, []string{"open-webui"})
	if other.Service == "librechat" {
		t.Errorf("LibreChat probe ran for open-webui candidates: %+v", other)
	}
}

func TestLibreChatUnrelatedPackageIgnored(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "LibreChat", "package.json"), `{"name":"chat-ui","version":"0.8.7"}`)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r, "vuln.LIBRECHAT-001")); n != 0 {
		t.Errorf("unrelated package.json flagged: %v", rulesOf(r))
	}
}

func findingBlob(r *model.Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(f.Title)
		b.WriteString(f.Impact)
		b.WriteString(f.Fix)
		b.WriteString(f.Path)
		b.WriteString(strings.Join(f.Evidence, "\n"))
		b.WriteString(strings.Join(f.Remediation, "\n"))
	}
	return b.String()
}
