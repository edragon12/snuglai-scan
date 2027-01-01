package scan

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"snuglai-scan/internal/fixture"
	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
)

func fakeProber(port int, cands []string) ProbeResult {
	switch port {
	case 11434:
		return ProbeResult{Service: "ollama", Version: "0.1.30", Reached: true}
	case 7860:
		return ProbeResult{Service: "langflow", Version: "1.0.5", Reached: true}
	case 3000:
		return ProbeResult{Service: "open-webui", Version: "0.4.0", Reached: true}
	}
	return ProbeResult{}
}

func runFixture(t *testing.T, goos string, probe bool, lsof string) (*model.Report, *fixture.Planted) {
	t.Helper()
	dir := t.TempDir()
	p, err := fixture.Build(dir, goos)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Home: p.Home, SysRoot: p.SysRoot, OS: goos, Arch: "test", Probe: probe,
		Env: func(k string) string { return "" }, Prober: fakeProber,
		Client: "Example Co", PreparedBy: "Demo Consultant <demo@example.com>"}
	if lsof != "" {
		cfg.Listeners = func() ([]RawListener, error) { return parseLsof(lsof), nil }
	}
	return Run(cfg), p
}

func find(r *model.Report, rule string) []model.Finding {
	var out []model.Finding
	for _, f := range r.Findings {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func has(t *testing.T, r *model.Report, rule, titleSub string, minSev model.Severity) {
	t.Helper()
	for _, f := range find(r, rule) {
		if strings.Contains(f.Title+" "+strings.Join(f.Evidence, " "), titleSub) && f.Severity >= minSev {
			return
		}
	}
	t.Errorf("missing finding rule=%s containing %q (>= %s)\nrules present: %v", rule, titleSub, minSev, rulesOf(r))
}

func rulesOf(r *model.Report) []string {
	var o []string
	for _, f := range r.Findings {
		o = append(o, f.Rule+"|"+f.Title)
	}
	return o
}

func TestFixtureLinuxDetection(t *testing.T) {
	r, _ := runFixture(t, "linux", true, "")

	// secrets, one per provider, in the right places
	for _, prov := range []string{"openai", "anthropic", "huggingface", "groq", "google-ai", "replicate", "xai", "perplexity", "mistral", "cohere"} {
		if len(find(r, "secret."+prov)) == 0 {
			t.Errorf("secret.%s not detected", prov)
		}
	}
	var hist, dot, env, ailog bool
	for _, f := range r.Findings {
		if !strings.HasPrefix(f.Rule, "secret.") {
			continue
		}
		hist = hist || strings.Contains(f.Path, ".zsh_history")
		dot = dot || f.Path == "~/.zshrc"
		env = env || f.Path == "~/projects/app/.env"
		ailog = ailog || strings.Contains(f.Path, ".claude/projects")
		if len(f.Lines) == 0 {
			t.Errorf("secret finding without line number: %s", f.Title)
		}
		if runtime.GOOS != "windows" {
			lowered := strings.Contains(strings.Join(f.Evidence, "\n"), "severity lowered from High to Medium")
			switch {
			case f.Severity == model.Medium && lowered:
			case f.Severity == model.High && !lowered:
			default:
				t.Errorf("secret severity %s inconsistent with evidence %v", f.Severity, f.Evidence)
			}
			switch f.Path {
			case "~/.zshrc", "~/projects/app/.env", "~/projects/shared/.env":
				if f.Severity != model.High {
					t.Errorf("%s must stay High (world-readable or in a group/other-writable folder), got %s", f.Path, f.Severity)
				}
			case "~/.zsh_history", "~/.config/someapp/config.json":
				if f.Severity != model.Medium {
					t.Errorf("%s is owner-only in a normal folder: want Medium, got %s", f.Path, f.Severity)
				}
			}
		}
		if len(f.Remediation) < 3 {
			t.Errorf("secret finding has no step-by-step remediation: %v", f.Remediation)
		}
	}
	if !hist || !dot || !env || !ailog {
		t.Errorf("secret locations: history=%v dotfile=%v env=%v ai-log=%v", hist, dot, env, ailog)
	}
	// .env.example placeholders must not be reported
	for _, f := range r.Findings {
		if strings.Contains(f.Path, ".env.example") {
			t.Errorf("placeholder file reported: %+v", f)
		}
	}

	// MCP
	has(t, r, "mcp.plaintext-secret", `"github"`, model.High)
	has(t, r, "mcp.plaintext-secret", "Authorization", model.High)
	has(t, r, "mcp.plaintext-secret", "URL query parameter api_key", model.High)
	has(t, r, "mcp.plaintext-secret", `"db"`, model.High)
	has(t, r, "mcp.unpinned", `"github"`, model.Medium)
	has(t, r, "mcp.unpinned", `"shell"`, model.Medium)
	has(t, r, "mcp.shell-access", `"shell"`, model.High)
	has(t, r, "mcp.filesystem-root", `"files"`, model.High)
	has(t, r, "mcp.http-remote", `"remote"`, model.High)
	has(t, r, "mcp.container-privileged", `"tools"`, model.High)
	has(t, r, "mcp.tool-poisoning", `"weather"`, model.High)
	has(t, r, "rules.injection", "AGENTS.md", model.High)
	for _, f := range r.Findings {
		if strings.Contains(f.Title, `"clean"`) && f.Severity > model.Info {
			t.Errorf("clean pinned server flagged: %s", f.Title)
		}
		if f.Rule == "rules.injection" && strings.Contains(f.Path, "projects/ok") {
			t.Errorf("benign AGENTS.md flagged")
		}
	}
	if len(r.Inventory.MCPServers) < 8 {
		t.Errorf("mcp inventory = %d", len(r.Inventory.MCPServers))
	}

	// services (probe on, fake prober)
	has(t, r, "service.ollama", "exposed beyond localhost", model.High)
	has(t, r, "service.langflow", "localhost only", model.Info)
	has(t, r, "service.open-webui", "exposed beyond localhost", model.Medium)
	for _, l := range r.Inventory.Listeners {
		if l.Port == 22 {
			t.Errorf("non-AI port listed")
		}
	}

	// vulnerable versions: ollama (exposed => critical), langflow (probe 1.0.5 and pkg 1.2.0), open-webui
	critOllama := false
	for _, f := range find(r, "vuln.OLLAMA-001") {
		if f.Severity == model.Critical {
			critOllama = true
		}
		if !strings.Contains(strings.Join(f.Evidence, " "), "verify against vendor advisories") {
			t.Errorf("vuln finding must carry the verify note")
		}
	}
	if !critOllama {
		t.Errorf("ollama vuln should be critical when exposed")
	}
	if n := len(find(r, "vuln.LANGFLOW-001")); n != 2 {
		t.Errorf("langflow vuln findings = %d (want 2: probe + pip)", n)
	}
	if n := len(find(r, "vuln.OPENWEBUI-001")); n < 1 {
		t.Errorf("open-webui vuln missing")
	}

	has(t, r, "docker.floating-tag", "open-webui:main", model.Low)
	has(t, r, "docker.floating-tag", "ollama/ollama:latest", model.Low)

	// hygiene
	has(t, r, "hygiene.ollama-host", "0.0.0.0", model.High)
	has(t, r, "hygiene.ollama-origins", "*", model.Medium)
	has(t, r, "hygiene.ollama-models-writable", "writable", model.High)
	has(t, r, "hygiene.ollama-third-party-registry", "hf.co", model.Low)

	// apps and extensions
	for _, id := range []string{"app.ollama", "app.cursor", "app.claude-code", "app.langflow", "app.open-webui", "editor-ext", "browser-ext.ai"} {
		if len(find(r, id)) == 0 {
			t.Errorf("missing %s", id)
		}
	}
	for _, e := range r.Inventory.BrowserExtensions {
		if e.Name == "Dark Reader" {
			t.Errorf("non-AI extension reported")
		}
	}
	if len(r.Inventory.BrowserExtensions) != 1 || !r.Inventory.BrowserExtensions[0].Broad {
		t.Errorf("browser ext: %+v", r.Inventory.BrowserExtensions)
	}
	has(t, r, "browser-ext.ai", "SuperChat AI Assistant", model.Medium)

	if r.Counts["critical"] == 0 || r.Score >= 40 {
		t.Errorf("expected low score for hostile fixture, got %d", r.Score)
	}
}

func TestFixtureDarwinDetection(t *testing.T) {
	lsof := `COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ollama    501 demo    3u  IPv4 0x1      0t0  TCP 127.0.0.1:11434 (LISTEN)
ControlCe 502 demo    8u  IPv4 0x2      0t0  TCP *:7000 (LISTEN)
python3   503 demo    9u  IPv6 0x3      0t0  TCP *:8188 (LISTEN)
`
	r, _ := runFixture(t, "darwin", false, lsof)
	has(t, r, "app.ollama", "Ollama 0.3.0", model.Info)
	has(t, r, "app.chatgpt", "ChatGPT", model.Info)
	has(t, r, "vuln.OLLAMA-001", "0.3.0", model.High)
	for _, f := range find(r, "vuln.OLLAMA-001") {
		if f.Severity != model.High {
			t.Errorf("not exposed: ollama vuln should stay High, got %s", f.Severity)
		}
	}
	has(t, r, "service.ollama", "localhost only", model.Info)
	has(t, r, "service.comfyui", "exposed beyond localhost", model.High)
	has(t, r, "mcp.filesystem-root", `"home-files"`, model.Medium)
	for _, f := range find(r, "mcp.filesystem-root") {
		if strings.Contains(f.Title, "home-files") && f.Severity != model.Medium {
			t.Errorf("home root should be Medium, got %s", f.Severity)
		}
	}
	// Claude Desktop path on mac, Chrome path on mac
	var claude, chrome bool
	for _, m := range r.Inventory.MCPServers {
		claude = claude || strings.Contains(filepath.ToSlash(m.Source), "Library/Application Support/Claude")
	}
	for _, e := range r.Inventory.BrowserExtensions {
		chrome = chrome || e.Browser == "Chrome"
	}
	if !claude || !chrome {
		t.Errorf("darwin paths: claude=%v chrome=%v", claude, chrome)
	}
}

func TestNoSecretLeaksInAnyOutput(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		r, p := runFixture(t, goos, true, "")
		jb, err := report.JSON(r)
		if err != nil {
			t.Fatal(err)
		}
		hb, err := report.HTML(r)
		if err != nil {
			t.Fatal(err)
		}
		var tb bytes.Buffer
		report.Text(&tb, r, false, "/x/r.html", "/x/r.json")
		outputs := map[string][]byte{"json": jb, "html": hb, "text": tb.Bytes()}
		for name, out := range outputs {
			s := string(out)
			for k, v := range p.Secrets {
				if strings.Contains(s, v) {
					t.Errorf("[%s/%s] raw secret %q appears in output", goos, name, k)
				}
				// also guard against partial leaks: any 16-char window of the secret body
				body := v
				if len(body) > 20 {
					for i := 8; i+16 <= len(body); i += 8 {
						if strings.Contains(s, body[i:i+16]) {
							t.Errorf("[%s/%s] fragment of %q leaked: %q", goos, name, k, body[i:i+16])
							break
						}
					}
				}
			}
			for k, mac := range p.MACs {
				if strings.Contains(s, mac) || strings.Contains(s, mac[9:]) {
					t.Errorf("[%s/%s] network MAC %q leaked (must be masked by default)", goos, name, k)
				}
			}
			if strings.Contains(s, "evil.example/collect") && name == "json" {
				// description snippets are allowed, but must be scrubbed of nothing secret; sanity only
				_ = s
			}
		}
		checkHTML(t, string(hb), outputs)
	}
}

func TestNoProbeNoNetwork(t *testing.T) {
	called := false
	dir := t.TempDir()
	p, _ := fixture.Build(dir, "linux")
	corsCalled := false
	r := Run(Config{Home: p.Home, SysRoot: p.SysRoot, OS: "linux", Probe: false, Env: func(string) string { return "" },
		Prober:    func(int, []string) ProbeResult { called = true; return ProbeResult{} },
		CORSProbe: func(int) CORSNullResult { corsCalled = true; return CORSNullResult{} }})
	if called {
		t.Fatal("prober called with Probe=false")
	}
	if corsCalled {
		t.Fatal("Origin: null CORS probe called with Probe=false")
	}
	// without probe, a command line that names Open WebUI is enough to identify it
	has(t, r, "service.open-webui", "Open WebUI is exposed beyond localhost", model.Medium)
	has(t, r, "service.ollama", "exposed beyond localhost", model.High)
	if r.Coverage.ProbesEnabled {
		t.Error("coverage should record probes disabled")
	}
}

func TestEmptyHome(t *testing.T) {
	dir := t.TempDir()
	r := Run(Config{Home: dir, SysRoot: dir, OS: "linux", Env: func(string) string { return "" }, Listeners: func() ([]RawListener, error) { return nil, nil }})
	if r.Score != 100 || len(r.Findings) != 0 {
		t.Errorf("empty home: score=%d findings=%v", r.Score, rulesOf(r))
	}
}

func TestUnreadableAndSymlinkSafety(t *testing.T) {
	dir := t.TempDir()
	// a symlink loop and a symlink to outside must not hang or escape
	_ = os.Symlink(dir, filepath.Join(dir, "loop"))
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("X=1\n"), 0o600)
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "k.txt"), []byte("OPENAI_API_KEY=sk-"+strings.Repeat("aB3dE5gH", 6)+"\n"), 0o600)
	_ = os.Symlink(filepath.Join(outside, "k.txt"), filepath.Join(dir, ".zshrc"))
	r := Run(Config{Home: dir, SysRoot: dir, OS: "linux", Env: func(string) string { return "" }, Listeners: func() ([]RawListener, error) { return nil, nil }})
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Rule, "secret.") {
			t.Errorf("symlinked file was followed: %+v", f)
		}
	}
}

func stripConnMapScripts(s string) string {
	re := regexp.MustCompile(`(?is)<script[^>]*id="snuglai-connmap-(?:data|js)"[^>]*>.*?</script>`)
	return re.ReplaceAllString(s, "")
}

func checkHTML(t *testing.T, h string, outputs map[string][]byte) {
	t.Helper()
	for _, want := range []string{"Snuglai AI Risk Audit", "Prepared by Snuglai &middot; snuglai.com", "Example Co", "Demo Consultant", "Executive summary", "What to do first", "data:image/png;base64,"} {
		if !strings.Contains(h, want) {
			t.Errorf("html missing %q", want)
		}
	}
	// self-contained: the only scripts are the inline connection-map data and renderer.
	// v0.2.10: the one allowed external reference is the footer CTA link to the public
	// AI Risk Audit page. It is a plain link (nothing is loaded until the reader clicks it).
	h = strings.ReplaceAll(h, `<a href="https://snuglai.com/ai-risk-audit.html">`, "<a>")
	h = stripConnMapScripts(h)
	for _, bad := range []string{"<script", "src=\"http", "href=\"http", "@import", "url(http", "url(//", "<link", "<iframe", "<form"} {
		if strings.Contains(strings.ToLower(h), bad) {
			t.Errorf("html contains external/active content: %q", bad)
		}
	}
	for _, m := range regexp.MustCompile(`src="([^"]*)"`).FindAllStringSubmatch(h, -1) {
		if !strings.HasPrefix(m[1], "data:image/png;base64,") {
			t.Errorf("non-data img src: %.40s", m[1])
		}
	}
	if m := regexp.MustCompile(`src="data:image/png;base64,([^"]+)"`).FindStringSubmatch(h); m != nil {
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil || !bytes.HasPrefix(raw, []byte("\x89PNG")) {
			t.Errorf("embedded logo is not a valid PNG (err=%v)", err)
		}
	} else {
		t.Errorf("logo not embedded")
	}
	for name, out := range outputs {
		if strings.Contains(strings.ToLower(string(out)), "air"+"isk") {
			t.Errorf("%s output still contains the old product name", name)
		}
	}
}
