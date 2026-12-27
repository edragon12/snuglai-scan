package scan

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func TestDec27VersionAffectedRanges(t *testing.T) {
	tbl := loadVulns()
	byID := map[string]vulnEntry{}
	for _, e := range tbl.Entries {
		byID[e.ID] = e
	}
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"CRUSH-001", "0.105.0", true},
		{"CRUSH-001", "1.0.0", true},
		{"CRUSH-001", "1.1.0", true},
		{"CRUSH-001", "1.1.9", true},
		{"CRUSH-001", "v1.1.0", true},
		{"CRUSH-001", "1.2.0", false},
		{"CRUSH-001", "1.2.1", false},
		{"CRUSH-001", "2.0.0", false},
		{"CRUSH-001", "garbage", false},
		{"DIFY-001", "1.20.0", true},
		{"DIFY-001", "v1.20.0", true},
		{"DIFY-001", "1.21.0", true},
		{"DIFY-001", "1.19.0", false},
		{"DIFY-001", "1.20.1", false},
		{"DIFY-001", "1.21.1", false},
		{"DIFY-001", "1.22.0", false},
		{"DIFY-001", "0.6.15", false},
	}
	for _, c := range cases {
		e, ok := byID[c.id]
		if !ok {
			t.Fatalf("missing entry %s", c.id)
		}
		if got := versionAffected(c.ver, e); got != c.want {
			t.Errorf("%s %s affected=%v want %v", c.id, c.ver, got, c.want)
		}
	}
}

func TestCrushVersionDetection(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@charmland", "crush", "package.json"),
		`{"name":"@charmland/crush","version":"1.1.0"}`)
	writeFile(t, filepath.Join(home, ".config", "crush", "crushrc"), "# crush\n")

	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	fs := find(r, "vuln.CRUSH-001")
	if len(fs) != 1 {
		t.Fatalf("crush vuln findings = %d: %v", len(fs), rulesOf(r))
	}
	if fs[0].Severity != model.High {
		t.Errorf("severity %s", fs[0].Severity)
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160396" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "Upgrade Crush to 1.2.0 or later") {
		t.Errorf("fix: %s", fs[0].Fix)
	}
	if len(fs[0].Remediation) < 2 {
		t.Errorf("missing remediation")
	}
	has(t, r, "app.crush", "Charmbracelet Crush", model.Info)

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, ".npm-global", "lib", "node_modules", "@charmland", "crush", "package.json"),
		`{"name":"@charmland/crush","version":"1.2.0"}`)
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.CRUSH-001")); n != 0 {
		t.Errorf("fixed crush flagged: %v", rulesOf(r2))
	}

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "go", "pkg", "mod", "github.com", "charmbracelet", "crush@v1.0.0", "go.mod"),
		"module github.com/charmbracelet/crush\n")
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.CRUSH-001")); n != 1 {
		t.Errorf("go-module crush vuln missing: %v", rulesOf(r3))
	}

	home4 := t.TempDir()
	writeFile(t, filepath.Join(home4, "opt", "homebrew", "Cellar", "crush", "1.2.1", "INSTALL_RECEIPT.json"), "{}")
	r4 := Run(Config{Home: home4, SysRoot: home4, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r4, "vuln.CRUSH-001")); n != 0 {
		t.Errorf("homebrew 1.2.1 flagged: %v", rulesOf(r4))
	}

	home5 := t.TempDir()
	writeFile(t, filepath.Join(home5, ".config", "crush", "crushrc"), "# present but no version metadata\n")
	r5 := Run(Config{Home: home5, SysRoot: home5, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r5, "vuln.CRUSH-001")); n != 0 {
		t.Errorf("unversioned crush install flagged: %v", rulesOf(r5))
	}
	has(t, r5, "app.crush", "Charmbracelet Crush", model.Info)
}

func TestDifyVersionDetection(t *testing.T) {
	cases := []struct {
		image string
		want  bool
		sev   model.Severity
	}{
		{"langgenius/dify-api:1.20.0", true, model.Medium},
		{"langgenius/dify-web:1.21.0", true, model.Medium},
		{"langgenius/dify-agent-backend:1.20.0", true, model.Medium},
		{"langgenius/dify-api:v1.21.0", true, model.Medium},
		{"langgenius/dify-api:1.19.0", false, 0},
		{"langgenius/dify-api:1.20.1", false, 0},
		{"langgenius/dify-api:1.21.1", false, 0},
		{"langgenius/dify-api:1.22.0", false, 0},
		{"langgenius/dify-plugin-daemon:0.6.15-local", false, 0},
		{"langgenius/dify-sandbox:0.2.15", false, 0},
	}
	for _, c := range cases {
		home := t.TempDir()
		r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return nil, nil },
			Docker:    func() (string, error) { return c.image + "|dify|127.0.0.1:80->80/tcp\n", nil }})
		got := len(find(r, "vuln.DIFY-001")) > 0
		if got != c.want {
			t.Errorf("%s: flagged=%v want %v (%v)", c.image, got, c.want, rulesOf(r))
		}
		if c.want {
			fs := find(r, "vuln.DIFY-001")
			if fs[0].Severity != c.sev {
				t.Errorf("%s: severity %s", c.image, fs[0].Severity)
			}
			if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160079" {
				t.Errorf("%s: refs %v", c.image, fs[0].Refs)
			}
			joined := fs[0].Fix + " " + strings.Join(fs[0].Remediation, " ")
			if !strings.Contains(strings.ToLower(joined), "no upstream fix") {
				t.Errorf("%s: remediation should say no upstream fix: %s", c.image, joined)
			}
			if !strings.Contains(joined, "dify-agent") {
				t.Errorf("%s: remediation should mention dify-agent: %s", c.image, joined)
			}
		}
	}

	home := t.TempDir()
	writeFile(t, filepath.Join(home, "projects", "ai", "docker-compose.yml"),
		"services:\n  api:\n    image: langgenius/dify-api:1.21.0\n")
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r, "vuln.DIFY-001")); n != 1 {
		t.Errorf("compose dify 1.21.0 missing: %v", rulesOf(r))
	}

	home2 := t.TempDir()
	writeFile(t, filepath.Join(home2, "dify", "api", "pyproject.toml"),
		"[project]\nname = \"dify-api\"\nversion = \"1.20.0\"\n")
	r2 := Run(Config{Home: home2, SysRoot: home2, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r2, "vuln.DIFY-001")); n != 1 {
		t.Errorf("checkout dify 1.20.0 missing: %v", rulesOf(r2))
	}
	has(t, r2, "app.dify", "Dify", model.Info)

	home3 := t.TempDir()
	writeFile(t, filepath.Join(home3, "dify", "api", "pyproject.toml"),
		"[project]\nname = \"dify-api\"\nversion = \"1.19.0\"\n")
	r3 := Run(Config{Home: home3, SysRoot: home3, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil }, NoDocker: true, Probe: false})
	if n := len(find(r3, "vuln.DIFY-001")); n != 0 {
		t.Errorf("dify 1.19.0 flagged: %v", rulesOf(r3))
	}
}

func TestDotsOCRBatchDemoExposure(t *testing.T) {
	run := func(ls []RawListener, probe bool, prober func(int, []string) ProbeResult) *model.Report {
		home := t.TempDir()
		cfg := Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
			Listeners: func() ([]RawListener, error) { return ls, nil }, NoDocker: true, Probe: probe, Prober: prober}
		return Run(cfg)
	}

	exposed := run([]RawListener{{
		Addr: "0.0.0.0", Port: 7860, PID: 42, Process: "python",
		Cmdline: "python demo/demo_gradio_batch.py",
	}}, false, nil)
	fs := find(exposed, "service.dots-ocr-batch")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("exposed demo: %+v rules=%v", fs, rulesOf(exposed))
	}
	if len(fs[0].Refs) == 0 || fs[0].Refs[0] != "CVE-2026-160205" {
		t.Errorf("refs %v", fs[0].Refs)
	}
	if !strings.Contains(fs[0].Fix, "127.0.0.1") {
		t.Errorf("fix: %s", fs[0].Fix)
	}

	loop := run([]RawListener{{
		Addr: "127.0.0.1", Port: 7860, PID: 42, Process: "python",
		Cmdline: "python /opt/dots.ocr/demo/demo_gradio_batch.py",
	}}, false, nil)
	fs = find(loop, "service.dots-ocr-batch")
	if len(fs) != 1 || fs[0].Severity != model.Info {
		t.Fatalf("loopback demo: %+v", fs)
	}

	v6 := run([]RawListener{{
		Addr: "::1", Port: 7861, PID: 7, Process: "python",
		Cmdline: "python demo_gradio_batch.py 7861",
	}}, false, nil)
	fs = find(v6, "service.dots-ocr-batch")
	if len(fs) != 1 || fs[0].Severity != model.Info {
		t.Fatalf("ipv6 loopback: %+v", fs)
	}

	lan := run([]RawListener{{
		Addr: "192.168.1.20", Port: 9000, PID: 9, Process: "python",
		Cmdline: "python -m dots.ocr.demo_gradio_batch",
	}}, false, nil)
	fs = find(lan, "service.dots-ocr-batch")
	if len(fs) != 1 || fs[0].Severity != model.Critical {
		t.Fatalf("lan demo on non-default port: %+v", fs)
	}

	other := run([]RawListener{{
		Addr: "0.0.0.0", Port: 7860, PID: 3, Process: "python",
		Cmdline: "python app.py",
	}}, false, nil)
	if n := len(find(other, "service.dots-ocr-batch")); n != 0 {
		t.Errorf("generic python listener flagged: %v", rulesOf(other))
	}

	gradio := run([]RawListener{{
		Addr: "0.0.0.0", Port: 7860, PID: 4, Process: "python",
		Cmdline: "python stable-diffusion-webui/webui.py --gradio",
	}}, false, nil)
	if n := len(find(gradio, "service.dots-ocr-batch")); n != 0 {
		t.Errorf("unrelated gradio flagged: %v", rulesOf(gradio))
	}

	called := false
	noProbe := run([]RawListener{{
		Addr: "0.0.0.0", Port: 7860, PID: 5, Process: "python",
		Cmdline: "python demo/demo_gradio_batch.py",
	}}, false, func(int, []string) ProbeResult {
		called = true
		return ProbeResult{}
	})
	if called {
		t.Error("probe ran with Probe=false")
	}
	if n := len(find(noProbe, "service.dots-ocr-batch")); n != 1 {
		t.Errorf("cmdline detection should work with --no-probe: %v", rulesOf(noProbe))
	}

	probed := run([]RawListener{{
		Addr: "0.0.0.0", Port: 7860, PID: 6, Process: "python",
	}}, true, func(port int, cands []string) ProbeResult {
		if port != 7860 {
			t.Errorf("probe port %d", port)
		}
		return ProbeResult{Service: "dots-ocr-batch", Reached: true}
	})
	if n := len(find(probed, "service.dots-ocr-batch")); n != 1 {
		t.Errorf("probe identification missing: %v", rulesOf(probed))
	}
}

func TestDotsOCRProbeReadsGradioConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config" {
			_, _ = w.Write([]byte(`{"version":"4.44.0","title":"dots.ocr batch demo","components":[]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	r := defaultProber(newProbeClient())(portOf(t, srv), []string{"dots-ocr-batch"})
	if r.Service != "dots-ocr-batch" {
		t.Errorf("dots.ocr probe: %+v", r)
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"4.44.0","title":"stable diffusion","components":[]}`))
	}))
	defer other.Close()
	r2 := defaultProber(newProbeClient())(portOf(t, other), []string{"dots-ocr-batch"})
	if r2.Service != "" {
		t.Errorf("unrelated gradio identified as dots.ocr: %+v", r2)
	}
}

func TestDotsOCRMatchHelpers(t *testing.T) {
	if dotsOCRBatchMatch("python", "python demo/demo_gradio_batch.py") == "" {
		t.Error("demo_gradio_batch should match")
	}
	if dotsOCRBatchMatch("python", "python app.py") != "" {
		t.Error("plain python should not match")
	}
	if !dotsOCRBatchBody([]byte(`{"title":"dots.ocr batch"}`)) {
		t.Error("body match")
	}
	if dotsOCRBatchBody([]byte(`{"title":"whisper gradio"}`)) {
		t.Error("unrelated body")
	}
}
