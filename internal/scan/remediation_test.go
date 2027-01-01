package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
)

func TestEveryFindingHasRemediation(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		r, _ := runFixture(t, goos, true, "")
		kinds := map[string]bool{}
		for _, f := range r.Findings {
			if len(f.Remediation) < 2 {
				t.Errorf("[%s] %s (%s) has %d remediation steps", goos, f.ID, f.Rule, len(f.Remediation))
			}
			for _, st := range f.Remediation {
				if strings.TrimSpace(st) == "" {
					t.Errorf("empty step in %s", f.Rule)
				}
			}
			kinds[strings.SplitN(f.Rule, ".", 2)[0]] = true
		}
		if goos != "linux" {
			continue
		}
		for _, k := range []string{"secret", "mcp", "hygiene", "service", "docker", "vuln", "browser-ext", "rules", "app", "editor-ext", "cred", "agent"} {
			if !kinds[k] {
				t.Errorf("[%s] fixture does not exercise rule family %q", goos, k)
			}
		}
	}
}

func steps(t *testing.T, r *model.Report, rule, sub string) string {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule && strings.Contains(f.Title+f.Path+strings.Join(f.Evidence, " "), sub) {
			return strings.Join(f.Remediation, "\n")
		}
	}
	t.Fatalf("no %s finding containing %q", rule, sub)
	return ""
}

func TestRemediationContent(t *testing.T) {
	r, _ := runFixture(t, "linux", true, "")
	// Ollama host override in the systemd drop-in
	s := steps(t, r, "hygiene.ollama-host", "override.conf")
	for _, want := range []string{"OLLAMA_HOST=127.0.0.1:11434", "systemctl daemon-reload", "systemctl restart ollama", "tailscale0"} {
		if !strings.Contains(s, want) {
			t.Errorf("ollama-host remediation lacks %q:\n%s", want, s)
		}
	}
	// exposed Open WebUI
	s = steps(t, r, "service.open-webui", "exposed")
	for _, want := range []string{"127.0.0.1:3000:8080", "--host 127.0.0.1", "reverse proxy"} {
		if !strings.Contains(s, want) {
			t.Errorf("open-webui remediation lacks %q:\n%s", want, s)
		}
	}
	// plaintext keys
	s = steps(t, r, "secret.openai", ".zshrc")
	for _, want := range []string{"Rotate the key first", "secret-tool", "chmod 600"} {
		if !strings.Contains(s, want) {
			t.Errorf("secret remediation lacks %q:\n%s", want, s)
		}
	}
	// floating tag
	s = steps(t, r, "docker.floating-tag", "ollama/ollama")
	if !strings.Contains(s, "@sha256:") || !strings.Contains(s, "docker compose pull") {
		t.Errorf("floating-tag remediation:\n%s", s)
	}
	// outdated version
	s = steps(t, r, "vuln.OLLAMA-001", "")
	if !strings.Contains(s, "install.sh") || !strings.Contains(s, "0.35.0") {
		t.Errorf("vuln remediation:\n%s", s)
	}
	// macOS gets keychain advice
	rd, _ := runFixture(t, "darwin", true, "")
	if s = steps(t, rd, "secret.openai", ".zshrc"); !strings.Contains(s, "security add-generic-password") {
		t.Errorf("darwin secret remediation lacks Keychain step:\n%s", s)
	}
}

func TestRemediationInJSONAndHTML(t *testing.T) {
	r, p := runFixture(t, "linux", true, "")
	jb, _ := report.JSON(r)
	var doc struct {
		Schema   string `json:"schema"`
		Findings []struct {
			Rule        string   `json:"rule"`
			Fix         string   `json:"fix"`
			Remediation []string `json:"remediation"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(jb, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "snuglai-scan/1" {
		t.Errorf("schema must stay snuglai-scan/1, got %s", doc.Schema)
	}
	for _, f := range doc.Findings {
		if f.Fix == "" || len(f.Remediation) == 0 {
			t.Errorf("%s: fix=%q remediation=%d", f.Rule, f.Fix, len(f.Remediation))
		}
	}
	hb, _ := report.HTML(r)
	h := string(hb)
	if !strings.Contains(h, `<ol class="steps">`) || !strings.Contains(h, "<h4>How to fix</h4>") || !strings.Contains(h, "<code>sudo systemctl daemon-reload &amp;&amp; sudo systemctl restart ollama</code>") {
		t.Error("HTML must render the step-by-step How to fix list with code spans")
	}
	for k, v := range p.Secrets {
		if strings.Contains(h, v) || strings.Contains(string(jb), v) {
			t.Errorf("secret %s leaked", k)
		}
	}
}

func TestRemediationCoversEveryRuleAndPlatform(t *testing.T) {
	rules := []string{"secret.openai", "mcp.plaintext-secret", "hygiene.ollama-host", "hygiene.ollama-origins", "hygiene.ollama-models-writable",
		"hygiene.ollama-third-party-registry", "service.ollama", "service.open-webui", "service.langflow", "service.comfyui", "service.lm-studio",
		"service.litellm", "service.vllm", "service.jan", "service.gradio", "docker.floating-tag", "docker.ai-image", "vuln.OLLAMA-001",
		"vuln.OPENWEBUI-001", "vuln.OPENWEBUI-002", "vuln.LITELLM-001", "vuln.LANGFLOW-001", "vuln.MAGNITUDE-001", "vuln.AIJAIL-001", "vuln.LLMDROUTER-001", "vuln.CRUSH-001", "vuln.DIFY-001", "vuln.LIBRECHAT-001", "vuln.LIBRECHAT-002", "vuln.KILOCLI-001", "vuln.GUAARDVARK-001", "vuln.GUAARDVARK-002", "vuln.NEW-001", "browser-ext.ai", "mcp.world-writable", "mcp.unpinned", "mcp.tool-poisoning",
		"service.origin-null-cors", "service.magnitude", "service.llm-d-router", "service.dots-ocr-batch",
		"mcp.shell-access", "mcp.filesystem-root", "mcp.container-privileged", "mcp.http-remote", "mcp.inventory", "rules.injection", "app.ollama", "editor-ext"}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		s := &Scanner{cfg: Config{OS: goos}}
		for _, rule := range rules {
			for _, sev := range []model.Severity{model.Info, model.Low, model.High} {
				f := model.Finding{Rule: rule, Severity: sev, Path: "tcp/8188", Title: `MCP server "x" runs a container image (Chrome)`, Fix: "do the thing",
					Evidence: []string{"Ollama version 0.3.0 detected (fixed in 0.35.0)"}}
				if got := s.remediationFor(&f); len(got) == 0 {
					t.Errorf("%s/%s/%s: no remediation", goos, rule, sev)
				}
			}
		}
	}
	// a rule nobody wrote steps for falls back to the one-line fix
	s := &Scanner{cfg: Config{OS: "linux"}}
	s.rep = &model.Report{Findings: []model.Finding{{Rule: "future.rule", Fix: "Do X."}}}
	s.addRemediation()
	if got := s.rep.Findings[0].Remediation; len(got) != 1 || got[0] != "Do X." {
		t.Errorf("fallback remediation = %v", got)
	}
}
