package report

import (
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func mk(rule string, sev model.Severity, path string) model.Finding {
	return model.Finding{Rule: rule, Severity: sev, Path: path, Title: rule, Evidence: []string{"sk-ant-…(100 chars, sha256:deadbeef)"}}
}

func TestSummarizeTopThreeRanking(t *testing.T) {
	r := &model.Report{Findings: []model.Finding{
		mk("secret.openai", model.High, "a"), mk("secret.groq", model.High, "b"), mk("mcp.plaintext-secret", model.High, "c"),
		mk("vuln.LANGFLOW-001", model.Critical, ""),
		mk("service.ollama", model.High, "tcp/1"),
		mk("browser-ext.ai", model.Medium, "x"),
		mk("mcp.unpinned", model.Medium, "y"),
		mk("app.cursor", model.Info, "z"),
	}}
	r.Finalize()
	e := Summarize(r)
	if e.NoIssues || len(e.Top) != 3 || len(e.Actions) != 3 {
		t.Fatalf("exec: %+v", e)
	}
	if e.Top[0].ID != "vulns" || e.Top[1].ID != "keys" || e.Top[2].ID != "exposed" {
		t.Errorf("order: %s %s %s", e.Top[0].ID, e.Top[1].ID, e.Top[2].ID)
	}
	if e.Top[1].Count != 3 || e.Top[1].Places != 3 {
		t.Errorf("keys theme counts: %+v", e.Top[1])
	}
	all := e.Verdict + e.Overview + e.Closing + strings.Join(e.Actions, " ")
	if strings.Contains(all, "sha256") || strings.Contains(all, "sk-ant") {
		t.Errorf("summary leaks evidence: %s", all)
	}
}

func TestSummarizeClean(t *testing.T) {
	r := &model.Report{Findings: []model.Finding{mk("app.cursor", model.Info, "z")}}
	r.Finalize()
	e := Summarize(r)
	if !e.NoIssues || len(e.Top) != 0 || e.VerdictCl != "good" {
		t.Errorf("clean: %+v", e)
	}
}

func TestEveryRuleMapsToATheme(t *testing.T) {
	rules := []string{"secret.openai", "mcp.plaintext-secret", "vuln.OLLAMA-001", "service.ollama", "hygiene.ollama-host", "hygiene.ollama-origins", "rules.injection", "mcp.tool-poisoning",
		"mcp.shell-access", "mcp.filesystem-root", "mcp.container-privileged", "mcp.http-remote", "mcp.unpinned", "mcp.world-writable", "browser-ext.ai", "docker.floating-tag", "hygiene.ollama-models-writable", "hygiene.ollama-third-party-registry",
		"cred.aws-static-key", "cred.gcp-service-account-key", "agent.permission-bypass", "agent.broad-allow", "agent.scheduled", "git.personal-identity", "secret.github", "secret.aws"}
	for _, rule := range rules {
		r := &model.Report{Findings: []model.Finding{mk(rule, model.High, "p")}}
		r.Finalize()
		if len(Themes(r)) != 1 {
			t.Errorf("rule %s has no theme", rule)
		}
	}
}
