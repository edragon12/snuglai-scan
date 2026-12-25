package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"snuglai-scan/internal/fixture"
	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
)

// v0.2.4 rules from AI Security Podcast ep. 29 (long-lived tokens, over-permissioned agents,
// forgotten agents, personal git accounts).

func TestCredentialFindings(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		r, p := runFixture(t, goos, false, "")
		aws := find(r, "cred.aws-static-key")
		if len(aws) != 1 {
			t.Fatalf("[%s] want 1 aws static key finding, got %d", goos, len(aws))
		}
		a := aws[0]
		ev := strings.Join(a.Evidence, "\n")
		if runtime.GOOS != "windows" && a.Severity != model.Medium {
			t.Errorf("[%s] aws finding wrong (sev %v): %s", goos, a.Severity, ev)
		}
		if !strings.Contains(ev, "profile [default]") || strings.Contains(ev, "[temp]") {
			t.Errorf("[%s] aws finding wrong (sev %v): %s", goos, a.Severity, ev)
		}
		gcp := find(r, "cred.gcp-service-account-key")
		if len(gcp) != 1 || gcp[0].Severity != model.High || !strings.Contains(gcp[0].Path, "acme-prod-0123456789ab.json") {
			t.Fatalf("[%s] gcp SA key finding wrong: %+v", goos, gcp)
		}
		if !strings.Contains(strings.Join(gcp[0].Evidence, " "), "ci-deployer@acme-prod.iam.gserviceaccount.com") {
			t.Errorf("gcp evidence lacks client_email")
		}
		has(t, r, "secret.github", "ghp_", model.Medium)
		has(t, r, "secret.github", "gho_", model.Medium)
		has(t, r, "secret.aws", "AWS secret access key", model.High)
		for _, f := range r.Findings {
			if strings.Contains(f.Path, "credentials-schema.json") {
				t.Errorf("non-key JSON flagged: %s", f.Rule)
			}
		}
		for _, k := range []string{"aws-key-id", "aws-secret", "aws-temp-id", "aws-temp-sec", "aws-temp-token", "aws-env-secret", "gcp-private", "gh-cred", "gh-oauth"} {
			assertNoLeak(t, r, p.Secrets[k], k)
		}
	}
}

func TestAWSWorldReadableIsHigh(t *testing.T) {
	skipPOSIXPerm(t)
	r, p := runFixtureMut(t, "linux", func(home string) {
		os.Chmod(filepath.Join(home, ".aws/credentials"), 0o644)
	})
	_ = p
	f := find(r, "cred.aws-static-key")
	if len(f) != 1 || f[0].Severity != model.High {
		t.Fatalf("world-readable aws credentials should be High: %+v", f)
	}
}

func TestAgentPermissionFindings(t *testing.T) {
	r, _ := runFixture(t, "linux", false, "")
	var claude, codex, alias bool
	for _, f := range find(r, "agent.permission-bypass") {
		switch {
		case strings.HasSuffix(filepath.ToSlash(f.Path), ".claude/settings.json"):
			claude = f.Severity == model.High
		case strings.HasSuffix(filepath.ToSlash(f.Path), ".codex/config.toml"):
			codex = f.Severity == model.High && len(f.Lines) == 2
		case strings.HasSuffix(filepath.ToSlash(f.Path), ".bash_aliases"):
			alias = f.Severity == model.High && len(f.Lines) == 1 && f.Lines[0] == 2 // the commented line 3 is ignored
		}
	}
	if !claude || !codex || !alias {
		t.Errorf("permission-bypass: claude=%v codex=%v alias=%v", claude, codex, alias)
	}
	ba := find(r, "agent.broad-allow")
	if len(ba) != 1 || !strings.HasSuffix(filepath.ToSlash(ba[0].Path), "/.claude/settings.json") || strings.Contains(filepath.ToSlash(ba[0].Path), "projects") {
		t.Errorf("broad-allow: want only the user-wide settings, got %+v", ba)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Path, "projects/app/.claude") {
			t.Errorf("safe project settings flagged: %s", f.Rule)
		}
	}
}

func TestScheduledAgents(t *testing.T) {
	r, _ := runFixture(t, "linux", false, "")
	sc := find(r, "agent.scheduled")
	var sysd, cron bool
	for _, f := range sc {
		if strings.Contains(f.Path, "nightly-agent.service") && f.Severity == model.High && strings.Contains(strings.Join(f.Evidence, " "), "timer") {
			sysd = true
		}
		if strings.Contains(f.Path, "crontab") && f.Severity == model.Low && strings.Contains(f.Title, "Aider") {
			cron = true
		}
		if strings.Contains(strings.Join(f.Evidence, " "), "backup.sh") {
			t.Errorf("non-agent cron job flagged")
		}
	}
	if !sysd || !cron || len(sc) != 2 {
		t.Errorf("linux scheduled: systemd=%v cron=%v n=%d", sysd, cron, len(sc))
	}
	if !strings.Contains(steps(t, r, "agent.scheduled", "nightly-agent"), "systemctl --user disable --now nightly-agent.timer") {
		t.Errorf("systemd remediation missing")
	}

	r, _ = runFixture(t, "darwin", false, "")
	sc = find(r, "agent.scheduled")
	var la bool
	for _, f := range sc {
		if strings.Contains(f.Path, "ollama") {
			t.Errorf("ollama launch agent must not be flagged as an AI agent")
		}
		if strings.Contains(f.Path, "codex-nightly") && f.Severity == model.High {
			la = true
		}
	}
	if !la {
		t.Errorf("darwin codex launch agent not flagged: %+v", sc)
	}
	if !strings.Contains(steps(t, r, "agent.scheduled", "codex-nightly"), "launchctl bootout") {
		t.Errorf("launchd remediation missing")
	}
}

func TestGitIdentityOptIn(t *testing.T) {
	r, _ := runFixture(t, "linux", false, "")
	if n := len(find(r, "git.personal-identity")); n != 0 {
		t.Errorf("git identity must be opt-in, got %d", n)
	}
	for dom, want := range map[string]int{"acme.com": 1, "@gmail.com": 0, "mail.gmail.com": 1} {
		r, _ = runFixtureCfg(t, "linux", func(c *Config) { c.CompanyDomain = dom })
		if n := len(find(r, "git.personal-identity")); n != want {
			t.Errorf("domain %q: want %d, got %d", dom, want, n)
		}
	}
}

func TestAgentsIn(t *testing.T) {
	cases := []struct {
		line      string
		clis, byp int
	}{
		{"alias c='claude --dangerously-skip-permissions'", 1, 1},
		{"/usr/local/bin/codex exec --dangerously-bypass-approvals-and-sandbox x", 1, 1},
		{"gemini --yolo -p hi", 1, 1},
		{"echo claude is nice --yolo", 1, 0}, // --yolo is gemini's flag, not claude's
		{"ollama serve", 0, 0},
		{"my-claude-wrapper --dangerously-skip-permissions", 0, 0},
		{"aider --message hi", 1, 0},
	}
	for _, c := range cases {
		cl, by := agentsIn(c.line)
		if len(cl) != c.clis || len(by) != c.byp {
			t.Errorf("%q: clis=%v bypass=%v", c.line, cl, by)
		}
	}
	for _, r := range []string{"Bash", "Bash(*)", "Bash(*:*)", " Bash( * ) "} {
		if !unrestrictedShell(r) {
			t.Errorf("%q should be unrestricted", r)
		}
	}
	for _, r := range []string{"Bash(npm test:*)", "Read(./**)", "WebFetch"} {
		if unrestrictedShell(r) {
			t.Errorf("%q should not be unrestricted", r)
		}
	}
	if !isKeyJSONName("acme-prod-0123456789ab.json") || !isKeyJSONName("service-account.json") || isKeyJSONName("package.json") || isKeyJSONName("tsconfig.json") {
		t.Errorf("isKeyJSONName")
	}
}

func assertNoLeak(t *testing.T, r *model.Report, secret, name string) {
	t.Helper()
	b := reportBytes(t, r)
	if strings.Contains(b, secret) || (len(secret) >= 28 && strings.Contains(b, secret[10:26])) {
		t.Errorf("planted secret %s leaked into the report", name)
	}
}

func runFixtureCfg(t *testing.T, goos string, mut func(*Config)) (*model.Report, *fixture.Planted) {
	t.Helper()
	p, err := fixture.Build(t.TempDir(), goos)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Home: p.Home, SysRoot: p.SysRoot, OS: goos, Arch: "test",
		Env: func(k string) string { return "" }, Prober: fakeProber}
	mut(&cfg)
	return Run(cfg), p
}

func runFixtureMut(t *testing.T, goos string, mutHome func(home string)) (*model.Report, *fixture.Planted) {
	t.Helper()
	p, err := fixture.Build(t.TempDir(), goos)
	if err != nil {
		t.Fatal(err)
	}
	mutHome(p.Home)
	cfg := Config{Home: p.Home, SysRoot: p.SysRoot, OS: goos, Arch: "test",
		Env: func(k string) string { return "" }, Prober: fakeProber}
	return Run(cfg), p
}

func reportBytes(t *testing.T, r *model.Report) string {
	t.Helper()
	j, err := report.JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	h, err := report.HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	var tx bytes.Buffer
	report.Text(&tx, r, false, "r.html", "r.json")
	return string(j) + string(h) + tx.String()
}

func fixtureBuild(t *testing.T) (*fixture.Planted, error) {
	t.Helper()
	return fixture.Build(t.TempDir(), "linux")
}
