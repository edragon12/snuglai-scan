package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

// v0.2.9 auto-approve checks. Synthetic settings only.

func put(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func autoFindings(r *model.Report, pathSuffix string) []model.Finding {
	var out []model.Finding
	suf := filepath.ToSlash(pathSuffix)
	for _, f := range r.Findings {
		if (f.Rule == "agent.auto-approve" || f.Rule == "agent.permission-bypass") && strings.HasSuffix(filepath.ToSlash(f.Path), suf) {
			out = append(out, f)
		}
	}
	return out
}

func TestCursorAutoRun(t *testing.T) {
	home := t.TempDir()
	put(t, home, ".cursor/cli-config.json", `{"approvalMode": "unrestricted", "permissions": {"allow": []}}`)
	put(t, home, ".cursor/permissions.json", "// cursor permissions\n{\"autoRun\": {\"mode\": \"everything\"},}")
	put(t, home, "proj/.cursor/permissions.json", `{"yoloMode": true}`)
	put(t, home, "safe/.cursor/permissions.json", `{"permissions": {"allow": ["Shell(npm test)"]}}`)
	put(t, home, "broad/.cursor/cli.json", `{"permissions": {"allow": ["Shell(*)"]}}`)
	r := scanTempHome(t, home)
	for _, suf := range []string{".cursor/cli-config.json", "~/.cursor/permissions.json", "proj/.cursor/permissions.json", "broad/.cursor/cli.json"} {
		fs := autoFindings(r, suf)
		if len(fs) != 1 || fs[0].Severity != model.High || len(fs[0].Remediation) < 3 {
			t.Errorf("%s: %+v", suf, fs)
		}
	}
	if fs := autoFindings(r, "safe/.cursor/permissions.json"); len(fs) != 0 {
		t.Errorf("safe cursor permissions flagged: %+v", fs)
	}
	if fs := autoFindings(r, "~/.cursor/permissions.json"); len(fs) == 1 && !strings.Contains(evJoin(&fs[0]), "scope: user") {
		t.Errorf("user scope wrong: %v", fs[0].Evidence)
	}
}

func TestClineAndRooAutoApprove(t *testing.T) {
	home := t.TempDir()
	put(t, home, ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_settings.json",
		`{"autoApprovalSettings": {"enabled": true, "actions": {"readFiles": true, "executeAllCommands": true}}}`)
	put(t, home, ".config/Cursor/User/settings.json", `{"roo-cline.autoApprovalEnabled": true, "roo-cline.alwaysAllowExecute": true}`)
	put(t, home, ".config/Windsurf/User/settings.json", `{"cline.autoApprovalSettings": {"enabled": false, "actions": {"executeAllCommands": true}}}`)
	r := scanTempHome(t, home)
	fs := autoFindings(r, "cline_settings.json")
	if len(fs) != 1 || fs[0].Severity != model.High || !strings.Contains(fs[0].Title, "Cline in VS Code") {
		t.Errorf("cline: %+v", fs)
	}
	fs = autoFindings(r, "Cursor/User/settings.json")
	if len(fs) != 1 || !strings.Contains(fs[0].Title, "Roo Code") {
		t.Errorf("roo: %+v", fs)
	}
	if fs := autoFindings(r, "Windsurf/User/settings.json"); len(fs) != 0 {
		t.Errorf("disabled cline auto-approve flagged: %+v", fs)
	}
}

func TestClineSafeActionsOnlyQuiet(t *testing.T) {
	home := t.TempDir()
	put(t, home, ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_settings.json",
		`{"autoApprovalSettings": {"enabled": true, "actions": {"readFiles": true, "executeSafeCommands": true, "executeAllCommands": false}}}`)
	r := scanTempHome(t, home)
	if fs := find(r, "agent.auto-approve"); len(fs) != 0 {
		t.Errorf("safe-only auto-approve flagged: %+v", fs)
	}
}

func TestWindsurfTurbo(t *testing.T) {
	home := t.TempDir()
	put(t, home, ".config/Windsurf/User/settings.json", `{"windsurf.cascadeAutoExecution": "turbo"}`)
	r := scanTempHome(t, home)
	fs := autoFindings(r, "Windsurf/User/settings.json")
	if len(fs) != 1 || fs[0].Severity != model.Medium {
		t.Errorf("windsurf turbo: %+v", fs)
	}
}

func TestProjectCodexAndClaudeAllowDangerous(t *testing.T) {
	home := t.TempDir()
	put(t, home, "repo/.codex/config.toml", "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n")
	put(t, home, ".codex/config.toml", "approval_policy = \"never\"\n")
	put(t, home, ".claude/settings.json", `{"permissions": {"allowDangerouslySkipPermissions": true}}`)
	r := scanTempHome(t, home)
	fs := autoFindings(r, "repo/.codex/config.toml")
	if len(fs) != 1 || fs[0].Severity != model.High {
		t.Errorf("project codex: %+v", fs)
	}
	if fs := autoFindings(r, "~/.codex/config.toml"); len(fs) != 1 {
		t.Errorf("user codex should be reported once, got %d", len(fs))
	}
	fs = autoFindings(r, "~/.claude/settings.json")
	if len(fs) != 1 || fs[0].Rule != "agent.auto-approve" || fs[0].Severity != model.Low {
		t.Errorf("allowDangerouslySkipPermissions: %+v", fs)
	}
}
