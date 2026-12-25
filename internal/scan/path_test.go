package scan

import (
	"path/filepath"
	"testing"

	"snuglai-scan/internal/model"
)

func TestDisplayUsesSlashPaths(t *testing.T) {
	home := filepath.Join("tmp", "scan-home")
	sys := filepath.Join("tmp", "scan-sys")
	s := &Scanner{cfg: Config{Home: home, SysRoot: sys}}

	if got := s.display(filepath.Join(home, ".claude", "skills")); got != "~/.claude/skills" {
		t.Errorf("home display = %q, want ~/.claude/skills", got)
	}
	if got := s.display(filepath.Join(sys, "etc", "claude-code", "managed-settings.json")); got != "/etc/claude-code/managed-settings.json" {
		t.Errorf("sysroot display = %q, want /etc/claude-code/managed-settings.json", got)
	}
}

func TestSysRootSlashPathsStayPortable(t *testing.T) {
	s := &Scanner{cfg: Config{OS: "linux", SysRoot: "/", Home: filepath.Join("tmp", "scan-home")}}
	if got := s.managedDirClaude(); got != "/etc/claude-code" {
		t.Errorf("linux managed dir = %q, want /etc/claude-code", got)
	}
	s.cfg.OS = "darwin"
	if got := s.managedDirClaude(); got != "/Library/Application Support/ClaudeCode" {
		t.Errorf("darwin managed dir = %q, want /Library/Application Support/ClaudeCode", got)
	}
}

func TestFinishAssetsCountsSlashDisplayPaths(t *testing.T) {
	s := &Scanner{rep: &model.Report{
		Findings: []model.Finding{
			{Path: "~/.claude/skills/pdf-helper/SKILL.md", Severity: model.Critical},
			{Path: "~/.claude/skills/summarize-changes/SKILL.md", Severity: model.Info},
		},
		Inventory: model.Inventory{AgentAssets: []model.AgentAsset{
			{Type: model.AssetSkillFolder, Path: "~/.claude/skills"},
		}},
	}}
	s.finishAssets()
	if got := s.rep.Inventory.AgentAssets[0].Findings; got != 1 {
		t.Fatalf("skill folder findings = %d, want 1", got)
	}
}

func TestRealPathAcceptsSlashDisplay(t *testing.T) {
	home := filepath.Join("tmp", "scan-home")
	sys := filepath.Join("tmp", "scan-sys")
	s := &Scanner{cfg: Config{Home: home, SysRoot: sys}}
	if got := s.realPath("~/.claude/skills"); got != filepath.Join(home, ".claude", "skills") {
		t.Errorf("realPath home = %q", got)
	}
	if got := s.realPath("/etc/claude-code/managed-settings.json"); got != filepath.Join(sys, "etc", "claude-code", "managed-settings.json") {
		t.Errorf("realPath sysroot = %q", got)
	}
}
