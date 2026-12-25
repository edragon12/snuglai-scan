package scan

import (
	"path/filepath"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

// v0.2.6: one inventory of the files that steer AI agents (skills folders, MCP server configs,
// instruction files, admin policy files). The checks that already find these files record them
// here as they go, so nothing is walked twice. The inventory holds names, counts and display paths
// only; never file contents.

func (s *Scanner) addAsset(a model.AgentAsset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.abandoned {
		return
	}
	for _, e := range s.rep.Inventory.AgentAssets {
		if e.Type == a.Type && e.Path == a.Path {
			return
		}
	}
	s.rep.Inventory.AgentAssets = append(s.rep.Inventory.AgentAssets, a)
}

// finishAssets runs after the findings are final: it fills in each item's finding count (findings
// above Info located at the item's path or inside the folder) and sorts the inventory.
func (s *Scanner) finishAssets() {
	as := s.rep.Inventory.AgentAssets
	for i := range as {
		n := 0
		assetPath := filepath.ToSlash(as[i].Path)
		for _, f := range s.rep.Findings {
			if f.Severity <= model.Info || f.Path == "" {
				continue
			}
			fp := filepath.ToSlash(f.Path)
			if fp == assetPath || strings.HasPrefix(fp, strings.TrimRight(assetPath, "/")+"/") {
				n++
			}
		}
		as[i].Findings = n
	}
	order := map[string]int{model.AssetSkillFolder: 0, model.AssetMCPConfig: 1, model.AssetInstructionFile: 2, model.AssetManagedPolicy: 3}
	sort.SliceStable(as, func(i, j int) bool {
		if order[as[i].Type] != order[as[j].Type] {
			return order[as[i].Type] < order[as[j].Type]
		}
		if as[i].Tool != as[j].Tool {
			return as[i].Tool < as[j].Tool
		}
		return as[i].Path < as[j].Path
	})
	if as == nil {
		s.rep.Inventory.AgentAssets = []model.AgentAsset{}
	}
}

// underHome reports whether p is inside the scanned home directory.
func (s *Scanner) underHome(p string) bool {
	h := strings.TrimRight(s.cfg.Home, string(filepath.Separator))
	return h != "" && strings.HasPrefix(p, h+string(filepath.Separator))
}

// instructionTool names the tool that reads an instruction file, from its file name.
func instructionTool(p string) string {
	name := filepath.Base(p)
	l := strings.ToLower(filepath.ToSlash(p))
	switch {
	case strings.HasPrefix(name, "CLAUDE"):
		return "Claude Code"
	case name == "GEMINI.md":
		return "Gemini CLI"
	case name == ".cursorrules", strings.HasSuffix(name, ".mdc"):
		return "Cursor"
	case name == ".windsurfrules":
		return "Windsurf"
	case name == ".clinerules":
		return "Cline"
	case name == "copilot-instructions.md", strings.HasSuffix(name, ".instructions.md"):
		return "GitHub Copilot"
	case name == "AGENTS.md":
		if strings.Contains(l, "/.codex/") {
			return "Codex CLI"
		}
		return "AGENTS.md convention (Codex, Cursor, others)"
	}
	return "AI agent"
}

// userConfigDirs are the dot-folders (relative to home) whose instruction files apply to every
// project of the user.
var userConfigDirs = []string{".claude", ".codex", ".gemini", ".cursor/rules", ".codeium/windsurf/memories", ".config/opencode", ".config/AGENTS"}

// instructionScope is user for a file in the home folder itself or in a user-level agent config
// folder (~/.claude/CLAUDE.md), project for everything else found by the walk.
func (s *Scanner) instructionScope(p string) string {
	dir := filepath.Dir(p)
	if dir == filepath.Clean(s.cfg.Home) {
		return "user"
	}
	for _, d := range userConfigDirs {
		if dir == s.home(filepath.FromSlash(d)) {
			return "user"
		}
	}
	if s.underHome(p) {
		return "project"
	}
	return "unknown"
}
