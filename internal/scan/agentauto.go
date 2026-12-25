package scan

// v0.2.9: auto-approve / "YOLO" settings in AI coding agents beyond the Claude Code and Codex CLI
// checks added in 0.2.4: Cursor (permissions.json, cli-config.json, project .cursor files), Cline /
// Roo Code auto-approve (extension settings in VS Code, Cursor and Windsurf), Windsurf Cascade
// auto-execution, and project-level Codex CLI config. Read-only.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"snuglai-scan/internal/model"
)

// editorUserDirs returns the User settings folders of VS Code-family editors for this OS.
func (s *Scanner) editorUserDirs() []struct{ Dir, Editor string } {
	var base string
	switch s.cfg.OS {
	case "darwin":
		base = "Library/Application Support/"
	case "windows":
		base = "AppData/Roaming/"
	default:
		base = ".config/"
	}
	return []struct{ Dir, Editor string }{
		{s.home(base + "Code/User"), "VS Code"},
		{s.home(base + "Code - Insiders/User"), "VS Code Insiders"},
		{s.home(base + "Cursor/User"), "Cursor"},
		{s.home(base + "Windsurf/User"), "Windsurf"},
		{s.home(base + "VSCodium/User"), "VSCodium"},
	}
}

func (s *Scanner) checkAgentAutoApprove() {
	s.checkCursorAutoRun()
	s.checkClineAutoApprove()
	s.checkWindsurfAutoExec()
	s.checkProjectCodex()
	s.checkClaudeDangerousSkip()
}

// readSmall returns a small regular file's content, or nil.
func (s *Scanner) readSmall(f string) []byte {
	st, err := os.Lstat(f)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return nil
	}
	b, err := s.readFileGuarded(f)
	if err != nil {
		return nil
	}
	return b
}

func parseJSONC(b []byte) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(stripJSONC(string(b))), &m) != nil {
		return nil
	}
	return m
}

func boolAt(m map[string]any, path ...string) (bool, bool) {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return false, false
		}
		cur, ok = mm[p]
		if !ok {
			return false, false
		}
	}
	v, ok := cur.(bool)
	return v, ok
}

func strAt(m map[string]any, path ...string) string {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur, ok = mm[p]
		if !ok {
			return ""
		}
	}
	v, _ := cur.(string)
	return v
}

func listAt(m map[string]any, path ...string) []string {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = mm[p]
		if !ok {
			return nil
		}
	}
	arr, _ := cur.([]any)
	var out []string
	for _, a := range arr {
		if s, ok := a.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// ---- Cursor ---------------------------------------------------------------------------------------

var cursorAnyShell = regexp.MustCompile(`(?i)^\s*(?:shell|bash|terminal)\s*\(\s*(?:\*|\*\*|:\*)\s*\)\s*$`)

func (s *Scanner) checkCursorAutoRun() {
	type cand struct{ path, scope string }
	cands := []cand{
		{s.home(".cursor/cli-config.json"), "user"},
		{s.home(".cursor/permissions.json"), "user"},
		{s.home(".cursor/settings.json"), "user"},
	}
	for _, d := range s.editorUserDirs() {
		if d.Editor == "Cursor" {
			cands = append(cands, cand{filepath.Join(d.Dir, "settings.json"), "user"})
		}
	}
	// project-level .cursor/permissions.json and .cursor/cli.json met by the home walk
	for _, p := range s.walk.cursorProject {
		scope := "project"
		if filepath.Dir(p) == s.home(".cursor") {
			scope = "user"
		}
		cands = append(cands, cand{p, scope})
	}
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c.path] {
			continue
		}
		seen[c.path] = true
		b := s.readSmall(c.path)
		if b == nil {
			continue
		}
		m := parseJSONC(b)
		if m == nil {
			continue
		}
		var ev []string
		if v, ok := boolAt(m, "yoloMode"); ok && v {
			ev = append(ev, `"yoloMode": true`)
		}
		if v, ok := boolAt(m, "yolo"); ok && v {
			ev = append(ev, `"yolo": true`)
		}
		mode := strAt(m, "approvalMode")
		if strings.EqualFold(mode, "unrestricted") || strings.EqualFold(mode, "runEverything") || strings.EqualFold(mode, "run-everything") {
			ev = append(ev, fmt.Sprintf(`"approvalMode": %q (every command runs without approval)`, mode))
		}
		if v, ok := boolAt(m, "autoRun"); ok && v {
			ev = append(ev, `"autoRun": true`)
		}
		if am := strAt(m, "autoRun", "mode"); strings.EqualFold(am, "everything") || strings.EqualFold(am, "runEverything") || strings.EqualFold(am, "all") {
			ev = append(ev, fmt.Sprintf(`"autoRun.mode": %q`, am))
		}
		for _, a := range append(listAt(m, "permissions", "allow"), listAt(m, "permissions", "allowlist")...) {
			if cursorAnyShell.MatchString(a) {
				ev = append(ev, "permissions.allow contains "+a+" (any shell command)")
			}
		}
		if len(ev) == 0 {
			continue
		}
		disp := s.display(c.path)
		ev = append(ev, "scope: "+c.scope)
		s.add(model.Finding{
			Rule: "agent.auto-approve", Check: "agents", Severity: model.High,
			Title: "Cursor agent runs commands without asking (YOLO / auto-run)",
			Path:  disp, Evidence: ev,
			Impact: "With YOLO or unrestricted auto-run on, Cursor's agent runs terminal commands, including ones suggested by a prompt injection in a file, web page or MCP tool output, without anyone approving them. It can read secrets, delete files or send data out.",
			Fix:    "Turn off YOLO / unrestricted auto-run in Cursor (Settings > Agent > auto-run, or approvalMode in the CLI config), keep an allowlist of specific safe commands only, and use a sandbox or a disposable environment for unattended runs.",
			Key:    "agent-auto|" + disp,
		})
	}
}

// ---- Cline / Roo Code -----------------------------------------------------------------------------

// clineRiskyActions are auto-approve actions that let the agent run commands or touch files
// outside the workspace without asking.
var clineRiskyActions = []string{"executeAllCommands", "editFilesExternally", "readFilesExternally"}

func (s *Scanner) checkClineAutoApprove() {
	type hit struct {
		file string
		ev   []string
		tool string
	}
	var hits []hit
	for _, d := range s.editorUserDirs() {
		// Cline settings file (newer versions)
		for _, sub := range []string{"globalStorage/saoudrizwan.claude-dev/settings/cline_settings.json", "globalStorage/saoudrizwan.claude-dev/settings.json"} {
			f := filepath.Join(d.Dir, filepath.FromSlash(sub))
			b := s.readSmall(f)
			if b == nil {
				continue
			}
			m := parseJSONC(b)
			if m == nil {
				continue
			}
			if ev := clineAutoEv(m, "autoApprovalSettings"); len(ev) > 0 {
				hits = append(hits, hit{f, ev, "Cline in " + d.Editor})
			}
		}
		// editor settings.json: cline.autoApprovalSettings.*, roo-cline.autoApprovalEnabled / alwaysAllow*
		f := filepath.Join(d.Dir, "settings.json")
		b := s.readSmall(f)
		if b == nil {
			continue
		}
		m := parseJSONC(b)
		if m == nil {
			continue
		}
		if sub, ok := m["cline.autoApprovalSettings"].(map[string]any); ok {
			if ev := clineAutoEv(map[string]any{"autoApprovalSettings": sub}, "autoApprovalSettings"); len(ev) > 0 {
				hits = append(hits, hit{f, ev, "Cline in " + d.Editor})
			}
		}
		var ev []string
		for _, k := range []string{"roo-cline.autoApprovalEnabled", "roo-cline.alwaysAllowExecute", "roo-cline.alwaysAllowReadOnlyOutsideWorkspace", "roo-cline.alwaysAllowWriteOutsideWorkspace"} {
			if v, ok := boolAt(m, k); ok && v {
				if k == "roo-cline.autoApprovalEnabled" {
					if x, ok := boolAt(m, "roo-cline.alwaysAllowExecute"); !ok || !x {
						continue
					}
				}
				ev = append(ev, fmt.Sprintf(`"%s": true`, k))
			}
		}
		if len(ev) > 0 {
			hits = append(hits, hit{f, ev, "Roo Code in " + d.Editor})
		}
	}
	for _, h := range hits {
		disp := s.display(h.file)
		s.add(model.Finding{
			Rule: "agent.auto-approve", Check: "agents", Severity: model.High,
			Title: h.tool + " auto-approves commands or actions outside the workspace",
			Path:  disp, Evidence: h.ev,
			Impact: "Auto-approving every command lets the agent run anything the model decides, including commands planted by a prompt injection in a file, web page or MCP tool output, without a person approving it.",
			Fix:    "Open the agent's Auto-approve settings and turn off auto-approval of all commands and of reading or editing files outside the workspace; keep auto-approve only for safe, read-only actions if you need it.",
			Key:    "agent-auto|" + disp + "|" + h.tool,
		})
	}
}

func clineAutoEv(m map[string]any, key string) []string {
	enabled, ok := boolAt(m, key, "enabled")
	if !ok || !enabled {
		return nil
	}
	var ev []string
	for _, a := range clineRiskyActions {
		if v, ok := boolAt(m, key, "actions", a); ok && v {
			ev = append(ev, fmt.Sprintf(`%s.enabled = true and %s.actions.%s = true`, key, key, a))
		}
	}
	return ev
}

// ---- Windsurf Cascade -----------------------------------------------------------------------------

func (s *Scanner) checkWindsurfAutoExec() {
	var files []string
	for _, d := range s.editorUserDirs() {
		if d.Editor == "Windsurf" {
			files = append(files, filepath.Join(d.Dir, "settings.json"))
		}
	}
	for _, f := range files {
		b := s.readSmall(f)
		if b == nil {
			continue
		}
		m := parseJSONC(b)
		if m == nil {
			continue
		}
		var ev []string
		for k, v := range m {
			lk := strings.ToLower(k)
			if !strings.Contains(lk, "windsurf") && !strings.Contains(lk, "cascade") {
				continue
			}
			if !(strings.Contains(lk, "autoexec") || strings.Contains(lk, "turbo") || strings.Contains(lk, "autorun")) {
				continue
			}
			switch x := v.(type) {
			case bool:
				if x && strings.Contains(lk, "turbo") {
					ev = append(ev, fmt.Sprintf(`"%s": true`, k))
				}
			case string:
				lx := strings.ToLower(x)
				if lx == "turbo" || lx == "always" || lx == "all" {
					ev = append(ev, fmt.Sprintf(`"%s": %q`, k, x))
				}
			}
		}
		if len(ev) == 0 {
			continue
		}
		disp := s.display(f)
		s.add(model.Finding{
			Rule: "agent.auto-approve", Check: "agents", Severity: model.Medium,
			Title: "Windsurf Cascade auto-executes terminal commands (Turbo)",
			Path:  disp, Evidence: ev,
			Impact: "In Turbo mode Cascade runs terminal commands without asking, unless a deny rule blocks them, so a prompt injection can run commands with your privileges.",
			Fix:    "Set Cascade's terminal auto-execution back to Auto or Off, and add deny rules for destructive or network commands you do not want run unprompted.",
			Key:    "agent-auto|" + disp,
		})
	}
}

// ---- project-level Codex CLI config ---------------------------------------------------------------

func (s *Scanner) checkProjectCodex() {
	for _, f := range s.walk.codexProject {
		if f == s.home(".codex/config.toml") {
			continue // user config: checked by checkCodexConfig
		}
		b := s.readSmall(f)
		if b == nil {
			continue
		}
		txt := stripTomlComments(string(b))
		never, full := codexApprovalRe.FindString(txt), codexSandboxRe.FindString(txt)
		if never == "" && full == "" {
			continue
		}
		var ev []string
		if never != "" {
			ev = append(ev, `approval_policy = "never" (Codex never asks before acting)`)
		}
		if full != "" {
			ev = append(ev, `sandbox_mode = "danger-full-access" (no filesystem or network sandbox)`)
		}
		ev = append(ev, "scope: project (a cloned repository can ship this file)")
		sev := model.Medium
		if never != "" && full != "" {
			sev = model.High
		}
		disp := s.display(f)
		s.add(model.Finding{
			Rule: "agent.permission-bypass", Check: "agents", Severity: sev,
			Title: "Project Codex CLI config weakens approvals or the sandbox",
			Path:  disp, Evidence: ev,
			Impact: "A project-level Codex config applies to anyone who runs Codex in this folder. With approvals off or the sandbox disabled, the agent can run any command and read files outside the project.",
			Fix:    "Remove the project `.codex/config.toml` overrides or set approval_policy = \"on-request\" and sandbox_mode = \"workspace-write\"; review repositories before running Codex in them.",
			Key:    "agent-bypass|" + disp,
		})
	}
}

// ---- Claude Code: allow dangerously skip permissions ------------------------------------------------

func (s *Scanner) checkClaudeDangerousSkip() {
	files := []string{s.home(".claude/settings.json"), s.home(".claude/settings.local.json")}
	files = append(files, s.walk.agentSettings...)
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		b := s.readSmall(f)
		if b == nil {
			continue
		}
		m := parseJSONC(b)
		if m == nil {
			continue
		}
		if v, ok := boolAt(m, "permissions", "allowDangerouslySkipPermissions"); !ok || !v {
			// older key name
			if v2, ok2 := boolAt(m, "allowDangerouslySkipPermissions"); !ok2 || !v2 {
				continue
			}
		}
		disp := s.display(f)
		s.add(model.Finding{
			Rule: "agent.auto-approve", Check: "agents", Severity: model.Low,
			Title: "Claude Code settings allow switching to bypass-permissions mode",
			Path:  disp, Evidence: []string{`"allowDangerouslySkipPermissions": true`},
			Impact: "This setting makes bypass-permissions mode (no approval prompts at all) available in the session. It does not turn it on by itself, but it makes it one click or flag away.",
			Fix:    "Remove allowDangerouslySkipPermissions unless it is needed, and on managed computers set permissions.disableBypassPermissionsMode = \"disable\" in managed settings.",
			Key:    "agent-auto|" + disp,
		})
	}
}
