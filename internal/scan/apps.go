package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"snuglai-scan/internal/model"
)

type appDef struct {
	ID, Name, Kind string
	Product        string              // key into the vuln table, if any
	Paths          map[string][]string // by GOOS; "~/" = home, "/" = system, "bin:name" = binary in common bin dirs
	Note           string
}

var binDirs = []string{"/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/local/bin", "~/.local/bin", "~/.npm-global/bin", "~/.cargo/bin", "~/go/bin", "~/.bun/bin", "~/bin"}

var appDefs = []appDef{
	{ID: "chatgpt", Name: "ChatGPT desktop", Kind: "desktop-app", Paths: map[string][]string{
		"darwin":  {"/Applications/ChatGPT.app", "~/Applications/ChatGPT.app", "~/Library/Application Support/com.openai.chat"},
		"windows": {"~/AppData/Local/Programs/ChatGPT", "~/AppData/Local/OpenAI"},
		"linux":   {"~/.config/ChatGPT", "/opt/chatgpt"}}},
	{ID: "claude-desktop", Name: "Claude desktop", Kind: "desktop-app", Paths: map[string][]string{
		"darwin":  {"/Applications/Claude.app", "~/Applications/Claude.app", "~/Library/Application Support/Claude"},
		"windows": {"~/AppData/Local/AnthropicClaude", "~/AppData/Roaming/Claude"},
		"linux":   {"~/.config/Claude", "/opt/Claude"}}},
	{ID: "claude-code", Name: "Claude Code (CLI agent)", Kind: "agent-cli", Paths: map[string][]string{
		"*": {"~/.claude", "~/.claude.json", "bin:claude"}}},
	{ID: "codex-cli", Name: "OpenAI Codex CLI", Kind: "agent-cli", Paths: map[string][]string{
		"*": {"~/.codex", "bin:codex"}}},
	{ID: "gemini-cli", Name: "Gemini CLI", Kind: "agent-cli", Paths: map[string][]string{
		"*": {"~/.gemini", "bin:gemini"}}},
	{ID: "aider", Name: "Aider", Kind: "agent-cli", Paths: map[string][]string{
		"*": {"~/.aider.conf.yml", "~/.aider", "bin:aider"}}},
	{ID: "cursor", Name: "Cursor", Kind: "ai-editor", Paths: map[string][]string{
		"darwin":  {"/Applications/Cursor.app", "~/Applications/Cursor.app", "~/.cursor", "~/Library/Application Support/Cursor"},
		"windows": {"~/AppData/Local/Programs/cursor", "~/.cursor"},
		"linux":   {"~/.cursor", "~/.config/Cursor", "/opt/Cursor", "/opt/cursor", "bin:cursor"}}},
	{ID: "windsurf", Name: "Windsurf", Kind: "ai-editor", Paths: map[string][]string{
		"darwin":  {"/Applications/Windsurf.app", "~/Applications/Windsurf.app", "~/.codeium/windsurf", "~/Library/Application Support/Windsurf"},
		"windows": {"~/AppData/Local/Programs/Windsurf", "~/.codeium/windsurf"},
		"linux":   {"~/.codeium/windsurf", "~/.config/Windsurf", "/opt/Windsurf", "bin:windsurf"}}},
	{ID: "zed", Name: "Zed (AI features)", Kind: "ai-editor", Paths: map[string][]string{
		"darwin": {"/Applications/Zed.app"}, "linux": {"~/.config/zed", "bin:zed"}}},
	{ID: "ollama", Name: "Ollama", Kind: "local-model-runtime", Product: "ollama", Paths: map[string][]string{
		"darwin":  {"/Applications/Ollama.app", "~/.ollama", "bin:ollama"},
		"windows": {"~/AppData/Local/Programs/Ollama", "~/.ollama"},
		"linux":   {"~/.ollama", "/usr/share/ollama", "/etc/systemd/system/ollama.service", "bin:ollama"}}},
	{ID: "lm-studio", Name: "LM Studio", Kind: "local-model-runtime", Paths: map[string][]string{
		"darwin":  {"/Applications/LM Studio.app", "~/.lmstudio", "~/.cache/lm-studio"},
		"windows": {"~/AppData/Local/LM-Studio", "~/.lmstudio"},
		"linux":   {"~/.lmstudio", "~/.cache/lm-studio", "~/.config/LM Studio", "/opt/lm-studio"}}},
	{ID: "gpt4all", Name: "GPT4All", Kind: "local-model-runtime", Paths: map[string][]string{
		"darwin": {"/Applications/GPT4All.app", "~/Applications/GPT4All", "~/Library/Application Support/nomic.ai/GPT4All"},
		"linux":  {"~/.local/share/nomic.ai/GPT4All", "~/gpt4all"}, "windows": {"~/AppData/Roaming/nomic.ai/GPT4All"}}},
	{ID: "jan", Name: "Jan", Kind: "local-model-runtime", Paths: map[string][]string{
		"darwin": {"/Applications/Jan.app", "~/jan", "~/Library/Application Support/Jan"},
		"linux":  {"~/jan", "~/.config/Jan"}, "windows": {"~/jan", "~/AppData/Roaming/Jan"}}},
	{ID: "anythingllm", Name: "AnythingLLM", Kind: "local-model-runtime", Paths: map[string][]string{
		"darwin": {"/Applications/AnythingLLM.app"}, "linux": {"~/.config/anythingllm-desktop"}, "windows": {"~/AppData/Roaming/anythingllm-desktop"}}},
	{ID: "comfyui", Name: "ComfyUI", Kind: "ai-server", Paths: map[string][]string{
		"darwin": {"/Applications/ComfyUI.app", "~/Documents/ComfyUI"}, "linux": {"~/.config/ComfyUI"}, "windows": {"~/AppData/Local/Programs/ComfyUI"}}},
	{ID: "open-webui", Name: "Open WebUI", Kind: "ai-server", Product: "open-webui", Paths: map[string][]string{
		"*": {"~/.open-webui", "~/.local/share/open-webui", "bin:open-webui"}}},
	{ID: "langflow", Name: "Langflow", Kind: "ai-server", Product: "langflow", Paths: map[string][]string{
		"*": {"~/.langflow", "~/.cache/langflow", "bin:langflow"}}},
	{ID: "litellm", Name: "LiteLLM proxy", Kind: "ai-server", Product: "litellm", Paths: map[string][]string{
		"*": {"bin:litellm"}}},
	{ID: "magnitude", Name: "Magnitude CLI", Kind: "local-model-runtime", Product: "magnitude", Paths: map[string][]string{
		"*":       {"~/.magnitude", "~/.magnitude/bin/magnitude", "~/.magnitude/cli", "bin:magnitude"},
		"windows": {"~/.magnitude", "~/.magnitude/bin/magnitude.exe", "~/.magnitude/cli", "~/AppData/Roaming/npm/magnitude", "~/AppData/Roaming/npm/magnitude.cmd", "bin:magnitude.exe"},
		"darwin":  {"/Applications/Magnitude.app", "~/Applications/Magnitude.app"}}},
	{ID: "ai-jail", Name: "ai-jail", Kind: "agent-cli", Product: "ai-jail", Paths: map[string][]string{
		"*":       {"~/.config/ai-jail", "~/.local/share/ai-jail", "bin:ai-jail"},
		"windows": {"bin:ai-jail.exe"}}},
	{ID: "llm-d-router", Name: "llm-d-router", Kind: "ai-server", Product: "llm-d-router", Paths: map[string][]string{
		"*":       {"bin:pd-sidecar", "bin:llm-d-router"},
		"windows": {"bin:pd-sidecar.exe", "bin:llm-d-router.exe"}}},
	{ID: "crush", Name: "Charmbracelet Crush", Kind: "agent-cli", Product: "crush", Paths: map[string][]string{
		"*":       {"~/.config/crush", "~/.local/share/crush", "bin:crush"},
		"windows": {"~/.config/crush", "~/AppData/Local/crush", "~/AppData/Roaming/npm/crush", "~/AppData/Roaming/npm/crush.cmd", "bin:crush.exe"}}},
	{ID: "dify", Name: "Dify", Kind: "ai-server", Product: "dify", Paths: map[string][]string{
		"*": {"~/dify", "~/.dify", "~/src/dify", "~/projects/dify"}}},
	{ID: "librechat", Name: "LibreChat", Kind: "ai-server", Product: "librechat", Paths: map[string][]string{
		"*": {"~/LibreChat", "~/librechat", "~/src/LibreChat", "~/src/librechat", "~/projects/LibreChat", "~/projects/librechat"}}},
	{ID: "vibe-kanban", Name: "Vibe Kanban", Kind: "agent-cli", Product: "vibe-kanban", Paths: map[string][]string{
		"*":       {"~/.vibe-kanban", "bin:vibe-kanban"},
		"windows": {"~/.vibe-kanban", "~/AppData/Roaming/npm/vibe-kanban", "~/AppData/Roaming/npm/vibe-kanban.cmd", "bin:vibe-kanban.exe", "bin:vibe-kanban.cmd"}}},
	{ID: "jupyter-mcp-server", Name: "jupyter-mcp-server", Kind: "ai-server", Product: "jupyter-mcp-server", Paths: map[string][]string{
		"*":       {"bin:jupyter-mcp-server", "bin:jupyter-mcp"},
		"windows": {"bin:jupyter-mcp-server.exe", "bin:jupyter-mcp.exe"}}},
	{ID: "obsidian-mcp", Name: "Semantic Notes Vault MCP", Kind: "ai-server", Product: "obsidian-mcp", Paths: map[string][]string{
		"*": {"~/.obsidian"}}},
	{ID: "ui-tars-mcp", Name: "ByteDance UI-TARS MCP HTTP servers", Kind: "ai-server", Product: "ui-tars-mcp", Paths: map[string][]string{
		"*":       {"bin:mcp-http-server"},
		"windows": {"bin:mcp-http-server.cmd", "bin:mcp-http-server.exe"}}},
	{ID: "mcp-typescript-sdk", Name: "MCP TypeScript SDK", Kind: "ai-server", Product: "mcp-typescript-sdk"},
	{ID: "gmail-mcp", Name: "Gmail MCP Server", Kind: "ai-server", Product: "gmail-mcp"},
	{ID: "adalflow", Name: "AdalFlow", Kind: "ai-server", Product: "adalflow", Paths: map[string][]string{
		"*": {"bin:adalflow"}}},
	{ID: "adalflow-runtime", Name: "adalflow-runtime", Kind: "ai-server", Product: "adalflow-runtime"},
	{ID: "adalflow-common", Name: "adalflow-common", Kind: "ai-server", Product: "adalflow-common"},
	{ID: "pulumi-mcp", Name: "Pulumi MCP Server", Kind: "ai-server", Product: "pulumi-mcp", Paths: map[string][]string{
		"*":       {"bin:pulumi-mcp-server"},
		"windows": {"bin:pulumi-mcp-server.cmd", "bin:pulumi-mcp-server.exe"}}},
	{ID: "bentoml", Name: "BentoML", Kind: "ai-server", Product: "bentoml", Paths: map[string][]string{
		"*":       {"bin:bentoml"},
		"windows": {"bin:bentoml.exe"}}},
	{ID: "kilo-cli", Name: "Kilo CLI", Kind: "agent-cli", Product: "kilo-cli", Paths: map[string][]string{
		"*":       {"~/.kilo", "~/.config/kilo", "~/.kilo/bin/kilo", "bin:kilo", "bin:kilocode"},
		"windows": {"~/.kilo", "~/.config/kilo", "~/AppData/Roaming/npm/kilo", "~/AppData/Roaming/npm/kilo.cmd", "~/AppData/Roaming/npm/kilocode", "~/AppData/Roaming/npm/kilocode.cmd", "bin:kilo.exe", "bin:kilocode.exe"}}},
	{ID: "guaardvark", Name: "Guaardvark", Kind: "ai-server", Product: "guaardvark", Paths: map[string][]string{
		"*":       {"~/guaardvark", "~/Guaardvark", "~/src/guaardvark", "~/projects/guaardvark", "~/.guaardvark", "bin:guaardvark"},
		"windows": {"~/guaardvark", "bin:guaardvark.exe"}}},
}

var plistVer = regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>`)

func (s *Scanner) expandPaths(def appDef) []string {
	raw := append([]string{}, def.Paths["*"]...)
	raw = append(raw, def.Paths[s.cfg.OS]...)
	var out []string
	for _, p := range raw {
		switch {
		case strings.HasPrefix(p, "bin:"):
			for _, d := range binDirs {
				out = append(out, s.expand(d+"/"+strings.TrimPrefix(p, "bin:")))
			}
		default:
			out = append(out, s.expand(p))
		}
	}
	return out
}

func (s *Scanner) expand(p string) string {
	if strings.HasPrefix(p, "~/") {
		return s.home(p[2:])
	}
	return s.sys(p)
}

func (s *Scanner) checkApps() {
	found := map[string]*model.App{}
	add := func(def appDef, path, version string) {
		a, ok := found[def.ID]
		if !ok {
			a = &model.App{ID: def.ID, Name: def.Name, Kind: def.Kind}
			found[def.ID] = a
		}
		a.Paths = append(a.Paths, s.display(path))
		if version != "" && a.Version == "" {
			a.Version = version
		}
	}
	for _, def := range appDefs {
		for _, p := range s.expandPaths(def) {
			if s.isProtectedPath(p) || !exists(p) {
				continue
			}
			ver := ""
			if strings.HasSuffix(p, ".app") {
				if b, err := os.ReadFile(filepath.Join(p, "Contents", "Info.plist")); err == nil {
					if m := plistVer.FindSubmatch(b); m != nil {
						ver = string(m[1])
					}
				}
			}
			add(def, p, ver)
			if ver != "" && def.Product != "" {
				s.observe(def.Product, ver, "app bundle "+s.display(p), false)
			}
			if s.cfg.ExecVersions && def.Product == "ollama" && !strings.HasSuffix(p, ".app") && isExecFile(p) && filepath.Base(p) == "ollama" {
				if v := execVersion(p); v != "" {
					s.observe("ollama", v, "`ollama --version` ("+s.display(p)+")", false)
					if a := found[def.ID]; a != nil && a.Version == "" {
						a.Version = v
					}
				}
			}
		}
	}
	// Python-packaged servers and git checkouts found by the walk.
	for _, d := range s.walk.dists {
		for _, def := range appDefs {
			if def.Product == d.Product {
				add(def, d.Path, d.Version)
				s.observe(d.Product, d.Version, "python package in "+s.display(d.Path), false)
			}
		}
	}
	for _, dir := range s.walk.comfyDirs {
		for _, def := range appDefs {
			if def.ID == "comfyui" {
				add(def, dir, "")
			}
		}
	}
	s.collectCLIPackageVersions()
	cliProducts := map[string]bool{"magnitude": true, "ai-jail": true, "llm-d-router": true, "crush": true, "dify": true, "librechat": true, "vibe-kanban": true, "jupyter-mcp-server": true, "obsidian-mcp": true, "ui-tars-mcp": true, "mcp-typescript-sdk": true, "gmail-mcp": true, "adalflow": true, "adalflow-runtime": true, "adalflow-common": true, "pulumi-mcp": true, "bentoml": true, "kilo-cli": true, "guaardvark": true}
	for _, o := range s.obs {
		if !cliProducts[o.Product] || o.Version == "" {
			continue
		}
		for _, def := range appDefs {
			if def.Product == o.Product {
				add(def, o.Source, o.Version)
			}
		}
	}
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := found[id]
		a.Paths = dedupe(a.Paths)
		s.rep.Inventory.Apps = append(s.rep.Inventory.Apps, *a)
		title := "AI tool installed: " + a.Name
		if a.Version != "" {
			title += " " + a.Version
		}
		s.add(model.Finding{
			Rule: "app." + a.ID, Check: "apps", Severity: model.Info, Title: title, Path: a.Paths[0],
			Evidence: []string{"kind: " + a.Kind, "found at: " + strings.Join(limit(a.Paths, 4), ", ")},
			Impact:   "Inventory item. AI tools can send company data to third parties, run code, or expose local services. Confirm this tool is approved for company use.",
			Fix:      "If the tool is not approved, uninstall it or move it to an approved, centrally managed configuration. Otherwise record it in your asset/AI-use inventory.",
		})
	}
	s.checkEditorExtensions()
}

func limit(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string{}, in[:n]...), fmt.Sprintf("(+%d more)", len(in)-n))
}

func isExecFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

var execVer = regexp.MustCompile(`version (?:is )?v?(\d+\.\d+\.\d+)`)

func execVersion(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	if m := execVer.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// ---- VS Code family extensions --------------------------------------------

type aiExt struct{ Name, Note string }

// Lower-case extension IDs. Match is on the folder name "<id>-<version>".
var aiExtensions = map[string]aiExt{
	"github.copilot":                         {"GitHub Copilot", ""},
	"github.copilot-chat":                    {"GitHub Copilot Chat", ""},
	"continue.continue":                      {"Continue", "can read the workspace and run MCP tools"},
	"saoudrizwan.claude-dev":                 {"Cline", "autonomous agent: can run commands and edit files"},
	"rooveterinaryinc.roo-cline":             {"Roo Code", "autonomous agent: can run commands and edit files"},
	"kilocode.kilo-code":                     {"Kilo Code", "autonomous agent"},
	"codeium.codeium":                        {"Codeium", ""},
	"codeium.windsurfpyright":                {"Windsurf helper", ""},
	"tabnine.tabnine-vscode":                 {"Tabnine", ""},
	"amazonwebservices.amazon-q-vscode":      {"Amazon Q", ""},
	"anthropic.claude-code":                  {"Claude Code", "agent"},
	"openai.chatgpt":                         {"OpenAI Codex/ChatGPT", "agent"},
	"sourcegraph.cody-ai":                    {"Sourcegraph Cody", ""},
	"supermaven.supermaven":                  {"Supermaven", ""},
	"google.geminicodeassist":                {"Gemini Code Assist", ""},
	"google.cloudcode":                       {"Cloud Code (Gemini)", ""},
	"blackboxapp.blackbox":                   {"Blackbox AI", ""},
	"qodo.qodo-gen":                          {"Qodo Gen", ""},
	"codium.codium":                          {"Codium/Qodo", ""},
	"aminer.codegeex":                        {"CodeGeeX", ""},
	"rjmacarthy.twinny":                      {"Twinny (local LLM)", ""},
	"ex3ndr.llama-coder":                     {"Llama Coder", ""},
	"10nates.ollama-autocoder":               {"Ollama Autocoder", ""},
	"genieai.chatgpt-vscode":                 {"Genie AI (ChatGPT)", "sends code to OpenAI with your key"},
	"bito.bito":                              {"Bito", ""},
	"ms-windows-ai-studio.windows-ai-studio": {"AI Toolkit", ""},
	"visualstudioexptteam.vscodeintellicode": {"IntelliCode", ""},
}

var extDirRe = regexp.MustCompile(`^(.+?)-(\d+\.\d+\.\d+[^/]*)$`)

func (s *Scanner) checkEditorExtensions() {
	editors := []struct{ Name, Rel string }{
		{"VS Code", ".vscode/extensions"}, {"VS Code Insiders", ".vscode-insiders/extensions"},
		{"VS Code Server", ".vscode-server/extensions"}, {"VSCodium", ".vscode-oss/extensions"},
		{"Cursor", ".cursor/extensions"}, {"Windsurf", ".windsurf/extensions"},
		{"Windsurf (Codeium)", ".codeium/windsurf/extensions"}, {"Antigravity", ".antigravity/extensions"},
	}
	for _, ed := range editors {
		dir := s.home(ed.Rel)
		ents, err := os.ReadDir(dir)
		if !s.readable(err) {
			continue
		}
		var hits, evid []string
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			m := extDirRe.FindStringSubmatch(strings.ToLower(e.Name()))
			if m == nil {
				continue
			}
			id := m[1]
			if x, ok := aiExtensions[id]; ok {
				ver := strings.SplitN(m[2], "-", 2)[0]
				hits = append(hits, fmt.Sprintf("%s %s", x.Name, ver))
				line := fmt.Sprintf("%s (%s) v%s", x.Name, id, ver)
				if x.Note != "" {
					line += " - " + x.Note
				}
				evid = append(evid, line)
			}
		}
		if len(hits) == 0 {
			continue
		}
		sort.Strings(evid)
		s.rep.Inventory.Editors = append(s.rep.Inventory.Editors, ed.Name+": "+strings.Join(hits, ", "))
		s.add(model.Finding{
			Rule: "editor-ext", Check: "apps", Severity: model.Info,
			Title: fmt.Sprintf("%d AI extension(s) in %s", len(hits), ed.Name), Path: s.display(dir), Evidence: evid,
			Impact: "AI coding extensions send code and context to model providers and may run commands or MCP tools with your privileges.",
			Fix:    "Review each extension against your approved-tools list; remove unapproved ones and disable auto-run/auto-approve for agent extensions.",
		})
	}
}
