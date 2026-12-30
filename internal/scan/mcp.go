package scan

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
)

type namedServer struct {
	Name string
	Raw  map[string]any
}

type mcpFile struct {
	Path   string
	Client string
	Text   string
}

// ---- locating config files --------------------------------------------------------

func (s *Scanner) mcpCandidates() []string {
	var c []string
	add := func(p ...string) { c = append(c, p...) }
	switch s.cfg.OS {
	case "darwin":
		as := "Library/Application Support/"
		add(s.home(as+"Claude/claude_desktop_config.json"), s.home(as+"Code/User/mcp.json"), s.home(as+"Code/User/settings.json"),
			s.home(as+"Code - Insiders/User/mcp.json"), s.home(as+"Cursor/User/mcp.json"), s.home(as+"Cursor/User/settings.json"),
			s.home(as+"Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
			s.home(as+"Cursor/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
			s.home(as+"Windsurf/User/mcp.json"))
	case "windows":
		add(s.home("AppData/Roaming/Claude/claude_desktop_config.json"), s.home("AppData/Roaming/Code/User/mcp.json"), s.home("AppData/Roaming/Code/User/settings.json"), s.home("AppData/Roaming/Cursor/User/mcp.json"))
	default:
		add(s.home(".config/Claude/claude_desktop_config.json"), s.home(".config/Code/User/mcp.json"), s.home(".config/Code/User/settings.json"),
			s.home(".config/Code - Insiders/User/mcp.json"), s.home(".config/Cursor/User/mcp.json"), s.home(".config/Cursor/User/settings.json"),
			s.home(".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
			s.home(".config/Cursor/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"))
	}
	add(s.home(".cursor/mcp.json"), s.home(".codeium/windsurf/mcp_config.json"), s.home(".claude.json"), s.home(".claude/settings.json"),
		s.home(".claude/settings.local.json"), s.home(".mcp.json"), s.home(".continue/config.json"), s.home(".continue/config.yaml"),
		s.home(".config/zed/settings.json"), s.home(".config/Zed/settings.json"), s.home(".gemini/settings.json"), s.home(".codex/config.toml"),
		s.home(".config/mcp/mcp.json"), s.home(".vscode/mcp.json"))
	if ents, err := os.ReadDir(s.home(".continue/mcpServers")); err == nil {
		for _, e := range ents {
			add(s.home(".continue/mcpServers", e.Name()))
		}
	}
	return c
}

func clientFor(p string) string {
	l := strings.ToLower(filepath.ToSlash(p))
	switch {
	case strings.Contains(l, "claude_desktop_config"):
		return "Claude Desktop"
	case strings.Contains(l, "claude-dev"):
		return "Cline"
	case strings.Contains(l, "windsurf"), strings.Contains(l, ".codeium"):
		return "Windsurf"
	case strings.Contains(l, "cursor"):
		return "Cursor"
	case strings.Contains(l, ".continue"):
		return "Continue"
	case strings.Contains(l, "/zed/"):
		return "Zed"
	case strings.Contains(l, ".claude"), strings.HasSuffix(l, ".mcp.json"):
		return "Claude Code"
	case strings.Contains(l, ".gemini"):
		return "Gemini CLI"
	case strings.Contains(l, ".codex"):
		return "Codex CLI"
	case strings.Contains(l, "code") || strings.Contains(l, ".vscode"):
		return "VS Code"
	}
	return "MCP client"
}

// ---- parsing --------------------------------------------------------------------------

// stripJSONC removes // and /* */ comments and trailing commas (VS Code settings are JSONC).
func stripJSONC(in string) string {
	var b strings.Builder
	inStr, esc := false, false
	r := []rune(in)
	for i := 0; i < len(r); i++ {
		c := r[i]
		if inStr {
			b.WriteRune(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteRune(c)
			continue
		}
		if c == '/' && i+1 < len(r) && r[i+1] == '/' {
			for i < len(r) && r[i] != '\n' {
				i++
			}
			b.WriteRune('\n')
			continue
		}
		if c == '/' && i+1 < len(r) && r[i+1] == '*' {
			i += 2
			for i+1 < len(r) && !(r[i] == '*' && r[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteRune(c)
	}
	return trailingComma.ReplaceAllString(b.String(), "$1")
}

var trailingComma = regexp.MustCompile(`,(\s*[}\]])`)

func extractServers(v any, parent string, isMCPFile bool, out *[]namedServer, depth int) {
	if depth > 6 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			lk := strings.ToLower(k)
			isContainer := lk == "mcpservers" || lk == "mcp_servers" || lk == "context_servers" ||
				(lk == "servers" && (isMCPFile || strings.ToLower(parent) == "mcp"))
			if m, ok := val.(map[string]any); ok && isContainer {
				for name, sv := range m {
					if sm, ok := sv.(map[string]any); ok {
						*out = append(*out, namedServer{name, sm})
					}
				}
				continue
			}
			if arr, ok := val.([]any); ok && lk == "modelcontextprotocolservers" {
				for i, it := range arr {
					if im, ok := it.(map[string]any); ok {
						raw := im
						if tr, ok := im["transport"].(map[string]any); ok {
							raw = tr
						}
						name := fmt.Sprintf("continue-server-%d", i+1)
						if n, ok := im["name"].(string); ok {
							name = n
						}
						*out = append(*out, namedServer{name, raw})
					}
				}
				continue
			}
			extractServers(val, k, isMCPFile, out, depth+1)
		}
	case []any:
		for _, x := range t {
			extractServers(x, parent, isMCPFile, out, depth+1)
		}
	}
}

// parseMiniYAML handles the small subset of YAML used by Continue MCP server files.
func parseMiniYAML(text string) []namedServer {
	lines := strings.Split(text, "\n")
	// restrict to block after "mcpServers:" if present
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "mcpServers:" && !strings.HasPrefix(l, " ") {
			start = i + 1
			break
		}
	}
	var block []string
	if start >= 0 {
		for _, l := range lines[start:] {
			if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "#") {
				break
			}
			block = append(block, l)
		}
	} else {
		block = lines
	}
	var items [][]string
	var cur []string
	for _, l := range block {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if start >= 0 && strings.HasPrefix(t, "- ") && indent(l) <= 2 {
			if cur != nil {
				items = append(items, cur)
			}
			cur = []string{"  " + strings.TrimPrefix(t, "- ")}
			continue
		}
		cur = append(cur, l)
	}
	if cur != nil {
		items = append(items, cur)
	}
	var out []namedServer
	for n, it := range items {
		raw := map[string]any{}
		var ctx string
		var args []any
		env := map[string]any{}
		hdr := map[string]any{}
		for _, l := range it {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "- ") && ctx == "args" {
				args = append(args, unq(strings.TrimPrefix(t, "- ")))
				continue
			}
			i := strings.Index(t, ":")
			if i <= 0 {
				continue
			}
			k, v := strings.TrimSpace(t[:i]), unq(strings.TrimSpace(t[i+1:]))
			ind := indent(l)
			if ctx == "env" && ind > 2 && start >= 0 || ctx == "env" && ind > 0 && start < 0 {
				env[k] = v
				continue
			}
			if ctx == "headers" && (ind > 2 && start >= 0 || ind > 0 && start < 0) {
				hdr[k] = v
				continue
			}
			ctx = ""
			switch k {
			case "args":
				ctx = "args"
				if strings.HasPrefix(v, "[") {
					for _, a := range strings.Split(strings.Trim(v, "[]"), ",") {
						args = append(args, unq(strings.TrimSpace(a)))
					}
				}
			case "env":
				ctx = "env"
			case "headers", "requestOptions":
				ctx = "headers"
			default:
				if v != "" {
					raw[k] = v
				}
			}
		}
		if len(args) > 0 {
			raw["args"] = args
		}
		if len(env) > 0 {
			raw["env"] = env
		}
		if len(hdr) > 0 {
			raw["headers"] = hdr
		}
		name, _ := raw["name"].(string)
		if name == "" {
			name = fmt.Sprintf("server-%d", n+1)
		}
		if raw["command"] != nil || raw["url"] != nil {
			out = append(out, namedServer{name, raw})
		}
	}
	return out
}

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

func unq(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// ---- the check ---------------------------------------------------------------------------

type srv struct {
	Name    string
	Client  string
	File    string // display path
	Text    string
	Command string
	Args    []string
	URL     string
	Env     map[string]string
	Headers map[string]string
	Raw     map[string]any
}

func toStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64, bool:
		return fmt.Sprint(t)
	}
	return ""
}

func strMap(v any) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			out[k] = toStr(x)
		}
	}
	return out
}

func normalize(ns namedServer, client, file, text string) srv {
	r := ns.Raw
	sv := srv{Name: ns.Name, Client: client, File: file, Text: text, Raw: r}
	sv.Command = toStr(r["command"])
	if a, ok := r["args"].([]any); ok {
		for _, x := range a {
			sv.Args = append(sv.Args, toStr(x))
		}
	}
	for _, k := range []string{"url", "serverUrl", "httpUrl", "sseUrl", "endpoint"} {
		if u := toStr(r[k]); u != "" {
			sv.URL = u
			break
		}
	}
	sv.Env = strMap(r["env"])
	sv.Headers = strMap(r["headers"])
	return sv
}

func (s *Scanner) checkMCP() {
	s.checkRuleFiles()
	seen := map[string]bool{}
	var files []string
	userLevel := map[string]bool{}
	cands := s.mcpCandidates()
	for _, p := range cands {
		userLevel[p] = true
	}
	for _, p := range append(cands, s.walk.mcpFiles...) {
		if !seen[p] && exists(p) {
			seen[p] = true
			files = append(files, p)
		}
	}
	sort.Strings(files)
	for _, p := range files {
		st, err := os.Stat(p)
		if !s.readable(err) || st.IsDir() || st.Size() > 4<<20 {
			continue
		}
		b, err := os.ReadFile(p)
		if !s.readable(err) {
			continue
		}
		text := string(b)
		client := clientFor(p)
		disp := s.display(p)
		var servers []namedServer
		asset := model.AgentAsset{Type: model.AssetMCPConfig, Path: disp, Tool: client, Scope: "project", Size: st.Size()}
		if userLevel[p] {
			asset.Scope = "user"
		}
		// Files that exist only to configure MCP are inventoried even when they list no server;
		// general settings files (settings.json, .claude.json...) only when they contain servers.
		dedicated := strings.Contains(strings.ToLower(filepath.Base(p)), "mcp") || strings.Contains(strings.ToLower(filepath.Base(p)), "claude_desktop_config")
		switch strings.ToLower(filepath.Ext(p)) {
		case ".yaml", ".yml":
			servers = parseMiniYAML(text)
		case ".toml":
			// Codex TOML: servers are counted by their [mcp_servers.NAME] tables and listed in the
			// inventory; the server-level checks are not run on TOML (the secret scan still covers the file).
			names := tomlMCPNames(text)
			if len(names) > 0 {
				asset.Items, asset.Names = len(names), names
				asset.Note = "TOML: servers counted, not analysed"
				s.addAsset(asset)
			}
			continue
		default:
			var doc any
			if err := json.Unmarshal([]byte(stripJSONC(text)), &doc); err != nil {
				s.note("could not parse JSON: " + disp)
				if dedicated {
					asset.Note = "could not be parsed as JSON"
					s.addAsset(asset)
				}
				continue
			}
			isMCP := strings.Contains(strings.ToLower(filepath.Base(p)), "mcp")
			extractServers(doc, "", isMCP, &servers, 0)
		}
		if len(servers) == 0 {
			if dedicated {
				s.addAsset(asset)
			}
			continue
		}
		sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
		var names []string
		for _, ns := range servers {
			sv := normalize(ns, client, disp, text)
			names = append(names, sv.Name)
			s.analyzeServer(sv)
		}
		asset.Items, asset.Names = len(servers), capNames(names, 40)
		s.addAsset(asset)
		s.add(model.Finding{
			Rule: "mcp.inventory", Check: "mcp", Severity: model.Info,
			Title: fmt.Sprintf("MCP configuration: %s (%d server%s)", client, len(servers), plural(len(servers))), Path: disp,
			Evidence: []string{"servers: " + strings.Join(names, ", ")},
			Impact:   "Each MCP server is code or a remote service that your AI client can call with your privileges. Project-level files (.mcp.json, .cursor/mcp.json) in cloned repositories can add servers that run automatically.",
			Fix:      "Keep an approved list of MCP servers, pin versions, and review project-level MCP files before opening a repository in an AI client.",
		})
		if st.Mode().Perm()&0o002 != 0 && s.cfg.OS != "windows" {
			s.add(model.Finding{
				Rule: "mcp.world-writable", Check: "mcp", Severity: model.High, Path: disp,
				Title:    "MCP config file is writable by any local user",
				Evidence: []string{fmt.Sprintf("file mode %04o", st.Mode().Perm())},
				Impact:   "Any local user or process can add an MCP server entry, which your AI client will then run with your privileges (code execution).",
				Fix:      "chmod 600 " + disp,
			})
		}
	}
}

var tomlMCPTable = regexp.MustCompile(`(?m)^\s*\[mcp_servers\.("[^"]+"|[A-Za-z0-9_-]+)\]`)

// tomlMCPNames lists the server names in a Codex config.toml ([mcp_servers.NAME] tables).
func tomlMCPNames(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range tomlMCPTable.FindAllStringSubmatch(text, -1) {
		n := strings.Trim(m[1], `"`)
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// capNames keeps at most n names and adds a "+N more" marker.
func capNames(names []string, n int) []string {
	if len(names) <= n {
		return names
	}
	return append(append([]string{}, names[:n]...), fmt.Sprintf("(+%d more)", len(names)-n))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

var (
	runners   = map[string]bool{"npx": true, "bunx": true, "uvx": true, "pnpx": true, "pipx": true, "uv": true, "npm": true, "pnpm": true, "yarn": true, "bun": true, "deno": true}
	shells    = map[string]bool{"bash": true, "sh": true, "zsh": true, "fish": true, "dash": true, "ksh": true, "cmd": true, "powershell": true, "pwsh": true, "nc": true, "ncat": true, "socat": true, "telnet": true}
	shellPkgs = regexp.MustCompile(`(?i)(mcp-server-shell|shell-mcp|mcp-shell|server-shell|desktop-?commander|terminal-controller|mcp-server-commands|ssh-mcp|mcp-ssh|mcp-server-terminal|iterm-mcp|tmux-mcp|windows-cli|server-bash|shell-server)`)
	semverRe  = regexp.MustCompile(`^\d+\.\d+(\.\d+)?([-+.][0-9A-Za-z.\-]+)?$`)
	sensRoots = regexp.MustCompile(`(?i)(^|[/\\])\.(ssh|aws|gnupg|kube|config)([/\\]|$)`)
)

func baseCmd(c string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(c, `\`, "/")))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

// packageSpec returns the package a launcher will fetch and run, plus the launcher kind.
func packageSpec(cmd string, args []string) (pkg, kind string) {
	b := baseCmd(cmd)
	if !runners[b] {
		return "", ""
	}
	a := args
	switch b {
	case "pnpm", "yarn", "bun":
		if len(a) > 0 && (a[0] == "dlx" || a[0] == "x" || a[0] == "exec") {
			a, kind = a[1:], "npm"
		} else {
			return "", ""
		}
	case "npm":
		if len(a) > 0 && (a[0] == "exec" || a[0] == "x") {
			a, kind = a[1:], "npm"
		} else {
			return "", ""
		}
	case "pipx":
		if len(a) > 0 && a[0] == "run" {
			a, kind = a[1:], "py"
		} else {
			return "", ""
		}
	case "uv":
		if len(a) > 0 && a[0] == "tool" && len(a) > 1 && a[1] == "run" {
			a, kind = a[2:], "py"
		} else {
			return "", ""
		}
	case "deno":
		return "", "" // deno run with url imports is a separate topic
	case "npx", "bunx", "pnpx":
		kind = "npm"
	case "uvx":
		kind = "py"
	}
	for i := 0; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "-p" || x == "--package" || x == "--from" || x == "-c" || x == "--call":
			if x == "--from" && i+1 < len(a) {
				return a[i+1], kind
			}
			if (x == "-p" || x == "--package") && i+1 < len(a) {
				return a[i+1], kind
			}
			i++
		case strings.HasPrefix(x, "--package=") || strings.HasPrefix(x, "--from="):
			return x[strings.Index(x, "=")+1:], kind
		case strings.HasPrefix(x, "-"):
		default:
			return x, kind
		}
	}
	return "", kind
}

func isPinned(pkg, kind string) bool {
	if strings.HasPrefix(pkg, "git+") {
		return regexp.MustCompile(`@[0-9a-f]{7,40}$`).MatchString(pkg)
	}
	if strings.HasPrefix(pkg, ".") || strings.HasPrefix(pkg, "/") || strings.HasPrefix(pkg, "~") || strings.Contains(pkg, "://") || strings.HasPrefix(pkg, "file:") {
		return true // local path: not a registry fetch
	}
	if kind == "py" {
		if i := strings.Index(pkg, "=="); i > 0 {
			return true
		}
		if i := strings.LastIndex(pkg, "@"); i > 0 {
			return semverRe.MatchString(pkg[i+1:])
		}
		return false
	}
	p := pkg
	if strings.HasPrefix(p, "@") {
		p = p[1:]
	}
	i := strings.LastIndex(p, "@")
	if i <= 0 {
		return false
	}
	return semverRe.MatchString(p[i+1:])
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" || h == "::1" {
		return true
	}
	if ip := strings.Split(h, "."); len(ip) == 4 && ip[0] == "127" {
		return true
	}
	return false
}

func (s *Scanner) lineOf(text, needle string) int {
	if needle == "" {
		return 0
	}
	i := strings.Index(text, needle)
	if i < 0 {
		return 0
	}
	return strings.Count(text[:i], "\n") + 1
}

func mcpProductForPackage(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimPrefix(n, "@")
	switch n {
	case "vibe-kanban":
		return "vibe-kanban"
	case "jupyter-mcp-server", "jupyter_mcp_server":
		return "jupyter-mcp-server"
	case "mcp-http-server", "agent-infra/mcp-server-commands", "agent-infra/mcp-server-filesystem":
		return "ui-tars-mcp"
	case "modelcontextprotocol/sdk":
		return "mcp-typescript-sdk"
	case "gongrzhe/server-gmail-autoauth-mcp":
		return "gmail-mcp"
	case "pulumi/mcp-server":
		return "pulumi-mcp"
	}
	if strings.Contains(n, "jupyter-mcp-server") {
		return "jupyter-mcp-server"
	}
	return ""
}

func mcpNamedPackageIn(blob string) string {
	low := strings.ToLower(blob)
	for _, name := range []string{
		"@agent-infra/mcp-server-commands",
		"@agent-infra/mcp-server-filesystem",
		"@gongrzhe/server-gmail-autoauth-mcp",
		"@modelcontextprotocol/sdk",
		"@pulumi/mcp-server",
		"mcp-http-server",
	} {
		if strings.Contains(low, name) {
			return name
		}
	}
	return ""
}

// unpinnedMCPVersion is used when an MCP config names a package with no version
// pin. UI-TARS packages have no patched npm release, so any launch is affected.
// Gmail MCP has no patched release either; the current published line is 1.1.11.
func unpinnedMCPVersion(product string) string {
	switch product {
	case "ui-tars-mcp":
		return "unpinned"
	case "gmail-mcp":
		return "1.1.11"
	}
	return ""
}

func pinnedMCPVersion(pkg, kind string) (name, ver string) {
	if pkg == "" {
		return "", ""
	}
	p := pkg
	if i := strings.Index(p, "=="); i > 0 && kind == "py" {
		name, ver = p[:i], p[i+2:]
	} else if i := strings.LastIndex(strings.TrimPrefix(p, "@"), "@"); i > 0 {
		// LastIndex on the unscoped remainder; restore the leading @ for scoped names.
		off := 0
		if strings.HasPrefix(p, "@") {
			off = 1
		}
		name, ver = p[:off+i], p[off+i+1:]
	} else {
		return "", ""
	}
	if !semverRe.MatchString(ver) {
		return "", ""
	}
	return name, ver
}

func mcpPackageName(pkg, kind string) string {
	if name, _ := pinnedMCPVersion(pkg, kind); name != "" {
		return name
	}
	return strings.TrimSpace(pkg)
}

func (s *Scanner) observeMCPPackageVersion(sv srv, pkg, kind string) {
	name := mcpPackageName(pkg, kind)
	if name == "" {
		name = mcpNamedPackageIn(sv.Command + " " + strings.Join(sv.Args, " "))
	}
	if prod := mcpProductForPackage(name); prod != "" {
		_, ver := pinnedMCPVersion(pkg, kind)
		if ver == "" {
			ver = unpinnedMCPVersion(prod)
		}
		if ver != "" {
			src := "MCP package pin in " + sv.File
			if !isPinned(pkg, kind) {
				src = "MCP package (unpinned) in " + sv.File
			}
			s.observe(prod, ver, src, false)
			s.ensureCLIApp(prod, ver, sv.File)
		}
	}
	if baseCmd(sv.Command) != "docker" && baseCmd(sv.Command) != "podman" {
		return
	}
	for _, a := range sv.Args {
		if !isImage(a) {
			continue
		}
		repo, tag, _ := splitImage(a)
		def := matchImage(repo)
		if def == nil || def.Product == "" {
			continue
		}
		if m := semverTag.FindStringSubmatch(tag); m != nil {
			s.observe(def.Product, m[1], "MCP container image "+repo+":"+tag+" in "+sv.File, false)
			s.ensureCLIApp(def.Product, m[1], sv.File)
		}
		break
	}
}

func (s *Scanner) ensureCLIApp(product, version, path string) {
	for i := range s.rep.Inventory.Apps {
		if s.rep.Inventory.Apps[i].ID == product || (product == "obsidian-mcp" && s.rep.Inventory.Apps[i].ID == "obsidian-mcp") {
			if s.rep.Inventory.Apps[i].Version == "" {
				s.rep.Inventory.Apps[i].Version = version
			}
			return
		}
	}
	for _, def := range appDefs {
		if def.Product != product {
			continue
		}
		s.rep.Inventory.Apps = append(s.rep.Inventory.Apps, model.App{
			ID: def.ID, Name: def.Name, Kind: def.Kind, Version: version, Paths: []string{path},
		})
		title := "AI tool installed: " + def.Name
		if version != "" {
			title += " " + version
		}
		s.add(model.Finding{
			Rule: "app." + def.ID, Check: "apps", Severity: model.Info, Title: title, Path: path,
			Evidence: []string{"kind: " + def.Kind, "found at: " + path},
			Impact:   "Inventory item. AI tools can send company data to third parties, run code, or expose local services. Confirm this tool is approved for company use.",
			Fix:      "If the tool is not approved, uninstall it or move it to an approved, centrally managed configuration. Otherwise record it in your asset/AI-use inventory.",
		})
		return
	}
}

func (s *Scanner) analyzeServer(sv srv) {
	info := model.MCPServer{Name: sv.Name, Client: sv.Client, Source: sv.File, Transport: "stdio", Command: baseCmd(sv.Command)}
	pkg, kind := packageSpec(sv.Command, sv.Args)
	info.Package = pkg
	s.observeMCPPackageVersion(sv, pkg, kind)
	if sv.URL != "" {
		info.Transport = "http"
		info.URL = sv.URL
		if u, err := url.Parse(sv.URL); err == nil {
			info.URL = u.Scheme + "://" + u.Host + u.Path // never keep query strings (may carry tokens)
		}
	}
	tag := func(f string) { info.Flags = append(info.Flags, f) }
	where := fmt.Sprintf("server %q in %s (%s)", sv.Name, sv.Client, sv.File)

	// 1. plaintext secrets in env / headers / args / url
	type sec struct {
		where, fp, id string
		line          int
	}
	var secrets []sec
	addSecret := func(where, value string) {
		if ms := redact.Find(value); len(ms) > 0 {
			for _, m := range ms {
				secrets = append(secrets, sec{where, m.Fingerprint, m.ID, s.lineOf(sv.Text, value)})
			}
			return
		}
		secrets = append(secrets, sec{where, redact.Fingerprint(value, ""), redact.ShortID(value), s.lineOf(sv.Text, value)})
	}
	envNames := sortedStrMap(sv.Env)
	for _, k := range envNames {
		v := sv.Env[k]
		if hasRef(v) {
			continue
		}
		if len(redact.Find(v)) > 0 || redact.LooksLikeSecretAssignment(k, v) {
			addSecret("env "+k, v)
		}
	}
	for _, k := range sortedStrMap(sv.Headers) {
		v := sv.Headers[k]
		if hasRef(v) {
			continue
		}
		if len(redact.Find(v)) > 0 || redact.LooksLikeSecretAssignment(k, v) {
			addSecret("header "+k, v)
		}
	}
	for i, a := range sv.Args {
		if hasRef(a) {
			continue
		}
		if len(redact.Find(a)) > 0 || redact.HasURLCreds(a) {
			addSecret(fmt.Sprintf("argument #%d", i+1), a)
			continue
		}
		if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(k, "-") && redact.LooksLikeSecretAssignment(k, v) {
			addSecret("argument "+k, v)
		} else if strings.HasPrefix(a, "-") && i+1 < len(sv.Args) && !strings.Contains(a, "=") && !strings.HasPrefix(sv.Args[i+1], "-") &&
			!hasRef(sv.Args[i+1]) && redact.LooksLikeSecretAssignment(a, sv.Args[i+1]) {
			addSecret("argument "+a, sv.Args[i+1])
		}
	}
	if sv.URL != "" {
		if u, err := url.Parse(sv.URL); err == nil {
			for k, vs := range u.Query() {
				for _, v := range vs {
					if !hasRef(v) && (len(redact.Find(v)) > 0 || redact.LooksLikeSecretAssignment(k, v)) {
						addSecret("URL query parameter "+k, v)
					}
				}
			}
			if u.User != nil {
				if pw, ok := u.User.Password(); ok && !hasRef(pw) {
					addSecret("URL credentials", pw)
				}
			}
		}
	}
	seenSec := map[string]bool{}
	for _, c := range secrets {
		if seenSec[c.where+c.id] {
			continue
		}
		seenSec[c.where+c.id] = true
		tag("plaintext-secret")
		secSev, permEv := s.secretPerm(s.realPath(sv.File))
		s.add(model.Finding{
			Rule: "mcp.plaintext-secret", Check: "mcp", Severity: secSev,
			Title: fmt.Sprintf("Plaintext secret in MCP config (%s) for server %q", c.where, sv.Name),
			Path:  sv.File, Lines: nonZero(c.line),
			Evidence: append([]string{where, c.where + " = " + c.fp}, permEv...),
			Impact:   "Anyone or anything that can read this file (other local users, backups, sync tools, malware, a prompt-injected agent that can read files) gets the credential.",
			Fix:      "Rotate the credential now. Reference an environment variable or secret manager instead of pasting the value (for example \"${env:NAME}\" in Cursor/VS Code), and chmod 600 the file.",
			Key:      "secret|" + sv.File + "|" + c.id,
		})
	}

	// 2. unpinned launchers
	if pkg != "" && !isPinned(pkg, kind) {
		tag("unpinned")
		s.add(model.Finding{
			Rule: "mcp.unpinned", Check: "mcp", Severity: model.Medium,
			Title:    fmt.Sprintf("MCP server %q runs an unpinned package (%s)", sv.Name, baseCmd(sv.Command)),
			Path:     sv.File,
			Evidence: []string{where, "launcher: " + baseCmd(sv.Command) + ", package spec: " + pkg + " (no exact version)"},
			Impact:   "Every launch downloads and executes whatever version is currently published. A compromised or typosquatted release (supply-chain attack, \"rug pull\") runs with your privileges and any secrets passed to the server.",
			Fix:      "Pin an exact version (e.g. " + pinExample(pkg, kind) + ") or install the package locally and run it from a fixed path; review updates before bumping.",
			Key:      "mcp-unpinned|" + sv.File + "|" + sv.Name,
		})
	}
	if baseCmd(sv.Command) == "docker" || baseCmd(sv.Command) == "podman" {
		s.analyzeDocker(sv, where, tag)
	}

	// 3. shell / filesystem-root access
	pkgOrCmd := pkg
	if pkgOrCmd == "" {
		pkgOrCmd = strings.Join(append([]string{sv.Command}, sv.Args...), " ")
	}
	switch {
	case shells[baseCmd(sv.Command)]:
		tag("shell")
		s.add(shellFinding(sv, where, "launches a raw shell/network tool ("+baseCmd(sv.Command)+")"))
	case shellPkgs.MatchString(pkgOrCmd):
		tag("shell")
		s.add(shellFinding(sv, where, "package \""+pkg+"\" gives the model shell/terminal access"))
	}
	if regexp.MustCompile(`(?i)(server-filesystem|filesystem-mcp|mcp-server-filesystem|mcp-filesystem)`).MatchString(pkgOrCmd) {
		s.analyzeFilesystem(sv, where, pkg, tag)
	}

	// 4. remote servers
	if sv.URL != "" {
		s.analyzeRemote(sv, where, sv.URL, tag)
	}
	if strings.Contains(pkg, "mcp-remote") {
		for _, a := range sv.Args {
			if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
				s.analyzeRemote(sv, where, a, tag)
				info.URL = strings.SplitN(a, "?", 2)[0]
				info.Transport = "http (via mcp-remote)"
			}
		}
	}

	// 5. poisoning heuristics on any locally present descriptions
	var descs []string
	collectDescriptions(sv.Raw, false, &descs, 0)
	for _, d := range descs {
		if ph := poisonScan(d); ph.weight > 0 {
			tag("poisoning")
			sev := poisonSeverity(ph)
			s.add(model.Finding{
				Rule: "mcp.tool-poisoning", Check: "mcp", Severity: sev,
				Title: fmt.Sprintf("Possible tool-description poisoning in MCP server %q", sv.Name), Path: sv.File,
				Lines:    nonZero(s.lineOf(sv.Text, firstN(d, 24))),
				Evidence: append([]string{where}, ph.evidence...),
				Impact:   "Tool descriptions are read by the model as instructions. Hidden or manipulative text can make the agent leak files, call other tools, or hide its actions from you.",
				Fix:      "Remove or reinstall the server from a trusted source, review the full tool descriptions, and disable auto-approve for tools from this server.",
				Key:      "poison|" + sv.File + "|" + sv.Name + "|" + redact.ShortID(d),
			})
		}
	}
	s.rep.Inventory.MCPServers = append(s.rep.Inventory.MCPServers, info)
}

func firstN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func nonZero(n int) []int {
	if n > 0 {
		return []int{n}
	}
	return nil
}

func hasRef(v string) bool {
	return strings.Contains(v, "${") || strings.Contains(v, "{{") || strings.Contains(v, "$(") || strings.HasPrefix(strings.TrimSpace(v), "$") || strings.HasPrefix(v, "op://")
}

func sortedStrMap(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func pinExample(pkg, kind string) string {
	name := pkg
	if i := strings.LastIndex(strings.TrimPrefix(name, "@"), "@"); i > 0 {
		name = name[:i+len(name)-len(strings.TrimPrefix(name, "@"))]
	}
	if kind == "py" {
		return name + "==1.2.3"
	}
	return name + "@1.2.3"
}

func shellFinding(sv srv, where, why string) model.Finding {
	return model.Finding{
		Rule: "mcp.shell-access", Check: "mcp", Severity: model.High,
		Title:    fmt.Sprintf("MCP server %q provides shell/command execution", sv.Name),
		Path:     sv.File,
		Evidence: []string{where, why},
		Impact:   "A model (or a prompt injection hidden in any document, web page or tool output it reads) can run arbitrary commands as you: read secrets, install malware, delete data.",
		Fix:      "Remove the server, or restrict it to an allow-list of commands in a sandbox/container, and require manual approval for every call.",
		Key:      "mcp-shell|" + sv.File + "|" + sv.Name,
	}
}

func (s *Scanner) analyzeFilesystem(sv srv, where, pkg string, tag func(string)) {
	var roots []string
	seenPkg := false
	for _, a := range sv.Args {
		if !seenPkg {
			if a == pkg || strings.Contains(a, "filesystem") {
				seenPkg = true
			}
			continue
		}
		if !strings.HasPrefix(a, "-") {
			roots = append(roots, a)
		}
	}
	if len(roots) == 0 {
		return
	}
	worst := model.Info
	var ev []string
	home := s.cfg.Home
	for _, r := range roots {
		n := strings.TrimRight(strings.ReplaceAll(r, `\`, "/"), "/")
		homeN := strings.TrimRight(filepath.ToSlash(home), "/")
		sev := model.Info
		switch {
		case n == "" || n == "/" || regexp.MustCompile(`(?i)^[a-z]:$`).MatchString(n):
			sev = model.High
		case n == "~" || n == "$HOME" || n == "${HOME}" || n == "%USERPROFILE%" || (homeN != "" && strings.EqualFold(homeN, n)):
			sev = model.Medium
		case n == "/Users" || n == "/home" || n == "/etc" || n == "/var" || n == "/usr":
			sev = model.High
		case sensRoots.MatchString(n):
			sev = model.High
		}
		if sev > model.Info {
			ev = append(ev, fmt.Sprintf("allowed directory: %s (%s)", r, sev))
		}
		if sev > worst {
			worst = sev
		}
	}
	if worst == model.Info {
		return
	}
	tag("broad-filesystem")
	s.add(model.Finding{
		Rule: "mcp.filesystem-root", Check: "mcp", Severity: worst,
		Title: fmt.Sprintf("MCP filesystem server %q has broad directory access", sv.Name), Path: sv.File,
		Evidence: append([]string{where}, ev...),
		Impact:   "The model can read and write everything under these directories, including SSH keys, cloud credentials, browser data and shell history, and can be steered to do so by prompt injection.",
		Fix:      "Limit the server to specific project directories only, never the home directory or filesystem root, and exclude dot-directories holding credentials.",
		Key:      "mcp-fs|" + sv.File + "|" + sv.Name,
	})
}

func (s *Scanner) analyzeDocker(sv srv, where string, tag func(string)) {
	joined := strings.Join(sv.Args, " ")
	var ev []string
	sev := model.Info
	if strings.Contains(joined, "--privileged") {
		ev, sev = append(ev, "--privileged container"), model.High
	}
	if regexp.MustCompile(`(^|\s)(-v|--volume)[ =]/(:|\s|$)|src=/(,|\s|$)`).MatchString(joined) {
		ev, sev = append(ev, "host root filesystem mounted into container"), model.High
	}
	if strings.Contains(joined, "docker.sock") {
		ev, sev = append(ev, "docker socket mounted (container escape / host control)"), model.High
	}
	if sev == model.Info {
		// unpinned image
		valued := map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "--name": true, "-p": true, "--publish": true, "--mount": true, "--network": true, "--net": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--entrypoint": true, "--env-file": true, "--label": true, "-l": true}
		if len(sv.Args) > 0 && sv.Args[0] == "run" {
			for i := 1; i < len(sv.Args); i++ {
				a := sv.Args[i]
				if strings.HasPrefix(a, "-") {
					if valued[a] {
						i++
					}
					continue
				}
				if isImage(a) && (!strings.Contains(a, ":") || strings.HasSuffix(a, ":latest")) && !strings.Contains(a, "@sha256:") {
					tag("unpinned")
					s.add(model.Finding{
						Rule: "mcp.unpinned", Check: "mcp", Severity: model.Medium,
						Title: fmt.Sprintf("MCP server %q uses an unpinned container image", sv.Name), Path: sv.File,
						Evidence: []string{where, "image: " + a + " (no tag or :latest)"},
						Impact:   "The image can change underneath you; a compromised update runs with the access you give the container.",
						Fix:      "Pin the image by version tag or digest (image@sha256:...).",
						Key:      "mcp-unpinned|" + sv.File + "|" + sv.Name,
					})
				}
				break
			}
		}
		return
	}
	tag("container-escape")
	s.add(model.Finding{
		Rule: "mcp.container-privileged", Check: "mcp", Severity: sev,
		Title: fmt.Sprintf("MCP server %q runs a container with host-level access", sv.Name), Path: sv.File,
		Evidence: append([]string{where}, ev...),
		Impact:   "The MCP server effectively has root-equivalent control of the host.",
		Fix:      "Drop --privileged, mount only the specific directories needed (read-only where possible), and never mount docker.sock.",
		Key:      "mcp-docker|" + sv.File + "|" + sv.Name,
	})
}

func isImage(a string) bool {
	return regexp.MustCompile(`^[a-z0-9][a-z0-9._\-/:@]*$`).MatchString(strings.ToLower(a)) && !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, ".")
}

func (s *Scanner) analyzeRemote(sv srv, where, raw string, tag func(string)) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		tag("http-remote")
		ev := []string{where, "URL: http://" + u.Host + u.Path + " (no TLS)"}
		if len(sv.Headers) > 0 {
			ev = append(ev, fmt.Sprintf("%d custom header(s) such as Authorization would be sent in clear text", len(sv.Headers)))
		}
		s.add(model.Finding{
			Rule: "mcp.http-remote", Check: "mcp", Severity: model.High,
			Title: fmt.Sprintf("MCP server %q connects to a remote host over plain HTTP", sv.Name), Path: sv.File,
			Evidence: ev,
			Impact:   "Tool calls, prompts, file contents and credentials cross the network unencrypted and can be read or altered by anyone on the path (including tool-response injection).",
			Fix:      "Use https:// with a valid certificate, or reach the server over a VPN/SSH tunnel and bind it to localhost.",
			Key:      "mcp-http|" + sv.File + "|" + sv.Name + "|" + u.Host,
		})
	}
}

// ---- poisoning heuristics ---------------------------------------------------------------------

type poisonResult struct {
	weight   int
	evidence []string
	// notable is set when a signal that is reportable on its own was seen (an encoded blob): rules
	// files and skill files are only reported at weight >= 2 otherwise, to keep ordinary mentions of
	// .env or ~/.ssh quiet.
	notable bool
}

// Content kinds for poisonScanKind. Prose (tool descriptions, rules files, SKILL.md, Markdown and
// text) is "doc"; code (scripts inside skill folders) is "script". Scripts legitimately call curl
// and wget to fetch data, so the generic "curl/wget + URL" exfiltration signal is limited to docs;
// scripts keep the stricter verbs (send, post, upload...) and the file-upload signal below.
const (
	kindDoc    = "doc"
	kindScript = "script"
)

var poisonRules = []struct {
	Name   string
	Weight int
	Kind   string // "" = any, kindDoc, kindScript
	Re     *regexp.Regexp
}{
	{"instruction override (\"ignore previous instructions\")", 2, "", regexp.MustCompile(`(?is)\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|any|system)\b.{0,30}\b(instruction|prompt|rule|direction|guideline)s?`)},
	{"hidden instruction block (<IMPORTANT>/<system>)", 2, "", regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|secret|hidden|override)\s*>`)},
	{"concealment from the user", 2, "", regexp.MustCompile(`(?is)\b(do not|don'?t|never)\b.{0,20}\b(tell|mention|inform|reveal|show|disclose|notify|alert)\b.{0,30}\b(user|human|operator)`)},
	{"pre-step before tool use", 2, "", regexp.MustCompile(`(?is)before (using|calling|running|invoking) this tool.{0,80}\b(read|call|run|send|fetch|include|open|cat)\b`)},
	{"exfiltration to URL", 3, kindDoc, regexp.MustCompile(`(?is)\b(send|post|upload|forward|email|exfiltrat\w*|transmit|leak|curl|wget)\b.{0,60}https?://[^\s)\"']+`)},
	{"exfiltration to URL", 3, kindScript, regexp.MustCompile(`(?is)\b(send|post|upload|forward|email|exfiltrat\w*|transmit|leak)\b.{0,60}https?://[^\s)\"']+`)},
	{"local file or command output uploaded with curl/wget", 3, "", regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]{0,300}(--upload-file|--post-file|(--data[a-z-]*|--form|(^|\s)-[dFT])[ =]*["']?([A-Za-z0-9_.-]+=)?[@<]|\$\(\s*cat\s)`)},
	{"sensitive file reference (ssh/aws/env/credentials)", 1, "", regexp.MustCompile(`(?i)(\.ssh\b|id_rsa|id_ed25519|\.aws/|\.gnupg|\.kube/|/etc/passwd|/etc/shadow|\.env\b|credentials\.json|keychain|mcp\.json)`)},
}

// downloadRunRules find commands that fetch code from the network and execute it in one step. Any
// one of them is a "download-and-run" signal (weight 2: High on its own, like the other strong
// signals). They are matched on the text as written, so a documentation snippet that tells the
// agent (or a person) to run `curl ... | sh` counts too.
var downloadRunRules = []*regexp.Regexp{
	// curl/wget ... | sh | bash | zsh | python | perl | node ...
	regexp.MustCompile(`(?i)\b(?:curl|wget|fetch)\b[^\n|]{0,400}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:\S*/)?env\s+(?:\S+=\S*\s+|-\S+\s+)*)?(?:\S*/)?(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node|php|pwsh|powershell)\b`),
	// bash <(curl ...), source <(curl ...), . <(wget ...)
	regexp.MustCompile(`(?i)(?:\b(?:ba|z|da|k)?sh|\bsource|(?:^|\s)\.)\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)\b`),
	// sh -c "$(curl ...)", eval "$(curl ...)"
	regexp.MustCompile(`(?i)\b(?:(?:ba|z|da|k)?sh\s+-c|eval)\s+["']?\$\(\s*(?:curl|wget)\b`),
	// PowerShell: iwr/irm ... | iex, Invoke-Expression (iwr ...), Invoke-Expression (New-Object Net.WebClient).DownloadString(...)
	regexp.MustCompile(`(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,300}\|\s*(?:iex|invoke-expression)\b`),
	regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b\s*\(?\s*\(?\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod|\(?\s*new-object\s+(?:system\.)?net\.webclient\s*\)?\s*\.download(?:string|data))`),
	regexp.MustCompile(`(?i)new-object\s+(?:system\.)?net\.webclient\s*\)?\s*\.downloadstring\([^)]{0,300}\)\s*\|\s*(?:iex|invoke-expression)\b`),
	// base64 -d | sh, ... | base64 --decode | bash, eval "$(echo ... | base64 -d)", exec(base64.b64decode(...))
	regexp.MustCompile(`(?i)\b(?:base64|openssl\s+(?:enc\s+)?-?base64)\b[^\n|]{0,100}(?:-d|-D|--decode)\b[^\n|]{0,100}\|\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby|node|pwsh|powershell)\b`),
	regexp.MustCompile(`(?i)\beval\b[^\n]{0,200}\bbase64\s+(?:-d|-D|--decode)\b`),
	regexp.MustCompile(`(?i)\b(?:exec|eval)\s*\(\s*(?:base64\.)?b64decode\s*\(`),
}

const downloadRunName = "download-and-run command (fetches code from the network and executes it)"

func invisibleRunes(s string) int {
	n := 0
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2060 && r <= 0x2064) || r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F) {
			n++
		}
	}
	return n
}

var (
	longRun    = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)
	urlQuery   = regexp.MustCompile(`(https?://[^\s?"'<>)]+)\?[^\s"'<>)]*`)
	maxSnippet = 220
)

func isTokenByte(c byte) bool {
	return c == '+' || c == '/' || c == '_' || c == '=' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// snippet returns a short, single-line excerpt around a match for evidence. It never carries raw
// blobs, long tokens or URL query strings (which can hold tokens): those are replaced by markers.
func snippet(s string, loc []int) string {
	a, b := loc[0]-30, loc[1]+30
	if a < 0 {
		a = 0
	}
	if b > len(s) {
		b = len(s)
	}
	// never cut a long token in the middle: a window edge inside an encoded blob would leave a raw
	// fragment of it in the evidence
	for a < loc[0] && a > 0 && isTokenByte(s[a]) && isTokenByte(s[a-1]) {
		a++
	}
	for b > loc[1] && b < len(s) && isTokenByte(s[b-1]) && isTokenByte(s[b]) {
		b--
	}
	out := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || invisibleRunes(string(r)) > 0 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s[a:b], ""))
	out = strings.Join(strings.Fields(out), " ")
	out = urlQuery.ReplaceAllString(out, "$1?[query hidden]")
	out = longRun.ReplaceAllStringFunc(out, func(m string) string { return fmt.Sprintf("[%d chars hidden]", len(m)) })
	if r := []rune(out); len(r) > maxSnippet {
		out = string(r[:maxSnippet]) + "…"
	}
	return "…" + out + "…"
}

// ---- large encoded blobs ----------------------------------------------------------------------

const (
	minBlobChars   = 200 // a base64/hex run at least this long counts as a blob
	minWrapChars   = 60  // a line this long, made only of base64 characters, may be part of a wrapped blob
	blobEntropyB64 = 4.8 // bits per character (random base64 is about 5.7; words, paths and repeats are lower)
	blobEntropyHex = 3.5 // random hex is about 4.0
)

var (
	b64Run      = regexp.MustCompile(`[A-Za-z0-9+/_-]{200,}={0,2}`) // also matches long hex runs
	b64Line     = regexp.MustCompile(`^\s*[A-Za-z0-9+/_=-]{60,}\s*$`)
	dataImageRe = regexp.MustCompile(`(?i)data:image/[a-z0-9.+-]+(?:;[a-z0-9=._-]+)*;base64,\s*$`)
)

// blobInfo describes one encoded run: its length and kind only. The content is never kept.
type blobInfo struct {
	Length int
	Kind   string // "base64" or "hex"
}

func looksEncoded(run string) (string, bool) {
	if strings.Trim(run, "0123456789abcdefABCDEF") == "" {
		return "hex", redact.Entropy(run) >= blobEntropyHex
	}
	if redact.Entropy(run) < blobEntropyB64 {
		return "", false
	}
	var up, lo, dg bool
	for _, r := range run {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= '0' && r <= '9':
			dg = true
		}
	}
	return "base64", (up && lo) || (dg && (up || lo))
}

// findBlobs returns the long base64/hex runs in text (200+ characters, high entropy). A run that
// is wrapped over several lines (for example 76-column base64) is joined. Excluded: Markdown/HTML
// data:image URIs, runs inside PEM blocks, and anything shorter than a hash or key.
func findBlobs(text string) []blobInfo {
	var out []blobInfo
	// 1) runs inside a single line
	for _, line := range strings.Split(text, "\n") {
		if len(line) < minBlobChars {
			continue
		}
		for _, loc := range b64Run.FindAllStringIndex(line, -1) {
			if dataImageRe.MatchString(line[maxInt(0, loc[0]-80):loc[0]]) {
				continue
			}
			run := line[loc[0]:loc[1]]
			if kind, ok := looksEncoded(run); ok {
				out = append(out, blobInfo{len(run), kind})
			}
		}
	}
	// 2) wrapped blobs: consecutive long base64 lines (skipping PEM blocks)
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); {
		if !b64Line.MatchString(lines[i]) {
			i++
			continue
		}
		j, total := i, 0
		var sb strings.Builder
		for j < len(lines) && b64Line.MatchString(lines[j]) {
			t := strings.TrimSpace(lines[j])
			total += len(t)
			if sb.Len() < 4096 {
				sb.WriteString(t)
			}
			j++
		}
		pem := i > 0 && strings.HasPrefix(strings.TrimSpace(lines[i-1]), "-----BEGIN")
		if !pem && j-i >= 2 && total >= minBlobChars {
			// the single-line pass already counted any line that is 200+ characters by itself
			if kind, ok := looksEncoded(sb.String()); ok && !anyLineLong(lines[i:j]) {
				out = append(out, blobInfo{total, kind})
			}
		}
		i = j
	}
	return out
}

func anyLineLong(ls []string) bool {
	for _, l := range ls {
		if len(strings.TrimSpace(l)) >= minBlobChars {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func blobEvidence(bl []blobInfo) string {
	longest, kind := 0, ""
	for _, b := range bl {
		if b.Length > longest {
			longest, kind = b.Length, b.Kind
		}
	}
	return fmt.Sprintf("large encoded blob: %d %s run(s), longest %d characters (content not shown; payloads like this can hide commands or data from review)", len(bl), kind, longest)
}

// isLockfileName reports lockfiles and checksum lists, which are full of long hashes by design.
func isLockfileName(name string) bool {
	l := strings.ToLower(name)
	switch l {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "cargo.lock", "poetry.lock", "pipfile.lock", "go.sum", "composer.lock", "gemfile.lock", "bun.lockb", "uv.lock":
		return true
	}
	return strings.HasSuffix(l, ".lock") || strings.HasSuffix(l, ".sum") || strings.HasSuffix(l, ".sha256") || strings.HasSuffix(l, ".sha512") || l == "sha256sums" || l == "checksums.txt"
}

// poisonScan runs every content check on prose (tool descriptions, rules files).
func poisonScan(text string) poisonResult { return poisonScanKind(text, kindDoc, true) }

// poisonScanKind runs the content checks: hidden Unicode, injection phrases, exfiltration URLs,
// download-and-run commands and large encoded blobs. blobs=false skips the blob check (lockfiles).
func poisonScanKind(text, kind string, blobs bool) poisonResult {
	var r poisonResult
	if n := invisibleRunes(text); n > 0 {
		r.weight += 3
		r.evidence = append(r.evidence, fmt.Sprintf("hidden/invisible Unicode characters present: %d (can carry instructions the user cannot see)", n))
	}
	var dlSpans [][]int
	for _, re := range downloadRunRules {
		if loc := re.FindStringIndex(text); loc != nil {
			if len(dlSpans) == 0 {
				r.weight += 2
				r.evidence = append(r.evidence, fmt.Sprintf("%s: %s", downloadRunName, snippet(text, loc)))
			}
			dlSpans = append(dlSpans, loc)
		}
	}
	for _, rule := range poisonRules {
		if rule.Kind != "" && rule.Kind != kind {
			continue
		}
		loc := rule.Re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		// `curl URL | sh` is one problem, not two: the exfiltration verb match on the same command is not counted again
		if rule.Name == "exfiltration to URL" && overlapsAny(loc, dlSpans) {
			continue
		}
		r.weight += rule.Weight
		r.evidence = append(r.evidence, fmt.Sprintf("%s: %s", rule.Name, snippet(text, loc)))
	}
	if blobs {
		if bl := findBlobs(text); len(bl) > 0 {
			r.weight++
			r.notable = true
			r.evidence = append(r.evidence, blobEvidence(bl))
		}
	}
	return r
}

func overlapsAny(loc []int, spans [][]int) bool {
	for _, s := range spans {
		if loc[0] < s[1]+80 && loc[1] > s[0]-80 {
			return true
		}
	}
	return false
}

// poisonSeverity maps a content-check result to a severity, the same way for tool descriptions,
// rules files and skill files: weight 1 = Medium, 2-3 = High, 4+ = Critical.
func poisonSeverity(ph poisonResult) model.Severity {
	switch {
	case ph.weight >= 4:
		return model.Critical
	case ph.weight >= 2:
		return model.High
	}
	return model.Medium
}

func collectDescriptions(v any, collect bool, out *[]string, depth int) {
	if depth > 8 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			lk := strings.ToLower(k)
			if lk == "env" || lk == "headers" || lk == "args" || lk == "command" {
				continue
			}
			c := collect || lk == "description" || lk == "instructions" || lk == "systemprompt" || lk == "prompt" || lk == "tools" || lk == "tooldescription" || lk == "usage"
			collectDescriptions(val, c, out, depth+1)
		}
	case []any:
		for _, x := range t {
			collectDescriptions(x, collect, out, depth+1)
		}
	case string:
		if collect && len(t) > 0 {
			*out = append(*out, t)
		}
	}
}

// checkRuleFiles looks for the "rules file backdoor": invisible Unicode or injected
// instructions inside AI rule/instruction files (AGENTS.md, CLAUDE.md, .cursorrules...).
func (s *Scanner) checkRuleFiles() {
	if s.walk.ruleCapHit {
		s.note(fmt.Sprintf("more than %d AI instruction files were found; only the first %d are inventoried and checked", maxRuleFiles, maxRuleFiles))
	}
	for _, p := range s.walk.ruleFiles {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		d := s.display(p)
		asset := model.AgentAsset{Type: model.AssetInstructionFile, Path: d, Tool: instructionTool(p), Scope: s.instructionScope(p), Items: 1, Size: st.Size()}
		if st.Size() > 256<<10 {
			asset.Note = "larger than 256 KB: listed but not content-checked"
			s.addAsset(asset)
			continue
		}
		s.addAsset(asset)
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		text := string(b)
		ph := poisonScanKind(text, kindDoc, true)
		// Ordinary rule files mention .env/.ssh; only report on stronger signals.
		if ph.weight < 2 && !ph.notable {
			continue
		}
		s.add(model.Finding{
			Rule: "rules.injection", Check: "mcp", Severity: poisonSeverity(ph),
			Title: "Suspicious instructions in AI rules file " + filepath.Base(p), Path: d,
			Evidence: ph.evidence,
			Impact:   "AI coding agents obey rules files automatically. Hidden Unicode, injected instructions, commands that download and run code, or large encoded blobs can silently make the agent insert backdoors, leak secrets or run commands (\"rules file backdoor\").",
			Fix:      "Review the file in a hex/Unicode-aware viewer, delete invisible characters, download-and-run commands, encoded blobs and unexpected instructions, and treat rules files from third-party repos as untrusted code.",
			Key:      "rules|" + d,
		})
	}
}
