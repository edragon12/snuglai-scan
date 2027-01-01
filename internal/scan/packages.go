package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// npmPackageJSON is the subset of an npm package.json used for version detection.
type npmPackageJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var (
	cargoCrateKey = regexp.MustCompile(`^([A-Za-z0-9._-]+) ([0-9][^ ]*)`)
	semverDir     = regexp.MustCompile(`^(?:v)?\d+\.\d+(?:\.\d+)?`)
)

// collectCLIPackageVersions records versions of local AI CLI tools from on-disk
// package metadata. It never executes the tools and never walks node_modules.
func (s *Scanner) collectCLIPackageVersions() {
	s.observeMagnitudeInstall()
	s.observeNpmPackage("@magnitudedev/cli", "magnitude")
	s.observeCargoCrate("ai-jail", "ai-jail")
	s.observeHomebrewFormula("ai-jail", "ai-jail")
	s.observeHomebrewFormula("llm-d-router", "llm-d-router")
	s.observeNpmPackage("@charmland/crush", "crush")
	s.observeHomebrewFormula("crush", "crush")
	s.observeGoModule("github.com/charmbracelet/crush", "crush")
	s.observeDifyInstalls()
	s.observeLibreChatInstalls()
	s.observeKiloCLIInstalls()
	s.observeGuaardvarkInstalls()
	s.observePythonTool("guaardvark", "guaardvark")
	s.observeNpmPackage("vibe-kanban", "vibe-kanban")
	s.observeNpxPackage("vibe-kanban", "vibe-kanban")
	s.observeHomebrewFormula("vibe-kanban", "vibe-kanban")
	s.observeCargoCrate("vibe-kanban", "vibe-kanban")
	s.observeVibeKanbanInstall()
	s.observePythonTool("jupyter-mcp-server", "jupyter-mcp-server")
	s.observePythonTool("jupyter_mcp_server", "jupyter-mcp-server")
	s.observeJupyterMCPCheckout()
	s.observeObsidianMCPPlugins()
	s.observeNpmPackage("mcp-http-server", "ui-tars-mcp")
	s.observeNpmPackage("@agent-infra/mcp-server-commands", "ui-tars-mcp")
	s.observeNpmPackage("@agent-infra/mcp-server-filesystem", "ui-tars-mcp")
	s.observeNpxPackage("mcp-http-server", "ui-tars-mcp")
	s.observeNpxPackage("@agent-infra/mcp-server-commands", "ui-tars-mcp")
	s.observeNpxPackage("@agent-infra/mcp-server-filesystem", "ui-tars-mcp")
	s.observeNpmPackage("@modelcontextprotocol/sdk", "mcp-typescript-sdk")
	s.observeNpxPackage("@modelcontextprotocol/sdk", "mcp-typescript-sdk")
	s.observeNpmPackage("@gongrzhe/server-gmail-autoauth-mcp", "gmail-mcp")
	s.observeNpxPackage("@gongrzhe/server-gmail-autoauth-mcp", "gmail-mcp")
	s.observePythonTool("adalflow", "adalflow")
	s.observePythonTool("adalflow-runtime", "adalflow-runtime")
	s.observePythonTool("adalflow_runtime", "adalflow-runtime")
	s.observePythonTool("adalflow-common", "adalflow-common")
	s.observePythonTool("adalflow_common", "adalflow-common")
	s.observeNpmPackage("@pulumi/mcp-server", "pulumi-mcp")
	s.observeNpxPackage("@pulumi/mcp-server", "pulumi-mcp")
	s.observePythonTool("bentoml", "bentoml")
}

// projectNodeModulePkgs are packages the home walk inspects inside a node_modules
// directory without recursing into that tree.
var projectNodeModulePkgs = []struct{ pkg, product string }{
	{"mcp-http-server", "ui-tars-mcp"},
	{"@agent-infra/mcp-server-commands", "ui-tars-mcp"},
	{"@agent-infra/mcp-server-filesystem", "ui-tars-mcp"},
	{"@modelcontextprotocol/sdk", "mcp-typescript-sdk"},
	{"@gongrzhe/server-gmail-autoauth-mcp", "gmail-mcp"},
	{"@pulumi/mcp-server", "pulumi-mcp"},
}

func (s *Scanner) observeProjectNodeModules(dir string) {
	for _, item := range projectNodeModulePkgs {
		p := filepath.Join(dir, filepath.FromSlash(item.pkg), "package.json")
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var meta npmPackageJSON
		if json.Unmarshal(b, &meta) != nil || meta.Version == "" {
			continue
		}
		if meta.Name != "" && meta.Name != item.pkg {
			continue
		}
		s.observe(item.product, meta.Version, "npm package in "+s.display(p), false)
	}
}

func (s *Scanner) observeMagnitudeInstall() {
	cliRoot := s.home(".magnitude", "cli")
	current := filepath.Join(cliRoot, "current")
	if target, err := os.Readlink(current); err == nil {
		ver := filepath.Base(target)
		if semverDir.MatchString(ver) {
			s.observe("magnitude", ver, "Magnitude CLI install "+s.display(current), false)
			return
		}
	}
	ents, err := os.ReadDir(cliRoot)
	if err != nil {
		return
	}
	var vers []string
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if semverDir.MatchString(e.Name()) {
			vers = append(vers, e.Name())
		}
	}
	for _, v := range vers {
		s.observe("magnitude", v, "Magnitude CLI install "+s.display(filepath.Join(cliRoot, v)), false)
	}
}

func (s *Scanner) observeNpmPackage(pkg, product string) {
	for _, p := range s.npmPackageJSONPaths(pkg) {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var meta npmPackageJSON
		if json.Unmarshal(b, &meta) != nil || meta.Version == "" {
			continue
		}
		if meta.Name != "" && meta.Name != pkg {
			continue
		}
		s.observe(product, meta.Version, "npm package in "+s.display(p), false)
	}
}

func (s *Scanner) npmPackageJSONPaths(pkg string) []string {
	rel := filepath.Join("node_modules", filepath.FromSlash(pkg), "package.json")
	var roots []string
	roots = append(roots,
		s.home(".npm-global", "lib"),
		s.home(".local", "lib"),
		s.sys("/usr/local/lib"),
		s.sys("/usr/lib"),
		s.sys("/opt/homebrew/lib"),
		s.sys("/opt/local/lib"),
		s.home("AppData", "Roaming", "npm"),
	)
	// nvm keeps one global lib dir per Node version; bound the listing.
	nvm := s.home(".nvm", "versions", "node")
	if ents, err := os.ReadDir(nvm); err == nil {
		for i, e := range ents {
			if i >= 20 {
				break
			}
			if e.IsDir() {
				roots = append(roots, filepath.Join(nvm, e.Name(), "lib"))
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, root := range roots {
		p := filepath.Join(root, rel)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (s *Scanner) observeCargoCrate(crate, product string) {
	if b, err := os.ReadFile(s.home(".cargo", ".crates2.json")); err == nil && len(b) < 4<<20 {
		var doc struct {
			Installs map[string]json.RawMessage `json:"installs"`
		}
		if json.Unmarshal(b, &doc) == nil {
			for key := range doc.Installs {
				if m := cargoCrateKey.FindStringSubmatch(key); m != nil && m[1] == crate {
					s.observe(product, m[2], "cargo install metadata ~/.cargo/.crates2.json", false)
				}
			}
		}
	}
	if b, err := os.ReadFile(s.home(".cargo", ".crates.toml")); err == nil && len(b) < 4<<20 {
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasPrefix(ln, `"`) {
				continue
			}
			end := strings.Index(ln[1:], `"`)
			if end < 0 {
				continue
			}
			key := ln[1 : 1+end]
			if m := cargoCrateKey.FindStringSubmatch(key); m != nil && m[1] == crate {
				s.observe(product, m[2], "cargo install metadata ~/.cargo/.crates.toml", false)
			}
		}
	}
}

var (
	pyprojectVer = regexp.MustCompile(`(?m)^version\s*=\s*["']([^"']+)["']`)
	difyCurrent  = regexp.MustCompile(`CURRENT_VERSION:[^=]*=\s*Field\([^)]*default\s*=\s*["']([^"']+)["']`)
	goModVer     = regexp.MustCompile(`@v?(\d+\.\d+(?:\.\d+)?)`)
)

func (s *Scanner) observeGoModule(mod, product string) {
	roots := []string{s.home("go", "pkg", "mod")}
	if gopath := strings.TrimSpace(s.cfg.Env("GOPATH")); gopath != "" {
		roots = append(roots, filepath.Join(gopath, "pkg", "mod"))
	}
	seen := map[string]bool{}
	for _, root := range roots {
		pattern := filepath.Join(root, filepath.FromSlash(mod)+"@v*")
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for i, m := range matches {
			if i >= 40 {
				break
			}
			if seen[m] {
				continue
			}
			seen[m] = true
			base := filepath.Base(m)
			ver := ""
			if mm := goModVer.FindStringSubmatch(base); mm != nil {
				ver = mm[1]
			}
			if ver == "" || !semverDir.MatchString(ver) {
				continue
			}
			s.observe(product, ver, "Go module cache "+s.display(m), false)
		}
	}
}

func (s *Scanner) observeDifyInstalls() {
	candidates := []string{
		s.home("dify"),
		s.home(".dify"),
		s.home("src", "dify"),
		s.home("projects", "dify"),
		s.home("code", "dify"),
	}
	for _, p := range s.walk.composeFiles {
		dir := filepath.Dir(p)
		if strings.EqualFold(filepath.Base(dir), "docker") {
			candidates = append(candidates, filepath.Dir(dir))
		}
		candidates = append(candidates, dir)
	}
	seen := map[string]bool{}
	for _, root := range candidates {
		if root == "" || seen[root] || !isDir(root) {
			continue
		}
		seen[root] = true
		if ver := difyVersionAt(root); ver != "" {
			s.observe("dify", ver, "Dify checkout "+s.display(root), false)
		}
	}
}

func difyVersionAt(root string) string {
	for _, rel := range []string{"api/pyproject.toml", "pyproject.toml"} {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		text := string(b)
		if !strings.Contains(strings.ToLower(text), "dify") && !strings.Contains(rel, "api/") {
			continue
		}
		if m := pyprojectVer.FindStringSubmatch(text); m != nil {
			return m[1]
		}
	}
	b, err := os.ReadFile(filepath.Join(root, "api", "configs", "packaging", "__init__.py"))
	if err != nil || len(b) > 1<<20 {
		return ""
	}
	if m := difyCurrent.FindStringSubmatch(string(b)); m != nil {
		return m[1]
	}
	return ""
}

func (s *Scanner) observeNpxPackage(pkg, product string) {
	roots := []string{
		s.home(".npm", "_npx"),
		s.home("AppData", "Local", "npm-cache", "_npx"),
		s.home("AppData", "Roaming", "npm-cache", "_npx"),
	}
	n := 0
	for _, root := range roots {
		ents, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if n >= 40 {
				return
			}
			if !e.IsDir() {
				continue
			}
			n++
			p := filepath.Join(root, e.Name(), "node_modules", filepath.FromSlash(pkg), "package.json")
			b, err := os.ReadFile(p)
			if err != nil || len(b) > 1<<20 {
				continue
			}
			var meta npmPackageJSON
			if json.Unmarshal(b, &meta) != nil || meta.Version == "" {
				continue
			}
			if meta.Name != "" && meta.Name != pkg {
				continue
			}
			s.observe(product, meta.Version, "npx cache "+s.display(p), false)
		}
	}
}

func (s *Scanner) observeVibeKanbanInstall() {
	for _, p := range []string{
		s.home(".vibe-kanban", "package.json"),
		s.home(".vibe-kanban", "version"),
	} {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		if strings.HasSuffix(p, "package.json") {
			var meta npmPackageJSON
			if json.Unmarshal(b, &meta) == nil && meta.Version != "" {
				s.observe("vibe-kanban", meta.Version, "Vibe Kanban metadata "+s.display(p), false)
			}
			continue
		}
		ver := strings.TrimSpace(string(b))
		if semverDir.MatchString(ver) {
			s.observe("vibe-kanban", ver, "Vibe Kanban metadata "+s.display(p), false)
		}
	}
}

func (s *Scanner) observePythonTool(pkg, product string) {
	roots := []string{
		s.home(".local", "share", "uv", "tools", pkg),
		s.home(".local", "pipx", "venvs", pkg),
		s.home("AppData", "Roaming", "uv", "tools", pkg),
		s.home("pipx", "venvs", pkg),
	}
	for _, root := range roots {
		s.observePythonDistUnder(root, product)
	}
}

func (s *Scanner) observePythonDistUnder(root, product string) {
	if root == "" || !isDir(root) {
		return
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == "site-packages" || name == "dist-packages" {
				s.collectDistsInto(p, product)
				return filepath.SkipDir
			}
			return nil
		}
		return nil
	})
}

func (s *Scanner) collectDistsInto(dir, product string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".dist-info") {
			continue
		}
		prod, ver, ok := distProductVersion(strings.TrimSuffix(n, ".dist-info"))
		if !ok || prod != product || ver == "" {
			continue
		}
		s.observe(product, ver, "python package in "+s.display(dir), false)
	}
}

func (s *Scanner) observeJupyterMCPCheckout() {
	for _, root := range []string{
		s.home("jupyter-mcp-server"),
		s.home("src", "jupyter-mcp-server"),
		s.home("projects", "jupyter-mcp-server"),
		s.home("code", "jupyter-mcp-server"),
	} {
		b, err := os.ReadFile(filepath.Join(root, "pyproject.toml"))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		text := string(b)
		if !strings.Contains(strings.ToLower(text), "jupyter_mcp_server") && !strings.Contains(strings.ToLower(text), "jupyter-mcp-server") {
			continue
		}
		if m := pyprojectVer.FindStringSubmatch(text); m != nil {
			s.observe("jupyter-mcp-server", m[1], "jupyter-mcp-server checkout "+s.display(root), false)
			continue
		}
		vb, err := os.ReadFile(filepath.Join(root, "jupyter_mcp_server", "__version__.py"))
		if err != nil || len(vb) > 64<<10 {
			continue
		}
		if m := regexp.MustCompile(`__version__\s*=\s*["']([^"']+)["']`).FindStringSubmatch(string(vb)); m != nil {
			s.observe("jupyter-mcp-server", m[1], "jupyter-mcp-server checkout "+s.display(root), false)
		}
	}
}

type obsidianManifest struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (s *Scanner) observeObsidianMCPPlugins() {
	seen := map[string]bool{}
	check := func(manifest string) {
		if manifest == "" || seen[manifest] {
			return
		}
		seen[manifest] = true
		b, err := os.ReadFile(manifest)
		if err != nil || len(b) > 1<<20 {
			return
		}
		var meta obsidianManifest
		if json.Unmarshal(b, &meta) != nil || meta.Version == "" {
			return
		}
		if !obsidianMCPManifest(meta) {
			return
		}
		s.observe("obsidian-mcp", meta.Version, "Obsidian plugin manifest "+s.display(manifest), false)
	}
	for _, vault := range s.obsidianVaults() {
		check(filepath.Join(vault, ".obsidian", "plugins", "semantic-vault-mcp", "manifest.json"))
		plugDir := filepath.Join(vault, ".obsidian", "plugins")
		ents, err := os.ReadDir(plugDir)
		if err != nil {
			continue
		}
		for i, e := range ents {
			if i >= 80 {
				break
			}
			if e.IsDir() {
				check(filepath.Join(plugDir, e.Name(), "manifest.json"))
			}
		}
	}
}

func obsidianMCPManifest(meta obsidianManifest) bool {
	id := strings.ToLower(strings.TrimSpace(meta.ID))
	name := strings.ToLower(strings.TrimSpace(meta.Name))
	if id == "semantic-vault-mcp" {
		return true
	}
	return strings.Contains(name, "semantic notes vault")
}

func (s *Scanner) obsidianVaults() []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || seen[p] || !isDir(p) {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add(s.home(".obsidian")) // unlikely vault root; kept for completeness
	for _, cfg := range []string{
		s.home(".config", "obsidian", "obsidian.json"),
		s.home("Library", "Application Support", "obsidian", "obsidian.json"),
		s.home("AppData", "Roaming", "obsidian", "obsidian.json"),
	} {
		b, err := os.ReadFile(cfg)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var doc struct {
			Vaults map[string]struct {
				Path string `json:"path"`
			} `json:"vaults"`
		}
		if json.Unmarshal(b, &doc) != nil {
			continue
		}
		for _, v := range doc.Vaults {
			add(v.Path)
		}
	}
	// Home walk skips Library and may miss vaults deeper than MaxDepth; still
	// pick up vaults whose plugin folder is a direct child of a walked path by
	// checking common vault locations.
	for _, rel := range []string{"Documents", "Obsidian", "vaults", "notes", "Notes"} {
		root := s.home(rel)
		ents, err := os.ReadDir(root)
		if err != nil {
			if exists(filepath.Join(root, ".obsidian")) {
				add(root)
			}
			continue
		}
		if exists(filepath.Join(root, ".obsidian")) {
			add(root)
		}
		for i, e := range ents {
			if i >= 40 {
				break
			}
			if e.IsDir() {
				add(filepath.Join(root, e.Name()))
			}
		}
	}
	return out
}

func (s *Scanner) observeHomebrewFormula(formula, product string) {
	for _, cellar := range []string{
		s.sys("/opt/homebrew/Cellar"),
		s.sys("/usr/local/Cellar"),
		s.sys("/home/linuxbrew/.linuxbrew/Cellar"),
	} {
		matches, err := filepath.Glob(filepath.Join(cellar, formula, "*"))
		if err != nil {
			continue
		}
		for _, m := range matches {
			ver := filepath.Base(m)
			if !semverDir.MatchString(ver) {
				continue
			}
			st, err := os.Stat(m)
			if err != nil || !st.IsDir() {
				continue
			}
			s.observe(product, ver, "Homebrew Cellar "+s.display(m), false)
		}
	}
}
