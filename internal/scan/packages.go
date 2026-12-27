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
