// Package scan implements the snuglai-scan checks. Everything here is read-only: it
// reads files, lists listening sockets and (optionally) sends GET requests to
// 127.0.0.1. It never writes outside the report directory and never contacts
// a remote host.
package scan

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
)

const Version = "0.3.5"

// Config controls a scan. Zero values are filled by Run.
type Config struct {
	Home          string // user home to scan
	SysRoot       string // prefix for system paths (/Applications, /usr/bin, /proc...). "/" by default
	OS, Arch      string
	Env           func(string) string
	Docker        func() (string, error) // injectable `docker ps` output: image|name|ports per line
	NoDocker      bool
	ShowIPv6      bool                             // show full IPv6 addresses in the HTML report/diagram (JSON network section too; --show-ipv6 keeps them)
	ShowMACs      bool                             // unmask neighbor MAC addresses in outputs
	NetCmd        func(key string) (string, error) // injectable read-only network command output (tests)
	DebugProbe    func(string)                     // receives probe trace lines
	Probe         bool                             // allow GET requests to 127.0.0.1
	ExecVersions  bool                             // allow running `<tool> --version` for installed tools
	MaxDepth      int
	Listeners     func() ([]RawListener, error) // injectable; default depends on OS
	Connections   func() ([]RawConn, error)     // injectable established TCP connections (tests)
	Prober        func(port int, candidates []string) ProbeResult
	CORSProbe     func(port int) CORSNullResult // injectable Origin: null CORS probe (tests)
	VibeHostProbe func(port int) VibeHostResult // injectable Vibe Kanban Host/Origin probe (tests)
	Now           func() time.Time
	Version       string
	Client        string // report cover: company being audited
	PreparedBy    string // report cover: person/email who prepared the audit
	Contact       string // report footer contact line

	// v0.2.3 safety nets (the zero values give the defaults).
	IncludeProtected bool          // darwin: also walk Desktop/Documents/Downloads (may trigger a macOS permission prompt)
	Timeout          time.Duration // overall watchdog; 0 = no limit (the CLI default is 5m)
	DirTimeout       time.Duration // per directory open / file read; default 3s
	WatchdogGrace    time.Duration // wait after Timeout for the scan to wrap up; default 5s

	// injectable for tests
	OpenDir  func(path string) error                  // default: os.Open + Close
	FSRemote func(path string) (name string, ok bool) // default: statfs-based
	ReadFile func(path string) ([]byte, error)        // default: os.ReadFile
	Crontab  func() (string, error)                   // default: `crontab -l`

	CompanyDomain string // v0.2.4 opt-in: flag a default git identity outside this domain

	// CanWrite is a test hook for the managed-settings permission check (v0.2.6). It reports
	// whether the current user could write to path and whether that is known. The default asks
	// the operating system with access(2) and never writes. It is a Go-level field only: no
	// command-line flag or environment variable reaches it.
	CanWrite func(path string) (can, known bool)
}

type Scanner struct {
	cfg          Config
	rep          *model.Report
	walk         walkResult
	obs          []versionObs
	done         map[string]bool // files already scanned for secrets
	byte         int64           // bytes read for secret scanning
	ctrPorts     map[int]string  // host port -> AI service id, from running containers
	libreChat    libreChatAuth   // secret-free Discord/OpenID/Azure flags from detected installs
	pidNameCache map[int]string  // PID -> full process name

	mu         sync.Mutex    // guards rep.Findings / rep.Coverage notes against the watchdog snapshot
	abandoned  bool          // the watchdog gave up on the scan goroutine: further adds are dropped
	cancel     chan struct{} // closed when the overall timeout fires
	homeRemote string        // file-system type when the home directory itself is on a network file system
	homeBad    bool          // the home directory could not be opened in time
	blocked    int32         // leaked goroutines stuck in blocked opens/reads (atomic)
}

// Run executes every check and returns a finalized report.
func Run(cfg Config) *model.Report {
	if cfg.SysRoot == "" {
		cfg.SysRoot = "/"
	}
	if cfg.MaxDepth == 0 {
		cfg.MaxDepth = 6
	}
	if cfg.Env == nil {
		cfg.Env = os.Getenv
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Version == "" {
		cfg.Version = Version
	}
	if cfg.Home == "" {
		cfg.Home, _ = os.UserHomeDir()
	}
	s := &Scanner{cfg: cfg, done: map[string]bool{}, cancel: make(chan struct{}), pidNameCache: map[int]string{}}
	start := cfg.Now()
	host, _ := os.Hostname()
	uname := ""
	if u, err := user.Current(); err == nil {
		uname = u.Username
	}
	s.rep = &model.Report{
		Schema: "snuglai-scan/1", Tool: "snuglai-scan", Version: cfg.Version, ShowIPv6: cfg.ShowIPv6,
		Client: cfg.Client, PreparedBy: cfg.PreparedBy, Contact: cfg.Contact,
		Host:      model.Host{Hostname: host, OS: cfg.OS, Arch: cfg.Arch, User: uname},
		StartedAt: start.Format(time.RFC3339),
		VulnTable: vulnNote(),
	}
	s.rep.Coverage.ProbesEnabled = cfg.Probe
	s.rep.Coverage.ExecVersions = cfg.ExecVersions
	s.rep.Inventory = model.Inventory{
		Apps: []model.App{}, BrowserExtensions: []model.Extension{},
		Listeners: []model.Listener{}, MCPServers: []model.MCPServer{}, Containers: []model.Container{},
		AgentAssets: []model.AgentAsset{},
	}

	type step struct {
		name string
		fn   func()
	}
	steps := []step{
		{"walk", s.doWalk},
		{"apps", s.checkApps},
		{"browser-extensions", s.checkBrowserExtensions},
		{"containers", s.checkContainers},
		{"services", s.checkServices},
		{"mcp", s.checkMCP},
		{"skills", s.checkSkills},
		{"secrets", s.checkSecrets},
		{"credentials", s.checkCredentials},
		{"agents", s.checkAgents},
		{"hygiene", s.checkHygiene},
		{"models", s.checkModels},
		{"network", s.checkNetwork},
		{"versions", s.checkVersionsAndLibreChat},
	}
	var ran []string
	var ranMu sync.Mutex
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for _, st := range steps {
			if s.cancelled() {
				s.note("check skipped because the scan timeout was reached: " + st.name)
				continue
			}
			st.fn()
			if st.name != "walk" {
				ranMu.Lock()
				ran = append(ran, st.name)
				ranMu.Unlock()
			}
			s.mu.Lock() // step boundary: publishes this step's writes to the watchdog
			s.mu.Unlock()
		}
	}()
	timedOut := false
	if cfg.Timeout > 0 {
		t := time.NewTimer(cfg.Timeout)
		select {
		case <-finished:
			t.Stop()
		case <-t.C:
			close(s.cancel) // cooperative: walks and loops stop at their next checkpoint
			grace := cfg.WatchdogGrace
			if grace <= 0 {
				grace = defaultGrace
			}
			g := time.NewTimer(grace)
			select {
			case <-finished:
				g.Stop()
			case <-g.C:
			}
			timedOut = true
		}
	} else {
		<-finished
	}
	if timedOut {
		// Take a private copy: a goroutine stuck in a blocked syscall may still hold the old report.
		s.mu.Lock()
		s.abandoned = true
		c := *s.rep
		c.Findings = append([]model.Finding(nil), s.rep.Findings...)
		c.Coverage.Notes = append([]string(nil), s.rep.Coverage.Notes...)
		ranMu.Lock()
		c.Coverage.ChecksRun = append([]string(nil), ran...)
		ranMu.Unlock()
		c.Coverage.Partial = true
		c.Coverage.Notes = append(c.Coverage.Notes, fmt.Sprintf("PARTIAL REPORT: the overall scan timeout (%s) was reached, so some checks are incomplete or were skipped; rerun with a larger --timeout to cover more", cfg.Timeout))
		s.rep = &c
		s.mu.Unlock()
	} else {
		s.rep.Coverage.ChecksRun = ran
	}
	if !cfg.ShowIPv6 {
		// v0.2.2: IPv6 hiding covers the JSON network section too (counts kept in network.ipv6_hidden).
		s.rep.Network = s.rep.Network.WithoutIPv6()
	}
	s.addRemediation()
	// Defence in depth: nothing that looks like a secret may reach any output.
	s.scrubAll()
	s.rep.DurationMs = cfg.Now().Sub(start).Milliseconds()
	s.rep.Finalize()
	s.attachConnectionFindings()
	s.finishAssets()
	return s.rep
}

func (s *Scanner) scrubAll() {
	for i := range s.rep.Findings {
		f := &s.rep.Findings[i]
		f.Title = redact.Scrub(f.Title)
		f.Impact = redact.Scrub(f.Impact)
		f.Fix = redact.Scrub(f.Fix)
		for j := range f.Remediation {
			f.Remediation[j] = redact.Scrub(f.Remediation[j])
		}
		f.Path = redact.Scrub(f.Path)
		for j := range f.Evidence {
			f.Evidence[j] = redact.Scrub(f.Evidence[j])
		}
	}
	for i := range s.rep.Coverage.Notes {
		s.rep.Coverage.Notes[i] = redact.Scrub(s.rep.Coverage.Notes[i])
	}
	inv := &s.rep.Inventory
	for i := range inv.MCPServers {
		m := &inv.MCPServers[i]
		m.URL, m.Command, m.Package = redact.Scrub(m.URL), redact.Scrub(m.Command), redact.Scrub(m.Package)
	}
	for i := range inv.AgentAssets {
		a := &inv.AgentAssets[i]
		a.Path, a.Tool, a.Source, a.Note = redact.Scrub(a.Path), redact.Scrub(a.Tool), redact.Scrub(a.Source), redact.Scrub(a.Note)
		for j := range a.Names {
			a.Names[j] = redact.Scrub(a.Names[j])
		}
	}
}

func (s *Scanner) add(f model.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.abandoned {
		s.rep.Findings = append(s.rep.Findings, f)
	}
}

func (s *Scanner) note(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.abandoned {
		s.rep.Coverage.Notes = append(s.rep.Coverage.Notes, msg)
	}
}

// ---- path helpers --------------------------------------------------------

func (s *Scanner) home(parts ...string) string {
	elems := make([]string, 0, len(parts)+1)
	elems = append(elems, s.cfg.Home)
	for _, p := range parts {
		elems = append(elems, filepath.FromSlash(p))
	}
	return filepath.Join(elems...)
}

func (s *Scanner) sys(p string) string {
	// SysRoot "/" is the production default. Keep documented absolute paths
	// slash-separated even when the process itself is running on Windows
	// (tests simulate linux/darwin with SysRoot "/").
	if s.cfg.SysRoot == "/" {
		return path.Join("/", strings.TrimPrefix(filepath.ToSlash(p), "/"))
	}
	return filepath.Join(s.cfg.SysRoot, p)
}

// display shortens a path for reports ("~/..." for the scanned home).
// Report paths always use forward slashes so findings stay comparable across OSes.
func (s *Scanner) display(p string) string {
	slash := filepath.ToSlash(p)
	if home := filepath.ToSlash(s.cfg.Home); home != "" {
		if slash == home {
			return "~"
		}
		if strings.HasPrefix(slash, home+"/") {
			return "~" + strings.TrimPrefix(slash, home)
		}
	}
	if s.cfg.SysRoot != "/" {
		root := strings.TrimSuffix(filepath.ToSlash(s.cfg.SysRoot), "/")
		if slash == root {
			return "/"
		}
		if strings.HasPrefix(slash, root+"/") {
			return "/" + strings.TrimPrefix(slash, root+"/")
		}
	}
	return slash
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

func (s *Scanner) readable(err error) bool {
	if err == nil {
		return true
	}
	if os.IsPermission(err) {
		s.rep.Coverage.UnreadablePaths++
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// ---- single bounded walk of $HOME ------------------------------------------

type distInfo struct{ Product, Version, Path string }

type walkResult struct {
	envFiles        []string
	mcpFiles        []string
	dists           []distInfo
	comfyDirs       []string
	ruleFiles       []string
	composeFiles    []string
	libreChatRoots  []string // checkout roots whose package.json names LibreChat
	kiloCLIRoots    []string // checkout roots whose package.json names @kilocode/cli
	guaardvarkRoots []string // checkout roots that look like Guaardvark
	agentSettings   []string // project-level .claude/settings*.json (v0.2.4)
	cursorProject   []string // project-level .cursor/permissions.json, cli.json, cli-config.json (v0.2.9)
	codexProject    []string // project-level .codex/config.toml (v0.2.9)
	keyJSONs        []string // JSON files whose name suggests a cloud key (v0.2.4)
	skillRoots      []string // folders named skills/ under .claude, .cursor, .agents, .gemini or .codex (v0.2.6)
	skillFiles      []string // text files inside skill folders, filled by the skills check; also fed to the secret scan
	ruleCapHit      bool     // more than maxRuleFiles instruction files were found
	skillCapHit     bool
	ggufFiles       []string // .gguf files met by the home walk (v0.2.8)
}

const (
	maxRuleFiles  = 500
	maxSkillRoots = 300
)

// skillRootParents are the dot-folders whose skills/ child is an agent skills folder (documented
// by Anthropic, OpenAI, Cursor and Google; see SPEC.md).
var skillRootParents = map[string]bool{".claude": true, ".cursor": true, ".agents": true, ".gemini": true, ".codex": true}

var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, "Library": true, ".Trash": true, ".cache": true, ".npm": true,
	".cargo": true, ".rustup": true, "go": true, ".gradle": true, ".m2": true, "snap": true,
	"__pycache__": true, ".ollama": true, ".lmstudio": true, "Movies": true, "Music": true, "Pictures": true,
	"pkgs": true, ".docker": true, ".terraform": true, "target": true, ".tox": true, "Applications": true,
	"AppData": true, ".nvm": true, ".rbenv": true, ".gem": true, "vendor": true,
}

var distRe = map[string]string{
	"open_webui": "open-webui", "open-webui": "open-webui", "langflow": "langflow",
	"litellm": "litellm", "vllm": "vllm",
	"dify": "dify", "dify-api": "dify", "dify_api": "dify",
	"jupyter_mcp_server": "jupyter-mcp-server", "jupyter-mcp-server": "jupyter-mcp-server",
	"adalflow":         "adalflow",
	"adalflow-runtime": "adalflow-runtime", "adalflow_runtime": "adalflow-runtime",
	"adalflow-common": "adalflow-common", "adalflow_common": "adalflow-common",
	"bentoml":    "bentoml",
	"guaardvark": "guaardvark",
}

const maxWalkEntries = 400000

func (s *Scanner) doWalk() {
	root := s.cfg.Home
	if root == "" || !isDir(root) {
		s.note("home directory not found; file-based checks skipped")
		return
	}
	switch st, name := s.probeDir(root); st {
	case dirTimedOut:
		s.noteTimedOut(root)
		s.homeBad = true
		return
	case dirRemote:
		s.homeRemote = name
		s.note(fmt.Sprintf("the home directory is on a network file system (%s); it was scanned, but nothing else on network mounts is", name))
	}
	rootDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))
	n := 0
	var protectedSkipped []string
	defer func() {
		if len(protectedSkipped) > 0 {
			s.note(protectedSkipNote(protectedSkipped))
		}
	}()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if s.stopWalk() {
			return fs.SkipAll
		}
		if err != nil {
			s.readable(err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		n++
		if n > maxWalkEntries {
			s.rep.Coverage.WalkTruncated = true
			return fs.SkipAll
		}
		name := d.Name()
		depth := strings.Count(p, string(filepath.Separator)) - rootDepth
		if d.IsDir() {
			if p == root {
				return nil
			}
			if name == "node_modules" {
				if s.guardDir(p) {
					s.observeProjectNodeModules(p)
				}
				return fs.SkipDir
			}
			if skipDirs[name] || strings.HasSuffix(name, ".app") {
				return fs.SkipDir
			}
			if depth == 1 && s.skipsProtected() {
				for _, pn := range macProtected {
					if name == pn {
						protectedSkipped = append(protectedSkipped, pn)
						return fs.SkipDir
					}
				}
			}
			if name == "site-packages" || name == "dist-packages" {
				if s.guardDir(p) {
					s.collectDists(p)
				}
				return fs.SkipDir
			}
			if depth >= s.cfg.MaxDepth {
				return fs.SkipDir
			}
			if !s.guardDir(p) {
				return fs.SkipDir
			}
			if name == "skills" && skillRootParents[filepath.Base(filepath.Dir(p))] {
				if len(s.walk.skillRoots) < maxSkillRoots {
					s.walk.skillRoots = append(s.walk.skillRoots, p)
				} else {
					s.walk.skillCapHit = true
				}
			}
			if strings.EqualFold(name, "ComfyUI") && exists(filepath.Join(p, "main.py")) {
				s.walk.comfyDirs = append(s.walk.comfyDirs, p)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		parent := filepath.Base(filepath.Dir(p))
		if isGGUFName(name) && len(s.walk.ggufFiles) < maxGGUFFiles {
			s.walk.ggufFiles = append(s.walk.ggufFiles, p)
		}
		switch {
		case isEnvFile(name):
			s.walk.envFiles = append(s.walk.envFiles, p)
		case isComposeFile(name):
			if len(s.walk.composeFiles) < 300 {
				s.walk.composeFiles = append(s.walk.composeFiles, p)
			}
		case name == "package.json" && strings.Contains(strings.ToLower(parent), "librechat"):
			if len(s.walk.libreChatRoots) < 40 {
				s.walk.libreChatRoots = append(s.walk.libreChatRoots, filepath.Dir(p))
			}
		case name == "package.json" && (strings.Contains(strings.ToLower(parent), "kilocode") || strings.EqualFold(parent, "opencode")):
			if len(s.walk.kiloCLIRoots) < 40 {
				root := filepath.Dir(p)
				if strings.EqualFold(parent, "opencode") && strings.EqualFold(filepath.Base(filepath.Dir(root)), "packages") {
					root = filepath.Dir(filepath.Dir(root))
				}
				s.walk.kiloCLIRoots = append(s.walk.kiloCLIRoots, root)
			}
		case name == "VERSION" && strings.Contains(strings.ToLower(parent), "guaardvark"):
			if len(s.walk.guaardvarkRoots) < 40 {
				s.walk.guaardvarkRoots = append(s.walk.guaardvarkRoots, filepath.Dir(p))
			}
		case isRuleFile(name, parent):
			if len(s.walk.ruleFiles) < maxRuleFiles {
				s.walk.ruleFiles = append(s.walk.ruleFiles, p)
			} else {
				s.walk.ruleCapHit = true
			}
		case parent == ".claude" && (name == "settings.json" || name == "settings.local.json"):
			if len(s.walk.agentSettings) < 300 {
				s.walk.agentSettings = append(s.walk.agentSettings, p)
			}
		case parent == ".cursor" && (name == "permissions.json" || name == "cli.json" || name == "cli-config.json"):
			if len(s.walk.cursorProject) < 300 {
				s.walk.cursorProject = append(s.walk.cursorProject, p)
			}
		case parent == ".codex" && name == "config.toml":
			if len(s.walk.codexProject) < 300 {
				s.walk.codexProject = append(s.walk.codexProject, p)
			}
		case isKeyJSONName(name):
			if len(s.walk.keyJSONs) < 500 {
				s.walk.keyJSONs = append(s.walk.keyJSONs, p)
			}
		case name == ".mcp.json":
			s.walk.mcpFiles = append(s.walk.mcpFiles, p)
		case (name == "mcp.json" || name == "mcp_config.json") && strings.HasPrefix(parent, "."):
			s.walk.mcpFiles = append(s.walk.mcpFiles, p)
		case parent == "mcpServers" && strings.HasPrefix(filepath.Base(filepath.Dir(filepath.Dir(p))), ".continue"):
			s.walk.mcpFiles = append(s.walk.mcpFiles, p)
		}
		return nil
	})
}

func isComposeFile(name string) bool {
	switch strings.ToLower(name) {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return true
	}
	return strings.HasPrefix(strings.ToLower(name), "docker-compose.") && (strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml"))
}

func isRuleFile(name, parent string) bool {
	switch name {
	case ".cursorrules", ".windsurfrules", ".clinerules", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "copilot-instructions.md", "GEMINI.md":
		return true
	}
	if parent == "instructions" && strings.HasSuffix(name, ".instructions.md") {
		return true // GitHub Copilot path-specific instructions (.github/instructions/)
	}
	return parent == "rules" && strings.HasSuffix(name, ".mdc")
}

func isEnvFile(name string) bool {
	l := strings.ToLower(name)
	for _, suf := range []string{".example", ".sample", ".template", ".dist", ".tpl", ".defaults"} {
		if strings.HasSuffix(l, suf) {
			return false
		}
	}
	return l == ".env" || strings.HasPrefix(l, ".env.") || strings.HasSuffix(l, ".env") || l == ".envrc"
}

// distProductVersion maps a .dist-info basename ("jupyter_mcp_server-2.2.5") to a
// vuln-table product and version. Known names are matched as prefixes so a
// hyphenated distribution name is not split at the last hyphen.
func distProductVersion(base string) (prod, ver string, ok bool) {
	low := strings.ToLower(base)
	best := ""
	for name := range distRe {
		if strings.HasPrefix(low, name+"-") && len(name) > len(best) {
			best = name
		}
	}
	if best != "" {
		ver = base[len(best)+1:]
		if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
			return distRe[best], ver, true
		}
	}
	i := strings.LastIndex(base, "-")
	if i <= 0 {
		return "", "", false
	}
	if prod, hit := distRe[strings.ToLower(base[:i])]; hit {
		return prod, base[i+1:], true
	}
	return "", "", false
}

func (s *Scanner) collectDists(dir string) {
	ents, err := os.ReadDir(dir)
	if !s.readable(err) {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".dist-info") {
			continue
		}
		base := strings.TrimSuffix(n, ".dist-info")
		if prod, ver, ok := distProductVersion(base); ok {
			s.walk.dists = append(s.walk.dists, distInfo{prod, ver, dir})
		}
	}
}
