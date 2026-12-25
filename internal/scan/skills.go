package scan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

// v0.2.6: agent skills. A skill is a folder with a SKILL.md file plus optional scripts and
// references that an AI agent loads and follows (Anthropic Agent Skills, also used by Codex CLI,
// Cursor and Gemini CLI). Skills are instructions with code attached, so they get the same content
// checks as rules files and MCP tool descriptions. Read-only: files are read, never run.

const (
	maxSkillFileBytes   = 256 << 10 // per file
	maxSkillFilesEach   = 200       // files examined per skill folder
	maxSkillTotalBytes  = 48 << 20  // bytes read across all skills in one scan
	maxSkillsTotal      = 3000      // skill folders examined in one scan
	maxSkillSecretScan  = 2000      // skill files handed to the secret scan
	maxFindingsPerSkill = 5
)

type skillRoot struct {
	Path, Tool, Scope, Source string
}

// skillDirsHome lists the documented per-user skill folders. Sources (checked Dec 2026):
// Claude Code ~/.claude/skills (code.claude.com/docs/en/skills), Codex CLI ~/.codex/skills and the
// shared ~/.agents/skills (developers.openai.com Codex skills), Cursor ~/.cursor/skills and
// ~/.agents/skills (cursor.com/docs/skills), Gemini CLI ~/.gemini/skills and ~/.agents/skills
// (geminicli.com/docs/cli/skills).
var skillDirsHome = []struct{ Rel, Tool, Scope, Source string }{
	{".claude/skills", "Claude Code", "user", ""},
	{".codex/skills", "Codex CLI", "user", ""},
	{".codex/skills/.system", "Codex CLI", "system", "bundled with Codex"},
	{".agents/skills", "Shared agent skills (Codex, Cursor, Gemini CLI)", "user", ""},
	{".cursor/skills", "Cursor", "user", ""},
	{".cursor/skills-cursor", "Cursor", "system", "built-in skills managed by Cursor"},
	{".gemini/skills", "Gemini CLI", "user", ""},
}

func skillToolFor(parent string) string {
	switch parent {
	case ".claude":
		return "Claude Code"
	case ".codex":
		return "Codex CLI"
	case ".cursor":
		return "Cursor"
	case ".gemini":
		return "Gemini CLI"
	}
	return "Shared agent skills (Codex, Cursor, Gemini CLI)"
}

// managedDirClaude is the system folder for Claude Code managed settings (and enterprise skills).
func (s *Scanner) managedDirClaude() string {
	switch s.cfg.OS {
	case "darwin":
		return s.sys("Library/Application Support/ClaudeCode")
	case "windows":
		if s.cfg.SysRoot == "/" {
			return `C:\Program Files\ClaudeCode`
		}
		return s.sys("Program Files/ClaudeCode")
	}
	return s.sys("etc/claude-code")
}

func (s *Scanner) collectSkillRoots() []skillRoot {
	var roots []skillRoot
	seen := map[string]bool{}
	add := func(r skillRoot) {
		if r.Path == "" || seen[r.Path] || !isDir(r.Path) {
			return
		}
		seen[r.Path] = true
		roots = append(roots, r)
	}
	for _, d := range skillDirsHome {
		add(skillRoot{s.home(filepath.FromSlash(d.Rel)), d.Tool, d.Scope, d.Source})
	}
	add(skillRoot{filepath.Join(s.managedDirClaude(), ".claude", "skills"), "Claude Code", "system", "managed settings folder (enterprise skills)"})
	if s.cfg.OS != "windows" {
		add(skillRoot{s.sys("etc/codex/skills"), "Codex CLI", "system", "admin skills (/etc/codex/skills)"})
	}
	// skills/ folders the home walk met (project .claude/skills, .cursor/skills, .agents/skills...)
	wr := append([]string(nil), s.walk.skillRoots...)
	sort.Strings(wr)
	for _, p := range wr {
		scope := "project"
		if !s.underHome(p) {
			scope = "unknown"
		}
		add(skillRoot{p, skillToolFor(filepath.Base(filepath.Dir(p))), scope, ""})
	}
	for _, r := range s.pluginSkillRoots() {
		add(r)
	}
	return roots
}

// pluginSkillRoots finds the skills/ folders of installed Claude Code plugins. They sit deeper
// than the home walk goes (~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/skills), so this
// is a small bounded walk of that one folder only.
func (s *Scanner) pluginSkillRoots() []skillRoot {
	base := s.home(".claude", "plugins")
	if s.homeBad || !isDir(base) || !s.guardDir(base) {
		return nil
	}
	var out []skillRoot
	baseDepth := strings.Count(filepath.Clean(base), string(filepath.Separator))
	n := 0
	_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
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
		if !d.IsDir() || p == base {
			return nil
		}
		n++
		if n > 60000 {
			s.rep.Coverage.WalkTruncated = true
			return fs.SkipAll
		}
		name := d.Name()
		switch name {
		case "node_modules", ".git", ".trash", "__pycache__", ".venv", "venv", "data":
			return fs.SkipDir
		}
		if strings.Count(p, string(filepath.Separator))-baseDepth > 8 {
			return fs.SkipDir
		}
		if name == "skills" {
			if len(out) >= maxSkillRoots {
				s.walk.skillCapHit = true
				return fs.SkipAll
			}
			plugin, market := pluginNames(base, p)
			src := "plugin " + plugin
			if market != "" {
				src += " (marketplace " + market + ")"
			}
			out = append(out, skillRoot{p, "Claude Code", "plugin", src})
			return fs.SkipDir
		}
		return nil
	})
	return out
}

// pluginNames derives the plugin and marketplace names from a path under ~/.claude/plugins:
// cache/<marketplace>/<plugin>/<version>/skills or marketplaces/<marketplace>/.../<plugin>/skills.
func pluginNames(base, skillsDir string) (plugin, market string) {
	rel, err := filepath.Rel(base, skillsDir)
	if err != nil {
		return "unknown", ""
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	switch {
	case len(parts) >= 5 && parts[0] == "cache":
		return parts[2], parts[1]
	case len(parts) >= 3 && parts[0] == "marketplaces":
		if len(parts) >= 3 {
			return parts[len(parts)-2], parts[1]
		}
	}
	if len(parts) >= 2 {
		return parts[len(parts)-2], ""
	}
	return "unknown", ""
}

// findSkills lists the skill folders under a root: every folder that holds a SKILL.md, found up to
// three levels down (Cursor allows categories). A root that holds SKILL.md itself is one skill.
func (s *Scanner) findSkills(root string) (skills []string, symlinked int) {
	if isRegular(filepath.Join(root, "SKILL.md")) {
		return []string{root}, 0
	}
	var rec func(dir string, depth int)
	rec = func(dir string, depth int) {
		if depth > 3 || s.cancelled() || len(skills) >= 1000 {
			return
		}
		ents, err := os.ReadDir(dir)
		if !s.readable(err) {
			return
		}
		for _, e := range ents {
			n := e.Name()
			if strings.HasPrefix(n, ".") || n == "node_modules" {
				continue
			}
			p := filepath.Join(dir, n)
			if e.Type()&os.ModeSymlink != 0 {
				symlinked++
				continue
			}
			if !e.IsDir() {
				continue
			}
			if isRegular(filepath.Join(p, "SKILL.md")) {
				skills = append(skills, p)
				continue
			}
			rec(p, depth+1)
		}
	}
	rec(root, 0)
	sort.Strings(skills)
	return skills, symlinked
}

func isRegular(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

var skillSkipDirs = map[string]bool{"node_modules": true, ".git": true, "__pycache__": true, ".venv": true, "venv": true, ".tox": true, ".trash": true}

var scriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true,
	".rb": true, ".pl": true, ".php": true, ".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".lua": true, ".go": true, ".rs": true,
}

var binaryExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".pdf": true, ".zip": true, ".gz": true,
	".tgz": true, ".tar": true, ".bz2": true, ".xz": true, ".7z": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
	".mp3": true, ".mp4": true, ".mov": true, ".wav": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true, ".bin": true,
	".class": true, ".jar": true, ".pyc": true, ".onnx": true, ".safetensors": true, ".gguf": true, ".docx": true, ".xlsx": true, ".pptx": true,
}

// skillSecretExts are the skill file types handed to the secret scan.
var skillSecretExts = map[string]bool{".md": true, ".txt": true, ".sh": true, ".bash": true, ".zsh": true, ".json": true, ".yaml": true, ".yml": true, ".toml": true, ".env": true, ".py": true, ".js": true, ".ts": true, ".rb": true, ".ps1": true, ".ini": true, ".cfg": true, ".conf": true, "": true}

// skillFileList returns the files of one skill folder worth reading (regular files only; symlinks
// are not followed), at most maxSkillFilesEach, at most four levels deep.
func (s *Scanner) skillFileList(dir string) (files []string, skippedBig int) {
	baseDepth := strings.Count(filepath.Clean(dir), string(filepath.Separator))
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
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
		if d.IsDir() {
			if p != dir && (skillSkipDirs[d.Name()] || strings.Count(p, string(filepath.Separator))-baseDepth > 4) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || binaryExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		if len(files) >= maxSkillFilesEach {
			return fs.SkipAll
		}
		if info, err := d.Info(); err == nil && info.Size() > maxSkillFileBytes {
			skippedBig++
			return nil
		}
		files = append(files, p)
		return nil
	})
	sort.Strings(files)
	return files, skippedBig
}

// skillKind decides which content checks apply to a file: scripts get the "script" rules.
func skillKind(path string, head []byte) string {
	if scriptExts[strings.ToLower(filepath.Ext(path))] {
		return kindScript
	}
	if filepath.Ext(path) == "" && bytes.HasPrefix(head, []byte("#!")) {
		return kindScript
	}
	return kindDoc
}

func (s *Scanner) checkSkills() {
	roots := s.collectSkillRoots()
	if s.walk.skillCapHit {
		s.note(fmt.Sprintf("more than %d skill folders were found; only the first %d are inventoried and checked", maxSkillRoots, maxSkillRoots))
	}
	var bytesRead int64
	nSkills, nFlagged, nBig, nLinks := 0, 0, 0, 0
	budgetNote := false
	for _, r := range roots {
		if s.cancelled() {
			break
		}
		if s.isProtectedPath(r.Path) || !s.guardDir(r.Path) {
			continue
		}
		skills, links := s.findSkills(r.Path)
		nLinks += links
		var names []string
		for _, sk := range skills {
			names = append(names, filepath.Base(sk))
		}
		s.addAsset(model.AgentAsset{Type: model.AssetSkillFolder, Path: s.display(r.Path), Tool: r.Tool, Scope: r.Scope, Source: r.Source, Items: len(skills), Names: capNames(names, 40)})
		for _, sk := range skills {
			if s.cancelled() {
				break
			}
			if nSkills >= maxSkillsTotal {
				s.note(fmt.Sprintf("skill check stopped after %d skill folders", maxSkillsTotal))
				return
			}
			nSkills++
			files, big := s.skillFileList(sk)
			nBig += big
			flagged := 0
			supplyFlagged := map[string]bool{} // v0.2.9: files flagged by the supply-chain checks
			poisonFlagged := map[string]bool{}
			for _, f := range files {
				if bytesRead > maxSkillTotalBytes {
					if !budgetNote {
						budgetNote = true
						s.note("skill content checks stopped after reading the byte budget; remaining skill files were not read")
					}
					break
				}
				b, err := s.readFileGuarded(f)
				if err != nil {
					continue
				}
				bytesRead += int64(len(b))
				head := b
				if len(head) > 8192 {
					head = head[:8192]
				}
				if bytes.IndexByte(head, 0) >= 0 {
					continue // binary
				}
				if skillSecretExts[strings.ToLower(filepath.Ext(f))] && len(s.walk.skillFiles) < maxSkillSecretScan {
					s.walk.skillFiles = append(s.walk.skillFiles, f)
				}
				text := string(b)
				// v0.2.9: encoded PowerShell loaders and credential/wallet/session theft in skill files.
				if s.addSkillSupplyFindings(r, sk, f, text) {
					supplyFlagged[f] = true
				}
				ph := poisonScanKind(text, skillKind(f, head), !isLockfileName(filepath.Base(f)))
				// Same bar as rules files: strong signals only (weight >= 2) or an encoded blob.
				if ph.weight < 2 && !ph.notable {
					continue
				}
				flagged++
				poisonFlagged[f] = true
				if flagged > maxFindingsPerSkill {
					continue
				}
				s.addSkillFinding(r, sk, f, ph)
			}
			// a file listed by both checks counts once
			for f := range supplyFlagged {
				if !poisonFlagged[f] {
					flagged++
				}
			}
			if flagged > maxFindingsPerSkill {
				s.note(fmt.Sprintf("skill %q: %d more flagged files were not listed individually", filepath.Base(sk), flagged-maxFindingsPerSkill))
			}
			if flagged > 0 {
				nFlagged++
			}
		}
	}
	if nBig > 0 {
		s.note(fmt.Sprintf("%d skill file(s) larger than %d KB were not content-checked", nBig, maxSkillFileBytes>>10))
	}
	if nLinks > 0 {
		s.note(fmt.Sprintf("%d symlinked skill folder(s) were listed by the OS but not followed", nLinks))
	}
}

func (s *Scanner) addSkillFinding(r skillRoot, skillDir, file string, ph poisonResult) {
	d := s.display(file)
	name := filepath.Base(skillDir)
	where := fmt.Sprintf("skill folder %s (tool: %s, scope: %s)", s.display(skillDir), r.Tool, r.Scope)
	if r.Source != "" {
		where = fmt.Sprintf("skill folder %s (tool: %s, scope: %s, source: %s)", s.display(skillDir), r.Tool, r.Scope, r.Source)
	}
	s.add(model.Finding{
		Rule: "skill.injection", Check: "skills", Severity: poisonSeverity(ph),
		Title: fmt.Sprintf("Suspicious content in AI skill %q (%s)", name, filepath.Base(file)), Path: d,
		Evidence: append([]string{where}, ph.evidence...),
		Impact:   "A skill is a set of instructions plus scripts that an AI agent loads and follows with your privileges. Hidden Unicode, injected instructions, commands that download and run code, links that send data out, or large encoded blobs inside a skill can make the agent leak files, run attacker code or hide what it did.",
		Fix:      "Review the skill file in a Unicode-aware viewer, delete the skill if you cannot vouch for its source, reinstall only from a publisher you trust and pin the version, and remove download-and-run commands and encoded blobs.",
		Key:      "skill|" + d,
	})
}
