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
	"snuglai-scan/internal/redact"
)

const (
	maxSecretFile    = 1 << 20  // 1 MiB for ordinary files
	maxHistoryFile   = 16 << 20 // shell histories can be large
	maxAILogFile     = 8 << 20
	maxTotalBytes    = 400 << 20
	maxConfigDirHits = 3000
)

type target struct {
	Path string
	Kind string // history | dotfile | env | config | ai-log
}

var historyFiles = []string{".bash_history", ".zsh_history", ".zhistory", ".history", ".sh_history", ".python_history", ".node_repl_history", ".psql_history", ".mysql_history", ".local/share/fish/fish_history", ".local/share/powershell/PSReadLine/ConsoleHost_history.txt", ".lesshst"}

var explicitConfigFiles = []string{
	".cache/huggingface/token", ".huggingface/token", ".config/openai/api_key", ".openai/api_key", ".anthropic/api_key",
	".config/litellm/config.yaml", ".config/io.datasette.llm/keys.json", ".netrc", ".npmrc", ".pypirc", ".aider.conf.yml", ".aider.env", ".continue/config.json", ".continue/config.yaml",
	".claude.json", ".codex/auth.json", ".codex/config.toml", ".gemini/.env", ".gemini/settings.json", ".cursor/mcp.json", ".codeium/config.json",
	".config/gh/hosts.yml", ".ollama/config.json", ".git-credentials", ".config/git/credentials",
}

var aiDirs = []string{".claude", ".codex", ".continue", ".codeium", ".cursor", ".gemini", ".aider", ".huggingface", ".openai", ".anthropic", ".config/openai", ".config/anthropic", ".config/zed", ".config/litellm", ".lmstudio/.internal", ".open-webui", ".langflow"}

var skipConfigDirs = map[string]bool{
	"node_modules": true, ".git": true, "extensions": true, "gpucache": true, "cacheddata": true, "indexeddb": true,
	"local storage": true, "session storage": true, "workspacestorage": true, "service worker": true, "blob_storage": true,
	"crashpad": true, "google-chrome": true, "chromium": true, "bravesoftware": true, "microsoft-edge": true, "slack": true,
	"discord": true, "spotify": true, "firefox": true, "mozilla": true, "dconf": true, "pulse": true, "google": true, "microsoft": true,
	"chrome": true, "libreoffice": true, "gtk-3.0": true, "gtk-4.0": true, "fontconfig": true, "snap": true, "vendor": true, "models": true, "blobs": true,
}

var textExts = map[string]bool{
	".json": true, ".jsonl": true, ".yaml": true, ".yml": true, ".toml": true, ".env": true, ".ini": true, ".conf": true,
	".cfg": true, ".txt": true, ".sh": true, ".zsh": true, ".bash": true, ".md": true, ".log": true, ".properties": true, "": true, ".plist": true,
}

var prefilter = []string{"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "aws_secret", "AWS_SECRET", "hf_", "AIza", "gsk_", "r8_", "xai-", "pplx-", "KEY", "key", "TOKEN", "token", "Key", "Token"}

func (s *Scanner) checkSecrets() {
	var targets []target
	seen := map[string]bool{}
	add := func(p, kind string) {
		if !seen[p] {
			seen[p] = true
			targets = append(targets, target{p, kind})
		}
	}
	for _, h := range historyFiles {
		if p := s.home(h); exists(p) {
			add(p, "history")
		}
	}
	if s.homeBad {
		// the home directory could not be opened in time: skip every home-level listing
	} else if ents, err := os.ReadDir(s.cfg.Home); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() && strings.HasPrefix(e.Name(), ".") {
				switch e.Name() {
				case ".DS_Store", ".CFUserTextEncoding", ".lesshst", ".viminfo", ".zcompdump":
					continue
				}
				if strings.HasPrefix(e.Name(), ".zcompdump") {
					continue
				}
				add(filepath.Join(s.cfg.Home, e.Name()), "dotfile")
			}
		}
	} else {
		s.readable(err)
	}
	for _, f := range explicitConfigFiles {
		if p := s.home(f); exists(p) {
			add(p, "config")
		}
	}
	for _, p := range s.walk.envFiles {
		add(p, "env")
	}
	for _, p := range s.walk.mcpFiles {
		add(p, "config")
	}
	// AI tool directories (configs, transcripts, shell snapshots)
	for _, d := range aiDirs {
		s.collectDir(s.home(d), 4, 400, "ai-log", add)
	}
	// generic ~/.config and the app-support directories of AI editors/clients
	s.collectDir(s.home(".config"), 3, maxConfigDirHits, "config", add)
	for _, d := range []string{"Library/Application Support/Claude", "Library/Application Support/Cursor/User", "Library/Application Support/Code/User", "Library/Application Support/Windsurf/User", "Library/Application Support/Continue", "AppData/Roaming/Claude", "AppData/Roaming/Code/User", "AppData/Roaming/Cursor/User"} {
		s.collectDir(s.home(d), 3, 500, "config", add)
	}
	// text files inside agent skill folders (found by the skills check; already-listed files keep their kind)
	for _, p := range s.walk.skillFiles {
		add(p, "skill")
	}
	for _, t := range targets {
		if s.cancelled() {
			break
		}
		if s.byte > maxTotalBytes {
			s.rep.Coverage.WalkTruncated = true
			s.note("secret scan stopped after reading the byte budget")
			break
		}
		s.scanFile(t)
	}
}

func (s *Scanner) collectDir(root string, maxDepth, maxFiles int, kind string, add func(string, string)) {
	if s.homeBad || s.isProtectedPath(root) || !isDir(root) || !s.guardDir(root) {
		return
	}
	n := 0
	base := strings.Count(filepath.Clean(root), string(filepath.Separator))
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
		if d.IsDir() {
			if p == root {
				return nil
			}
			ln := strings.ToLower(d.Name())
			if skipConfigDirs[ln] || strings.Contains(ln, "cache") || strings.HasSuffix(ln, ".app") {
				return fs.SkipDir
			}
			if strings.Count(p, string(filepath.Separator))-base > maxDepth {
				return fs.SkipDir
			}
			if !s.guardDir(p) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !textExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		if n >= maxFiles {
			return fs.SkipAll
		}
		n++
		k := kind
		if kind == "ai-log" && !strings.Contains(strings.ToLower(filepath.Ext(d.Name())), "log") && strings.ToLower(filepath.Ext(d.Name())) != ".jsonl" && !strings.Contains(p, "shell-snapshots") {
			k = "config"
		}
		add(p, k)
		return nil
	})
}

var kindDesc = map[string]string{
	"history": "shell/REPL history",
	"dotfile": "a home-directory dotfile",
	"env":     "a .env file",
	"config":  "a configuration file",
	"ai-log":  "an AI tool transcript/log/snapshot",
	"skill":   "an AI skill file",
}

var kindImpact = map[string]string{
	"history": "Anyone who can read your history (other users, backups, malware, an AI agent with file access) can copy the key. Keys typed on a command line also appear in process listings.",
	"dotfile": "Keys in shell startup files are exported to every process you launch (including AI agents and npm/pip scripts), and are often synced to dotfile repos or backups.",
	"env":     "Plaintext .env files are routinely committed to git, copied into containers, or read by tools and agents running in the folder.",
	"config":  "Plaintext keys in config files are readable by any process running as you and are frequently swept up in backups and sync services.",
	"skill":   "Skill files are loaded by AI agents and are often shared, synced or committed; a key inside one travels with the skill and is read by every agent that loads it.",
	"ai-log":  "AI tools store transcripts and snapshots indefinitely. A key pasted into a chat or exported in a captured shell environment stays on disk and can be read by other tools or malware.",
}

func (s *Scanner) scanFile(t target) {
	st, err := os.Lstat(t.Path)
	if !s.readable(err) || !st.Mode().IsRegular() {
		return
	}
	limit := int64(maxSecretFile)
	switch t.Kind {
	case "history":
		limit = maxHistoryFile
	case "ai-log":
		limit = maxAILogFile
	}
	if st.Size() == 0 || st.Size() > limit {
		if st.Size() > limit {
			s.note(fmt.Sprintf("skipped %s (%d MB > size limit)", s.display(t.Path), st.Size()>>20))
		}
		return
	}
	b, err := s.readFileGuarded(t.Path)
	if !s.readable(err) {
		return
	}
	s.byte += int64(len(b))
	s.rep.Coverage.FilesScanned++
	head := b
	if len(head) > 512 {
		head = head[:512]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return
	}
	if !containsAny(string(b), prefilter) {
		return
	}
	type hit struct {
		m     redact.Match
		lines []int
	}
	hits := map[string]*hit{}
	var order []string
	lineNo := 0
	for _, line := range strings.Split(string(b), "\n") {
		lineNo++
		if len(line) < 12 {
			continue
		}
		for _, m := range redact.Find(line) {
			h := hits[m.ID]
			if h == nil {
				h = &hit{m: m}
				hits[m.ID] = h
				order = append(order, m.ID)
			}
			if len(h.lines) < 10 {
				h.lines = append(h.lines, lineNo)
			}
		}
	}
	if len(hits) == 0 {
		return
	}
	disp := s.display(t.Path)
	sev, permEv := s.secretPerm(t.Path)
	sort.Strings(order)
	for _, id := range order {
		h := hits[id]
		ev := []string{fmt.Sprintf("%s: %s", h.m.Name, h.m.Fingerprint), "location: " + disp + ", line(s) " + joinInts(h.lines), "found in " + kindDesc[t.Kind]}
		ev = append(ev, permEv...)
		s.add(model.Finding{
			Rule: "secret." + h.m.Provider, Check: "secrets", Severity: sev,
			Title: fmt.Sprintf("%s stored in plaintext (%s)", h.m.Name, kindDesc[t.Kind]),
			Path:  disp, Lines: h.lines, Evidence: ev,
			Impact: kindImpact[t.Kind] + " Key validity was NOT tested (no network calls are made); assume it is live.",
			Fix:    secretFix(t.Kind),
			Key:    "secret|" + disp + "|" + id,
		})
	}
}

// permSeverity decides how severe a plaintext key is given the permissions of its file and of
// the directory that holds it. A key stays High unless the file is owner-only (no group/other
// read) AND its parent directory is not group/other-writable (so nobody else can read the file or
// swap it out); then it is Medium. The evidence lines state the modes and the reason.
//
// Windows: ACLs are not evaluated (that would need platform APIs), so the severity stays High.
func permSeverity(goos string, filePerm, dirPerm fs.FileMode, haveDir bool) (model.Severity, []string) {
	if goos == "windows" {
		return model.High, []string{"file permissions (ACLs) are not evaluated on Windows, so severity stays High"}
	}
	filePerm, dirPerm = filePerm.Perm(), dirPerm.Perm()
	switch {
	case filePerm&0o004 != 0:
		return model.High, []string{fmt.Sprintf("file mode %04o: readable by every local user", filePerm)}
	case filePerm&0o040 != 0:
		return model.High, []string{fmt.Sprintf("file mode %04o: readable by other members of the file's group", filePerm)}
	case !haveDir:
		return model.High, []string{fmt.Sprintf("file mode %04o is owner-only, but the parent directory could not be checked, so severity stays High", filePerm)}
	case dirPerm&0o022 != 0:
		return model.High, []string{fmt.Sprintf("file mode %04o is owner-only, but its directory (mode %04o) is writable by group/other, so another user could replace the file; severity stays High", filePerm, dirPerm)}
	}
	return model.Medium, []string{fmt.Sprintf("file mode %04o (owner-only) in a directory with mode %04o (not writable by group/other): severity lowered from High to Medium because other local users cannot read or replace this file. The key is still plaintext: any process running as you, backups and AI agents with file access can read it, so rotate it and move it to a secrets manager", filePerm, dirPerm)}
}

// secretPerm stats a file (a real path) and its parent directory and applies permSeverity.
func (s *Scanner) secretPerm(path string) (model.Severity, []string) {
	if s.cfg.OS == "windows" {
		return permSeverity("windows", 0, 0, false)
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink != 0 {
		return model.High, nil
	}
	dst, derr := os.Stat(filepath.Dir(path))
	if derr != nil {
		return permSeverity(s.cfg.OS, st.Mode(), 0, false)
	}
	return permSeverity(s.cfg.OS, st.Mode(), dst.Mode(), true)
}

// realPath turns a display path ("~/x", or a path under --sysroot) back into a filesystem path.
func (s *Scanner) realPath(disp string) string {
	slash := filepath.ToSlash(disp)
	if slash == "~" {
		return s.cfg.Home
	}
	if strings.HasPrefix(slash, "~/") {
		return filepath.Join(s.cfg.Home, filepath.FromSlash(slash[2:]))
	}
	if s.cfg.SysRoot != "/" && strings.HasPrefix(slash, "/") {
		root := strings.TrimSuffix(filepath.ToSlash(s.cfg.SysRoot), "/")
		if slash != root && !strings.HasPrefix(slash, root+"/") {
			return filepath.Join(s.cfg.SysRoot, filepath.FromSlash(strings.TrimPrefix(slash, "/")))
		}
	}
	return disp
}

func secretFix(kind string) string {
	base := "Revoke/rotate the key in the provider console first (assume it is compromised). "
	switch kind {
	case "history":
		return base + "Then delete the matching line(s) from the history file (or the file itself) and stop typing keys on the command line; read them from the OS keychain or a secret manager instead."
	case "ai-log":
		return base + "Then delete the transcript/snapshot containing it and avoid pasting keys into AI tools; use environment references or a secret manager."
	}
	return base + "Then remove it from this file, load it at runtime from the OS keychain or a secret manager, and chmod 600 any file that must hold secrets."
}

func joinInts(in []int) string {
	var p []string
	for _, n := range in {
		p = append(p, fmt.Sprint(n))
	}
	return strings.Join(p, ", ")
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
