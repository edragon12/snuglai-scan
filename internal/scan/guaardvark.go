package scan

import (
	"os"
	"path/filepath"
	"strings"
)

// observeGuaardvarkInstalls records Guaardvark versions from git checkouts.
// The repo-root VERSION file is the product version. The scan never executes
// Guaardvark and never reads .env files, which can hold the API key.
func (s *Scanner) observeGuaardvarkInstalls() {
	candidates := []string{
		s.home("guaardvark"),
		s.home("Guaardvark"),
		s.home("src", "guaardvark"),
		s.home("projects", "guaardvark"),
		s.home("code", "guaardvark"),
	}
	for _, p := range s.walk.composeFiles {
		dir := filepath.Dir(p)
		if composeMentionsGuaardvark(p) {
			candidates = append(candidates, dir)
		}
	}
	for _, p := range s.walk.guaardvarkRoots {
		candidates = append(candidates, p)
	}
	seen := map[string]bool{}
	for _, root := range candidates {
		if root == "" || seen[root] || !isDir(root) {
			continue
		}
		seen[root] = true
		if ver := guaardvarkVersionAt(root); ver != "" {
			s.observe("guaardvark", ver, "Guaardvark checkout "+s.display(root), false)
		}
	}
}

func composeMentionsGuaardvark(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return false
	}
	return strings.Contains(strings.ToLower(string(b)), "guaardvark")
}

func guaardvarkVersionAt(root string) string {
	if !looksLikeGuaardvark(root) {
		return ""
	}
	for _, rel := range []string{"VERSION", "cli/VERSION"} {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || len(b) > 64 {
			continue
		}
		ver := strings.TrimSpace(string(b))
		if semverDir.MatchString(ver) && len(ParseVersion(ver)) > 0 {
			return ver
		}
	}
	return ""
}

func looksLikeGuaardvark(root string) bool {
	if exists(filepath.Join(root, "start.sh")) && (isDir(filepath.Join(root, "backend")) || exists(filepath.Join(root, "VERSION"))) {
		if b, err := os.ReadFile(filepath.Join(root, "VERSION")); err == nil && len(b) <= 64 {
			return true
		}
		if isDir(filepath.Join(root, "backend")) {
			return true
		}
	}
	if exists(filepath.Join(root, "VERSION")) && (exists(filepath.Join(root, "INSTALL.md")) || exists(filepath.Join(root, "start-docker.sh"))) {
		return true
	}
	return strings.Contains(strings.ToLower(filepath.Base(root)), "guaardvark") && exists(filepath.Join(root, "VERSION"))
}

func guaardvarkHealthBody(b []byte) bool {
	m := jsonObj(b)
	if m == nil {
		return false
	}
	if strings.EqualFold(field(m, "name"), "guaardvark") {
		return true
	}
	if strings.EqualFold(field(m, "status"), "ok") && field(m, "version") != "" && (hasKey(m, "uptime_seconds") || hasKey(m, "index_loaded")) {
		return true
	}
	return false
}

func guaardvarkVersionFromHealth(b []byte) string {
	v := field(jsonObj(b), "version")
	if v != "" && len(ParseVersion(v)) > 0 {
		return v
	}
	return ""
}
