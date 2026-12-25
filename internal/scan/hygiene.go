package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

var (
	ollamaHostRe    = regexp.MustCompile(`(?m)^[^#\n]*(?:^|[^$\w])OLLAMA_HOST["']?\s*[=:]\s*["']?([^"'\s<]+)|^\s*set\s+(?:-\w+\s+)*OLLAMA_HOST\s+(\S+)`)
	ollamaPlistRe   = regexp.MustCompile(`OLLAMA_HOST</key>\s*<string>([^<]+)</string>`)
	ollamaOriginsRe = regexp.MustCompile(`(?m)^[^#\n]*(?:^|[^$\w])OLLAMA_ORIGINS["']?\s*[=:]\s*["']?([^"'\s<]+)`)
)

// ollamaHostExposed reports whether an OLLAMA_HOST value binds beyond loopback.
func ollamaHostExposed(v string) bool {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "http://"), "https://")
	if v == "" {
		return false
	}
	host := v
	if strings.HasPrefix(v, "[") { // [::]:11434
		if i := strings.Index(v, "]"); i > 0 {
			host = v[1:i]
		}
	} else if i := strings.LastIndex(v, ":"); i >= 0 && strings.Count(v, ":") == 1 {
		host = v[:i]
	}
	if host == "" { // ":11434" binds all interfaces
		return true
	}
	return Scope(host) != "loopback"
}

func (s *Scanner) checkHygiene() {
	type src struct{ where, value string }
	var hosts, origins []src
	if v := s.cfg.Env("OLLAMA_HOST"); v != "" {
		hosts = append(hosts, src{"environment of the scanning process", v})
	}
	if v := s.cfg.Env("OLLAMA_ORIGINS"); v != "" {
		origins = append(origins, src{"environment of the scanning process", v})
	}
	files := []string{s.home(".zshrc"), s.home(".zshenv"), s.home(".zprofile"), s.home(".bashrc"), s.home(".bash_profile"), s.home(".profile"), s.home(".config/fish/config.fish"), s.home(".config/environment.d/ollama.conf"),
		s.sys("/etc/environment"), s.sys("/etc/systemd/system/ollama.service"), s.sys("/lib/systemd/system/ollama.service"), s.sys("/usr/lib/systemd/system/ollama.service")}
	for _, pat := range []string{s.sys("/etc/systemd/system/ollama.service.d/*.conf"), s.home("Library/LaunchAgents/*.plist"), s.sys("/Library/LaunchDaemons/*.plist")} {
		m, _ := filepath.Glob(pat)
		files = append(files, m...)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			s.readable(err)
			continue
		}
		txt := string(b)
		if !strings.Contains(txt, "OLLAMA_") {
			continue
		}
		for _, m := range ollamaHostRe.FindAllStringSubmatch(txt, -1) {
			v := m[1]
			if v == "" {
				v = m[2]
			}
			hosts = append(hosts, src{s.display(f) + ":" + fmt.Sprint(s.lineOf(txt, m[0])), v})
		}
		for _, m := range ollamaPlistRe.FindAllStringSubmatch(txt, -1) {
			hosts = append(hosts, src{s.display(f), m[1]})
		}
		for _, m := range ollamaOriginsRe.FindAllStringSubmatch(txt, -1) {
			origins = append(origins, src{s.display(f), m[1]})
		}
	}
	for _, h := range hosts {
		if ollamaHostExposed(h.value) {
			s.add(model.Finding{
				Rule: "hygiene.ollama-host", Check: "hygiene", Severity: model.High,
				Title:    "OLLAMA_HOST binds Ollama to all/non-loopback interfaces",
				Path:     h.where,
				Evidence: []string{"OLLAMA_HOST=" + h.value + " (set in " + h.where + ")"},
				Impact:   "Ollama has no authentication. With this setting, anyone who can reach the machine can run models, read/delete models and prompts, and exploit server-side bugs.",
				Fix:      "Set OLLAMA_HOST=127.0.0.1:11434 (or remove the variable). If remote use is required, use a VPN or an authenticating reverse proxy.",
				Key:      "ollama-host|" + h.where,
			})
		}
	}
	for _, o := range origins {
		if strings.Contains(o.value, "*") {
			s.add(model.Finding{
				Rule: "hygiene.ollama-origins", Check: "hygiene", Severity: model.Medium,
				Title:    "OLLAMA_ORIGINS allows any website to call the local Ollama API",
				Path:     o.where,
				Evidence: []string{"OLLAMA_ORIGINS=" + o.value + " (set in " + o.where + ")"},
				Impact:   "Any web page you visit can send requests to your local Ollama (CORS wildcard), enabling drive-by use of your models and exploitation of server bugs.",
				Fix:      "Restrict OLLAMA_ORIGINS to the specific origins you need, or leave it unset.",
				Key:      "ollama-origins|" + o.where,
			})
		}
	}

	// model directory permissions
	dirs := map[string]bool{}
	if v := s.cfg.Env("OLLAMA_MODELS"); v != "" {
		dirs[v] = true
	}
	for _, d := range []string{s.home(".ollama/models"), s.sys("/usr/share/ollama/.ollama/models"), s.sys("/var/lib/ollama/models")} {
		dirs[d] = true
	}
	for _, d := range sortedKeys(dirs) {
		if !isDir(d) {
			continue
		}
		s.checkModelDir(d)
	}
}

func (s *Scanner) checkModelDir(dir string) {
	var bad []string
	check := func(p string) {
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return
		}
		m := st.Mode()
		if s.cfg.OS != "windows" && m.Perm()&0o002 != 0 && m&os.ModeSticky == 0 {
			bad = append(bad, fmt.Sprintf("%s mode %04o (world-writable)", s.display(p), m.Perm()))
		}
	}
	check(dir)
	check(filepath.Dir(dir))
	for _, sub := range []string{"blobs", "manifests"} {
		check(filepath.Join(dir, sub))
	}
	if ents, err := os.ReadDir(filepath.Join(dir, "blobs")); err == nil {
		for i, e := range ents {
			if i > 300 {
				break
			}
			check(filepath.Join(dir, "blobs", e.Name()))
		}
	}
	if len(bad) > 0 {
		s.add(model.Finding{
			Rule: "hygiene.ollama-models-writable", Check: "hygiene", Severity: model.High,
			Title:    "Ollama model directory is writable by any local user",
			Path:     s.display(dir),
			Evidence: limit(bad, 6),
			Impact:   "Any local user or process can swap model weights/manifests (model poisoning or backdoored models) or fill the disk. Models are loaded and executed by the Ollama service.",
			Fix:      "chmod -R go-w " + s.display(dir) + " and make sure it is owned by the user/service that runs Ollama.",
			Key:      "ollama-models|" + dir,
		})
	}
	// third-party registries
	mf := filepath.Join(dir, "manifests")
	hosts, err := os.ReadDir(mf)
	if err != nil {
		return
	}
	var odd []string
	for _, h := range hosts {
		if h.IsDir() && h.Name() != "registry.ollama.ai" {
			odd = append(odd, h.Name())
		}
	}
	sort.Strings(odd)
	if len(odd) > 0 {
		s.add(model.Finding{
			Rule: "hygiene.ollama-third-party-registry", Check: "hygiene", Severity: model.Low,
			Title:    "Ollama models pulled from non-default registries",
			Path:     s.display(mf),
			Evidence: []string{"registries: " + strings.Join(odd, ", ")},
			Impact:   "Models from unvetted sources can be backdoored or contain unsafe templates. Provenance of these models is unknown to this scan.",
			Fix:      "Confirm the publisher of each model (hf.co repos in particular) and remove models you cannot vouch for (ollama rm <model>).",
			Key:      "ollama-registry|" + dir,
		})
	}
}
