package scan

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"snuglai-scan/internal/model"
)

type imageDef struct {
	Re      *regexp.Regexp
	ID      string // service id used by the listener check ("" if none)
	Name    string
	Product string // vuln-table key
}

var imageDefs = []imageDef{
	{regexp.MustCompile(`open-webui`), "open-webui", "Open WebUI", "open-webui"},
	{regexp.MustCompile(`(^|/)ollama(/ollama)?$`), "ollama", "Ollama", "ollama"},
	{regexp.MustCompile(`litellm`), "litellm", "LiteLLM", "litellm"},
	{regexp.MustCompile(`langflow`), "langflow", "Langflow", "langflow"},
	{regexp.MustCompile(`vllm`), "vllm", "vLLM", "vllm"},
	{regexp.MustCompile(`comfyui`), "comfyui", "ComfyUI", ""},
	{regexp.MustCompile(`llama[.\-_]?cpp`), "", "llama.cpp server", ""},
	{regexp.MustCompile(`text-generation-inference`), "", "Hugging Face TGI", ""},
	{regexp.MustCompile(`text-generation-webui`), "", "text-generation-webui", ""},
	{regexp.MustCompile(`localai`), "", "LocalAI", ""},
	{regexp.MustCompile(`flowise`), "", "Flowise", ""},
	{regexp.MustCompile(`anythingllm`), "", "AnythingLLM", ""},
	{regexp.MustCompile(`librechat`), "librechat", "LibreChat", "librechat"},
	{regexp.MustCompile(`invokeai`), "", "InvokeAI", ""},
	{regexp.MustCompile(`tabbyml|/tabby$`), "", "Tabby", ""},
	{regexp.MustCompile(`lobe-?chat`), "", "LobeChat", ""},
	{regexp.MustCompile(`dify-(api|web|agent)`), "dify", "Dify", "dify"},
	{regexp.MustCompile(`(^|/)dify`), "", "Dify", ""},
	{regexp.MustCompile(`privategpt`), "", "PrivateGPT", ""},
	{regexp.MustCompile(`nextchat|chatgpt-next-web`), "", "NextChat", ""},
	{regexp.MustCompile(`llm-d-router|llm-d/llm-d-router`), "llm-d-router", "llm-d-router", "llm-d-router"},
	{regexp.MustCompile(`jupyter-mcp-server`), "jupyter-mcp-server", "jupyter-mcp-server", "jupyter-mcp-server"},
	{regexp.MustCompile(`guaardvark/guaardvark-web`), "guaardvark", "Guaardvark web UI", ""},
	{regexp.MustCompile(`guaardvark`), "guaardvark", "Guaardvark", "guaardvark"},
}

// splitImage splits "ghcr.io/org/name:tag@sha256:..." into repo, tag, digest.
func splitImage(ref string) (repo, tag, digest string) {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		digest = ref[i+1:]
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		tag = ref[i+1:]
		ref = ref[:i]
	}
	return ref, tag, digest
}

var hasDigit = regexp.MustCompile(`\d`)

// IsFloatingTag reports whether an image reference can change under you:
// no tag, :latest, :main, :nightly, :cuda ... (any tag without a version number) and no digest pin.
func IsFloatingTag(tag, digest string) bool {
	if digest != "" {
		return false
	}
	return tag == "" || !hasDigit.MatchString(tag)
}

func matchImage(repo string) *imageDef {
	l := strings.ToLower(repo)
	for i := range imageDefs {
		if imageDefs[i].Re.MatchString(l) {
			return &imageDefs[i]
		}
	}
	return nil
}

var (
	portMapRe  = regexp.MustCompile(`(?:(?:\[[^\]]*\]|[0-9.*:]+?):)?(\d+)(?:-\d+)?->\d+(?:-\d+)?/tcp`)
	composeImg = regexp.MustCompile(`(?m)^\s*(?:-\s*)?image:\s*["']?([^\s"'#]+)`)
	// semverTag also accepts the "main-" prefix LiteLLM uses on release tags (main-v1.108.9).
	semverTag = regexp.MustCompile(`^(?:main-)?v?(\d+\.\d+(?:\.\d+)?)`)
)

func (s *Scanner) dockerPS() (string, error) {
	if s.cfg.Docker != nil {
		return s.cfg.Docker()
	}
	if s.cfg.SysRoot != "/" {
		return "", fmt.Errorf("skipped (alternate sysroot)")
	}
	cands := []string{"docker"}
	for _, p := range []string{"/usr/local/bin/docker", "/opt/homebrew/bin/docker", "/usr/bin/docker", "/Applications/Docker.app/Contents/Resources/bin/docker", s.home(".docker/bin/docker"), s.home(".orbstack/bin/docker"), s.home(".rd/bin/docker")} {
		cands = append(cands, p)
	}
	for _, c := range cands {
		bin, err := exec.LookPath(c)
		if err != nil {
			continue
		}
		out, err := runCmd(bin, "ps", "--format", "{{.Image}}|{{.Names}}|{{.Ports}}")
		return out, err
	}
	return "", fmt.Errorf("docker CLI not found")
}

// checkContainers lists AI container images from `docker ps` (read-only) and compose files,
// and flags images on floating tags.
func (s *Scanner) checkContainers() {
	s.ctrPorts = map[int]string{}
	type entry struct {
		c       model.Container
		sources []string
		names   []string
	}
	byRef := map[string]*entry{}
	var order []string
	add := func(ref, name, source string, ports []int) {
		repo, tag, digest := splitImage(ref)
		def := matchImage(repo)
		if def == nil {
			return
		}
		shown := tag
		if digest != "" {
			shown = "@" + digest[:min(len(digest), 19)]
		}
		key := repo + ":" + shown
		e := byRef[key]
		if e == nil {
			e = &entry{c: model.Container{Image: repo, Tag: shown, Product: def.Name, Floating: IsFloatingTag(tag, digest), Source: source}}
			if shown == "" {
				e.c.Tag = "(none, implies latest)"
			}
			byRef[key] = e
			order = append(order, key)
		}
		e.sources = append(e.sources, source)
		if name != "" {
			e.names = append(e.names, name)
		}
		for _, p := range ports {
			e.c.Ports = append(e.c.Ports, p)
			if def.ID != "" {
				s.ctrPorts[p] = def.ID
			}
		}
		if m := semverTag.FindStringSubmatch(tag); m != nil && def.Product != "" {
			s.observe(def.Product, m[1], "container image tag "+repo+":"+tag, false)
		}
		if name != "" {
			e.c.Name = strings.Join(dedupe(e.names), ", ")
		}
	}

	if !s.cfg.NoDocker {
		out, err := s.dockerPS()
		if err != nil && strings.TrimSpace(out) == "" {
			s.note("docker not queried: " + firstLine(err.Error()) + " (compose files are still checked)")
		}
		for _, ln := range strings.Split(out, "\n") {
			f := strings.SplitN(strings.TrimSpace(ln), "|", 3)
			if len(f) < 2 || f[0] == "" {
				continue
			}
			var ports []int
			if len(f) == 3 {
				for _, m := range portMapRe.FindAllStringSubmatch(f[2], -1) {
					if n, err := strconv.Atoi(m[1]); err == nil {
						ports = append(ports, n)
					}
				}
			}
			add(f[0], f[1], "running container (docker ps)", ports)
		}
	}
	for _, p := range s.walk.composeFiles {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, m := range composeImg.FindAllStringSubmatch(string(b), -1) {
			if strings.Contains(m[1], "${") {
				continue
			}
			add(m[1], "", "compose file "+s.display(p), nil)
		}
	}

	sort.Strings(order)
	for _, key := range order {
		e := byRef[key]
		e.c.Ports = uniqueInts(e.c.Ports)
		e.c.Source = strings.Join(dedupe(e.sources), "; ")
		s.rep.Inventory.Containers = append(s.rep.Inventory.Containers, e.c)
		img := e.c.Image
		if e.c.Tag != "" && !strings.HasPrefix(e.c.Tag, "(") {
			img += ":" + e.c.Tag
		}
		ev := []string{"image: " + img, "used by: " + e.c.Source}
		if e.c.Name != "" {
			ev = append(ev, "container name(s): "+e.c.Name)
		}
		if len(e.c.Ports) > 0 {
			ev = append(ev, fmt.Sprintf("published host port(s): %v", e.c.Ports))
		}
		f := model.Finding{Rule: "docker.ai-image", Check: "containers", Path: e.c.Image, Evidence: ev, Key: "docker|" + key}
		if e.c.Floating {
			f.Severity = model.Low
			f.Rule = "docker.floating-tag"
			f.Title = fmt.Sprintf("AI container image on a floating tag: %s", img)
			f.Evidence = append(f.Evidence, "tag has no version number, so it moves whenever the publisher pushes a new build")
			f.Impact = "A floating tag (:latest, :main, none) changes whenever the image is re-pulled or the container is recreated. You cannot tell which version (and which known vulnerabilities) you are running, and a compromised or broken upstream build is deployed automatically."
			f.Fix = "Pin the image to a version tag (for example " + pinExampleImage(e.c.Image) + ") or, better, to a digest (image@sha256:...), and upgrade deliberately after reading release notes."
		} else {
			f.Severity = model.Info
			f.Title = fmt.Sprintf("AI container image: %s", img)
			f.Impact = "Inventory item. AI containers often publish ports on all interfaces by default."
			f.Fix = "Keep the image version current, and publish its port on 127.0.0.1 only unless it must be reachable."
		}
		s.add(f)
	}
}

func pinExampleImage(repo string) string { return repo + ":<version>" }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func uniqueInts(in []int) []int {
	m := map[int]bool{}
	var out []int
	for _, n := range in {
		if !m[n] {
			m[n] = true
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}
