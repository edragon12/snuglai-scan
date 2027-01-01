package scan

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"snuglai-scan/internal/model"
)

// RawListener is one listening TCP socket.
type RawListener struct {
	Addr    string
	Port    int
	PID     int
	Process string
	Cmdline string
}

// ---- known services -----------------------------------------------------------

type svcDef struct {
	ID, Name  string
	Product   string   // vuln-table key
	NoAuth    bool     // default install has no authentication
	Ambiguous bool     // port is commonly used by unrelated software
	Hints     []string // process name hints (lower-case substrings)
}

// svcPorts maps port -> candidate services.
var svcPorts = map[int][]svcDef{
	11434: {{ID: "ollama", Name: "Ollama", Product: "ollama", NoAuth: true, Hints: []string{"ollama"}}},
	3000:  {{ID: "open-webui", Name: "Open WebUI", Product: "open-webui", Ambiguous: true, Hints: []string{"open-webui", "open_webui"}}},
	8080:  {{ID: "open-webui", Name: "Open WebUI", Product: "open-webui", Ambiguous: true, Hints: []string{"open-webui", "open_webui"}}},
	7860:  {{ID: "langflow", Name: "Langflow", Product: "langflow", Ambiguous: true, Hints: []string{"langflow"}}, {ID: "gradio", Name: "Gradio app (e.g. text-generation/stable-diffusion UI)", NoAuth: true, Ambiguous: true}},
	8188:  {{ID: "comfyui", Name: "ComfyUI", NoAuth: true, Hints: []string{"comfy"}}},
	1234:  {{ID: "lm-studio", Name: "LM Studio local server", NoAuth: true, Hints: []string{"lm studio", "lmstudio", "lm-studio"}}},
	4000:  {{ID: "litellm", Name: "LiteLLM proxy", Product: "litellm", Ambiguous: true, Hints: []string{"litellm"}}},
	1337:  {{ID: "jan", Name: "Jan local API server", NoAuth: true, Ambiguous: true, Hints: []string{"jan"}}},
	4891:  {{ID: "gpt4all", Name: "GPT4All local API server", NoAuth: true, Hints: []string{"gpt4all"}}},
	8000:  {{ID: "vllm", Name: "vLLM / OpenAI-compatible server", Product: "vllm", NoAuth: true, Ambiguous: true, Hints: []string{"vllm"}}, {ID: "llm-d-router", Name: "llm-d-router pd-sidecar", Product: "llm-d-router", NoAuth: true, Ambiguous: true, Hints: []string{"pd-sidecar", "llm-d-router", "llm-d"}}},
	10100: {{ID: "magnitude", Name: "Magnitude CLI local service", Product: "magnitude", NoAuth: true, Hints: []string{"magnitude"}}},
	3080:  {{ID: "librechat", Name: "LibreChat", Product: "librechat", Ambiguous: true, Hints: []string{"librechat"}}},
	5000:  {{ID: "guaardvark", Name: "Guaardvark", Product: "guaardvark", Ambiguous: true, Hints: []string{"guaardvark"}}},
	5055:  {{ID: "guaardvark", Name: "Guaardvark", Product: "guaardvark", Ambiguous: true, Hints: []string{"guaardvark"}}},
}

// ---- probing ------------------------------------------------------------------

// ---- listing listening sockets --------------------------------------------------

func (s *Scanner) listListeners() ([]RawListener, error) {
	if s.cfg.Listeners != nil {
		return s.cfg.Listeners()
	}
	switch s.cfg.OS {
	case "linux":
		return listLinux(filepath.Join(s.cfg.SysRoot, "proc"))
	case "darwin":
		out, err := runCmd("lsof", lsofListenArgs()...)
		if err != nil && len(out) == 0 {
			out, err = runCmd("lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
		}
		if err == nil || len(out) > 0 {
			ls := parseLsof(out)
			s.enrichListenerNames(ls)
			return ls, nil
		}
		out, err = runCmd("netstat", "-an", "-p", "tcp")
		return parseNetstatBSD(out), err
	case "windows":
		out, err := runCmd("netstat", "-ano", "-p", "TCP")
		return parseNetstatWin(out), err
	}
	return nil, fmt.Errorf("unsupported OS %s", s.cfg.OS)
}

func runCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	return string(b), err
}

func splitHostPort(hp string) (string, int, bool) {
	i := strings.LastIndexAny(hp, ":.")
	if i < 0 {
		return "", 0, false
	}
	p, err := strconv.Atoi(hp[i+1:])
	if err != nil {
		return "", 0, false
	}
	h := strings.Trim(hp[:i], "[]")
	if h == "*" || h == "" {
		h = "0.0.0.0"
	}
	return h, p, true
}

func parseLsof(out string) []RawListener {
	var res []RawListener
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 9 || f[0] == "COMMAND" || !strings.Contains(ln, "LISTEN") {
			continue
		}
		name := f[len(f)-2] // ... NAME (LISTEN)
		if f[len(f)-1] != "(LISTEN)" {
			name = f[len(f)-1]
		}
		h, p, ok := splitHostPort(name)
		if !ok {
			continue
		}
		cmd, pid, ok := lsofCommandPID(f)
		if !ok {
			pid, _ = strconv.Atoi(f[1])
			cmd = unescapeLsof(f[0])
		}
		res = append(res, RawListener{Addr: h, Port: p, PID: pid, Process: cmd})
	}
	return res
}

func unescapeLsof(s string) string { return strings.ReplaceAll(s, `\x20`, " ") }

func parseNetstatBSD(out string) []RawListener {
	var res []RawListener
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || f[len(f)-1] != "LISTEN" {
			continue
		}
		h, p, ok := splitHostPort(f[3])
		if !ok {
			continue
		}
		res = append(res, RawListener{Addr: h, Port: p})
	}
	return res
}

func parseNetstatWin(out string) []RawListener {
	var res []RawListener
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 5 || f[0] != "TCP" || f[3] != "LISTENING" {
			continue
		}
		h, p, ok := splitHostPort(f[1])
		if !ok {
			continue
		}
		pid, _ := strconv.Atoi(f[4])
		res = append(res, RawListener{Addr: h, Port: p, PID: pid})
	}
	return res
}

func hexIP(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return ""
	}
	switch len(b) {
	case 4:
		return net.IPv4(b[3], b[2], b[1], b[0]).String()
	case 16:
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ { // each 32-bit word is little-endian
			for i := 0; i < 4; i++ {
				ip[w*4+i] = b[w*4+3-i]
			}
		}
		return ip.String()
	}
	return ""
}

type procSock struct {
	Addr  string
	Port  int
	Inode string
}

// parseProcNet parses /proc/net/tcp or tcp6 content and returns LISTEN sockets.
func parseProcNet(r io.Reader) []procSock {
	var res []procSock
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		i := strings.LastIndex(f[1], ":")
		if i < 0 {
			continue
		}
		port, err := strconv.ParseInt(f[1][i+1:], 16, 32)
		if err != nil {
			continue
		}
		ip := hexIP(f[1][:i])
		if ip == "" {
			continue
		}
		res = append(res, procSock{ip, int(port), f[9]})
	}
	return res
}

func listLinux(proc string) ([]RawListener, error) {
	var socks []procSock
	var firstErr error
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		fh, err := os.Open(filepath.Join(proc, f))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		socks = append(socks, parseProcNet(fh)...)
		fh.Close()
	}
	if len(socks) == 0 && firstErr != nil {
		return nil, firstErr
	}
	owner := linuxSocketOwners(proc)
	var res []RawListener
	for _, sk := range socks {
		o := owner[sk.Inode]
		name := preferFullProcessName(o.Process, linuxPIDName(proc, o.PID))
		res = append(res, RawListener{Addr: sk.Addr, Port: sk.Port, PID: o.PID, Process: name})
	}
	return res, nil
}

// linuxSocketOwners maps socket inode -> owning process. Best effort: only works
// for the current user's processes unless the scan is root.
func linuxSocketOwners(proc string) map[string]RawListener {
	owner := map[string]RawListener{}
	dirs, err := filepath.Glob(filepath.Join(proc, "[0-9]*", "fd"))
	if err != nil {
		return owner
	}
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			l, err := os.Readlink(filepath.Join(d, e.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			in := strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")
			pidDir := filepath.Dir(d)
			pid, _ := strconv.Atoi(filepath.Base(pidDir))
			comm, _ := os.ReadFile(filepath.Join(pidDir, "comm"))
			owner[in] = RawListener{PID: pid, Process: strings.TrimSpace(string(comm))}
		}
	}
	return owner
}

// ---- classification -----------------------------------------------------------

// Scope classifies a bind address.
func Scope(addr string) string {
	a := strings.ToLower(strings.Trim(addr, "[]"))
	if i := strings.LastIndex(a, "%"); i >= 0 {
		a = a[:i]
	}
	switch a {
	case "0.0.0.0", "::", "", "*":
		return "all-interfaces"
	case "::1", "localhost":
		return "loopback"
	}
	if strings.HasPrefix(a, "::ffff:") {
		a = strings.TrimPrefix(a, "::ffff:")
	}
	if ip := net.ParseIP(a); ip != nil {
		if ip.IsLoopback() {
			return "loopback"
		}
		if ip.IsUnspecified() {
			return "all-interfaces"
		}
	}
	return "interface"
}

func (s *Scanner) checkServices() {
	raw, err := s.listListeners()
	if err != nil && len(raw) == 0 {
		s.note("could not list listening sockets: " + err.Error())
		return
	}
	if s.cfg.Listeners == nil {
		s.fillListenerCmdlines(raw)
		s.enrichListenerNames(raw)
	}
	s.recordAirPlayReceivers(raw)
	type agg struct {
		scope string
		addrs []string
		l     RawListener
	}
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	byPort := map[int]*agg{}
	for _, l := range raw {
		if _, ok := svcPorts[l.Port]; !ok {
			continue
		}
		sc := Scope(l.Addr)
		a := byPort[l.Port]
		if a == nil {
			a = &agg{scope: sc, l: l}
			byPort[l.Port] = a
		}
		if rank[sc] > rank[a.scope] {
			a.scope = sc
		}
		a.addrs = append(a.addrs, l.Addr)
		if a.l.Process == "" {
			a.l = l
		} else if a.l.Cmdline == "" && l.Cmdline != "" {
			a.l.Cmdline = l.Cmdline
		}
	}
	var ports []int
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	prober := s.cfg.Prober
	if prober == nil {
		prober = defaultProber(newProbeClient())
	}
	for _, port := range ports {
		a := byPort[port]
		cands := svcPorts[port]
		var ids []string
		for _, c := range cands {
			ids = append(ids, c.ID)
		}
		if isAirPlayProcess(a.l.Process, a.l.Cmdline) {
			continue
		}
		// 1) identify by process name or command line hint
		var def *svcDef
		conf := "possible"
		if hit := listenerHintsMatch(cands, a.l.Process, a.l.Cmdline); hit != nil {
			def, conf = hit, "likely"
		}
		unrelated := knownUnrelatedOwner(a.l.Process, a.l.Cmdline, cands)
		if def == nil && !cands[0].Ambiguous && !unrelated {
			def, conf = &cands[0], "likely"
		}
		// 1b) published port of a known AI container image
		if cid, ok := s.ctrPorts[port]; ok && conf != "confirmed" && !isAirPlayProcess(a.l.Process, a.l.Cmdline) {
			for i := range cands {
				if cands[i].ID == cid {
					def, conf = &cands[i], "likely"
				}
			}
		}
		// 2) confirm and read the version with a localhost-only probe.
		// Skip the probe when a known non-matching process owns the port.
		version := ""
		if s.cfg.Probe && !unrelated {
			pr := prober(port, ids)
			for _, tl := range pr.Trace {
				if s.cfg.DebugProbe != nil {
					s.cfg.DebugProbe(tl)
				}
			}
			if pr.Service == "" && len(pr.Trace) > 0 {
				s.note(fmt.Sprintf("probe of port %d did not identify a service: %s", port, strings.Join(pr.Trace, " | ")))
			}
			if pr.Service != "" {
				for i := range cands {
					if cands[i].ID == pr.Service {
						def, conf, version = &cands[i], "confirmed", pr.Version
					}
				}
				if pr.Service == "librechat" && len(pr.Config) > 0 {
					s.noteLibreChatProbeConfig(pr.Config)
				}
			}
		}
		// Guaardvark shares ports with macOS AirPlay Receiver and many other
		// listeners. Attribute 5000/5055 only when the owner, command line,
		// container image, or a loopback probe confirms Guaardvark.
		if def != nil && def.ID == "guaardvark" && conf != "confirmed" && listenerHintsMatch(cands, a.l.Process, a.l.Cmdline) == nil {
			if cid, ok := s.ctrPorts[port]; !ok || cid != "guaardvark" {
				def = nil
			}
		}
		if def == nil {
			// Ambiguous ports with a generic or missing owner stay "possible".
			// A known unrelated process must not be guessed from the port alone.
			if unrelated || guaardvarkPort(port) || !cands[0].Ambiguous {
				continue
			}
			def, conf = &cands[0], "possible"
		}
		li := model.Listener{Port: port, Addr: strings.Join(dedupe(a.addrs), ","), Scope: a.scope, Process: a.l.Process, PID: a.l.PID, Confidence: conf, Version: version}
		li.Service = def.Name
		s.rep.Inventory.Listeners = append(s.rep.Inventory.Listeners, li)
		exposed := a.scope != "loopback"
		if version != "" && def.Product != "" {
			s.observe(def.Product, version, fmt.Sprintf("running service on port %d", port), exposed)
		}
		if exposed && def.Product == "guaardvark" {
			s.markProductExposed(def.Product)
		}
		s.addListenerFinding(li, *def, exposed)
		if s.cfg.Probe {
			s.checkOriginNullCORS(port, *def, li)
		}
	}
	s.checkDotsOCRBatchDemo(raw)
	s.checkVibeKanban(raw)
	s.checkUITARSMCP(raw)
	s.checkPulumiMCP(raw)
	s.checkKiloCLIDaemon(raw)
}

// recordAirPlayReceivers labels ControlCenter listeners on 5000/7000 as the
// built-in macOS AirPlay Receiver. All-interfaces binds get an Info note that
// does not affect the score.
func (s *Scanner) recordAirPlayReceivers(raw []RawListener) {
	type agg struct {
		scope string
		addrs []string
		l     RawListener
	}
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	byPort := map[int]*agg{}
	for _, l := range raw {
		if !isAirPlayPort(l.Port) || !isAirPlayProcess(l.Process, l.Cmdline) {
			continue
		}
		sc := Scope(l.Addr)
		a := byPort[l.Port]
		if a == nil {
			a = &agg{scope: sc, l: l}
			byPort[l.Port] = a
		}
		if rank[sc] > rank[a.scope] {
			a.scope = sc
		}
		a.addrs = append(a.addrs, l.Addr)
		if a.l.Process == "" {
			a.l = l
		}
	}
	if len(byPort) == 0 {
		return
	}
	var ports []int
	exposed := false
	for p, a := range byPort {
		ports = append(ports, p)
		li := model.Listener{
			Port: p, Addr: strings.Join(dedupe(a.addrs), ","), Scope: a.scope,
			Process: a.l.Process, PID: a.l.PID, Service: airPlayReceiverName, Confidence: "confirmed",
		}
		s.rep.Inventory.Listeners = append(s.rep.Inventory.Listeners, li)
		if a.scope != "loopback" {
			exposed = true
		}
	}
	sort.Ints(ports)
	if !exposed {
		return
	}
	var portWords []string
	for _, p := range ports {
		portWords = append(portWords, strconv.Itoa(p))
	}
	s.add(model.Finding{
		Rule:     "service.airplay-receiver",
		Check:    "services",
		Severity: model.Info,
		Title:    "macOS AirPlay Receiver is listening on all interfaces (ports " + strings.Join(portWords, ", ") + ")",
		Path:     "tcp/" + strconv.Itoa(ports[0]),
		Evidence: []string{
			"owner: ControlCenter (macOS AirPlay Receiver)",
			"ports: " + strings.Join(portWords, ", "),
			"this is the built-in AirPlay Receiver, not Guaardvark or another AI service",
		},
		Impact: "AirPlay Receiver commonly listens on ports 5000 and 7000 on every Mac where it is enabled. That is expected system behavior and is not scored as an AI risk.",
		Fix:    "No action is required for this scan. To stop AirPlay Receiver, turn it off in System Settings > General > AirDrop & Handoff.",
		Key:    "airplay-receiver",
	})
}

func (s *Scanner) addListenerFinding(li model.Listener, def svcDef, exposed bool) {
	ev := []string{
		fmt.Sprintf("port %d bound to %s (%s)", li.Port, li.Addr, li.Scope),
		"identification: " + li.Confidence,
	}
	if li.Process != "" {
		ev = append(ev, fmt.Sprintf("process: %s (pid %d)", li.Process, li.PID))
	}
	if li.Version != "" {
		ev = append(ev, "version reported by localhost probe: "+li.Version)
	}
	name := def.Name
	if li.Confidence == "possible" && !(exposed && li.Confidence == "possible") {
		name = "possible " + name
	}
	f := model.Finding{Rule: "service." + def.ID, Check: "services", Path: fmt.Sprintf("tcp/%d", li.Port), Evidence: ev, Key: fmt.Sprintf("svc|%d", li.Port)}
	switch {
	case !exposed:
		f.Severity = model.Info
		f.Title = fmt.Sprintf("%s listening on localhost only (port %d)", name, li.Port)
		f.Impact = "Only processes on this machine can reach it. Still, any local process or malicious web page that can reach localhost may talk to an unauthenticated local AI API."
		f.Fix = "No action required if the service is approved. Keep it bound to 127.0.0.1."
	case li.Confidence == "possible":
		f.Severity = model.Low
		f.Title = fmt.Sprintf("Port %d is open to the network and may be %s", li.Port, name)
		f.Impact = "Something is listening on a port commonly used by a local AI service, on all or non-loopback interfaces. It could not be confirmed (run without --no-probe to identify it)."
		f.Fix = "Identify the process (lsof -nP -iTCP:" + strconv.Itoa(li.Port) + " -sTCP:LISTEN) and bind it to 127.0.0.1 or firewall the port if it is an AI service."
	case def.NoAuth:
		f.Severity = model.High
		f.Title = fmt.Sprintf("%s is exposed beyond localhost (port %d)", name, li.Port)
		f.Impact = "This service has no authentication by default. Anyone who can reach the port (LAN, VPN, guest Wi-Fi, or the internet if forwarded) can use your compute, read/steal models and prompts, and trigger server-side bugs."
		f.Fix = bindFix(def.ID, li.Port)
	default:
		f.Severity = model.Medium
		f.Title = fmt.Sprintf("%s is exposed beyond localhost (port %d)", name, li.Port)
		f.Impact = "The service accepts connections from other machines. It supports authentication, but weak or default settings, open sign-up, or unpatched versions make this a common compromise path."
		f.Fix = bindFix(def.ID, li.Port)
	}
	s.add(f)
}

func bindFix(id string, port int) string {
	switch id {
	case "ollama":
		return "Set OLLAMA_HOST=127.0.0.1:11434 (macOS: `launchctl setenv OLLAMA_HOST 127.0.0.1:11434` then restart Ollama; Linux: `systemctl edit ollama` and set Environment=\"OLLAMA_HOST=127.0.0.1:11434\"). If remote access is needed, put an authenticating reverse proxy or VPN in front."
	case "open-webui":
		return "Bind to 127.0.0.1 (`--host 127.0.0.1` / publish the container port as 127.0.0.1:3000:8080), disable open sign-up, enable SSO/strong admin passwords, and front it with an authenticated reverse proxy or VPN."
	case "langflow":
		return "Run with LANGFLOW_HOST=127.0.0.1, enable authentication (LANGFLOW_AUTO_LOGIN=False with a superuser), and upgrade to the latest release."
	case "comfyui":
		return "Start ComfyUI with --listen 127.0.0.1 (the default) and avoid --listen 0.0.0.0; ComfyUI has no authentication."
	case "lm-studio":
		return "In LM Studio > Developer, turn off \"Serve on Local Network\" so the server binds to localhost only."
	case "magnitude":
		return "Keep Magnitude on 127.0.0.1 (the default). Upgrade the CLI to 0.1.4 or later so the local service rejects Origin: null and file://."
	case "llm-d-router":
		return "Publish the pd-sidecar port on 127.0.0.1 only, or keep it inside the cluster network, and upgrade llm-d-router to a release after 1.1.0."
	case "dots-ocr-batch":
		return "Stop exposing the dots.ocr batch Gradio demo, or bind it to 127.0.0.1 (`server_name=\"127.0.0.1\"` in demo/demo_gradio_batch.py). The demo has no login and is unpatched (CVE-2026-160205)."
	case "vibe-kanban":
		return "Keep Vibe Kanban on 127.0.0.1 (the default). Upgrade to 0.1.47 or later so the local API rejects DNS-rebinding Host headers."
	case "librechat":
		return "Bind LibreChat to 127.0.0.1 (publish the container port as 127.0.0.1:3080:3080) and upgrade to 0.9.0 or later. Until then, disable Discord and OpenID login or require verified emails, and do not leave user-provided Azure keys enabled."
	case "guaardvark":
		return "Bind Guaardvark to 127.0.0.1 (publish the container port as 127.0.0.1:5000:5000) and upgrade to 3.7.0 or later. Until then, keep the backend off untrusted networks."
	}
	return fmt.Sprintf("Bind the service to 127.0.0.1 (or firewall tcp/%d) and place an authenticating reverse proxy or VPN in front if remote access is required.", port)
}
