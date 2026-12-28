package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"snuglai-scan/internal/model"
)

const vibeRebindHost = "vk-rebind.snuglai-scan.invalid"

// VibeHostResult is what a loopback Host/Origin probe learned about one port.
type VibeHostResult struct {
	Reached    bool
	Vulnerable bool // rebound Host+Origin was accepted (HTTP 200 with a Vibe Kanban body)
	Status     int
	Path       string
	Trace      string
}

func vibeKanbanMatch(process, cmdline string) string {
	blob := strings.ToLower(process + " " + cmdline)
	if strings.Contains(blob, "vibe-kanban") || strings.Contains(blob, "vibe_kanban") {
		return "process or command line names vibe-kanban"
	}
	return ""
}

func vibeKanbanProbeCandidate(l RawListener) bool {
	if vibeKanbanMatch(l.Process, l.Cmdline) != "" {
		return true
	}
	blob := strings.ToLower(l.Process + " " + l.Cmdline)
	return strings.Contains(blob, "npx") && strings.Contains(blob, "vibe")
}

func vibeKanbanBody(b []byte) bool {
	m := vibeKanbanInfo(b)
	if m == nil {
		return false
	}
	if field(m, "machine_id") == "" {
		return false
	}
	return hasKey(m, "config") || hasKey(m, "executors") || field(m, "version") != ""
}

func vibeKanbanVersion(b []byte) string {
	m := vibeKanbanInfo(b)
	if m == nil {
		return ""
	}
	return field(m, "version")
}

func vibeKanbanInfo(b []byte) map[string]any {
	m := jsonObj(b)
	if m == nil {
		return nil
	}
	if data, ok := m["data"].(map[string]any); ok {
		if field(data, "machine_id") != "" || hasKey(data, "config") {
			return data
		}
	}
	return m
}

func newVibeClient() *http.Client {
	c := newProbeClient()
	c.Timeout = corsRequestTimeout
	return c
}

// probeVibeHostOrigin sends a read-only GET to 127.0.0.1:<port>/api/info with a
// DNS-rebinding style Host and a matching Origin. It never opens a WebSocket,
// never writes config, and never leaves loopback. Patched servers answer 403.
func probeVibeHostOrigin(client *http.Client, port int) VibeHostResult {
	if client == nil {
		client = newVibeClient()
	}
	ctx, cancel := context.WithTimeout(context.Background(), corsRequestTimeout)
	defer cancel()
	start := time.Now()
	path := "/api/info"
	url := "http://127.0.0.1:" + strconv.Itoa(port) + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return VibeHostResult{Trace: fmt.Sprintf("GET :%d%s Host:%s -> error: %s", port, path, vibeRebindHost, err.Error())}
	}
	req.Host = vibeRebindHost
	req.Header.Set("User-Agent", "snuglai-scan/"+Version+" (local audit probe)")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Origin", "http://"+vibeRebindHost)
	resp, err := client.Do(req)
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg) > 60 {
			msg = msg[i+2:]
		}
		return VibeHostResult{Trace: fmt.Sprintf("GET :%d%s Host:%s Origin:http://%s -> error: %s (%d ms)", port, path, vibeRebindHost, vibeRebindHost, msg, time.Since(start).Milliseconds())}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	res := VibeHostResult{
		Reached: true,
		Status:  resp.StatusCode,
		Path:    path,
		Trace:   fmt.Sprintf("GET :%d%s Host:%s Origin:http://%s -> HTTP %d, %d bytes (%d ms)", port, path, vibeRebindHost, vibeRebindHost, resp.StatusCode, len(b), time.Since(start).Milliseconds()),
	}
	if resp.StatusCode == 200 && vibeKanbanBody(b) {
		res.Vulnerable = true
	}
	return res
}

func defaultVibeHostProbe(port int) VibeHostResult {
	return probeVibeHostOrigin(newVibeClient(), port)
}

// checkVibeKanban finds the Vibe Kanban local API from process/command-line
// names (the listen port is random unless PORT is set) and, when probes are
// enabled, from a loopback GET /api/info. A second loopback GET checks whether
// a rebound Host whose Origin matches that Host is still accepted.
func (s *Scanner) checkVibeKanban(raw []RawListener) {
	type agg struct {
		scope   string
		addrs   []string
		l       RawListener
		matched bool
		how     string
		version string
	}
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	byPort := map[int]*agg{}
	for _, l := range raw {
		how := vibeKanbanMatch(l.Process, l.Cmdline)
		if how == "" {
			continue
		}
		sc := Scope(l.Addr)
		a := byPort[l.Port]
		if a == nil {
			a = &agg{scope: sc, l: l, matched: true, how: how}
			byPort[l.Port] = a
		}
		if rank[sc] > rank[a.scope] {
			a.scope = sc
		}
		a.addrs = append(a.addrs, l.Addr)
		if a.l.Process == "" {
			a.l = l
		}
		if a.l.Cmdline == "" && l.Cmdline != "" {
			a.l.Cmdline = l.Cmdline
		}
	}

	if s.cfg.Probe {
		prober := s.cfg.Prober
		if prober == nil {
			prober = defaultProber(newProbeClient())
		}
		seen := map[int]bool{}
		for _, l := range raw {
			if seen[l.Port] {
				continue
			}
			seen[l.Port] = true
			if !vibeKanbanProbeCandidate(l) && byPort[l.Port] == nil {
				continue
			}
			pr := prober(l.Port, []string{"vibe-kanban"})
			for _, tl := range pr.Trace {
				if s.cfg.DebugProbe != nil {
					s.cfg.DebugProbe(tl)
				}
			}
			if pr.Service != "vibe-kanban" {
				continue
			}
			sc := Scope(l.Addr)
			a := byPort[l.Port]
			if a == nil {
				a = &agg{scope: sc, l: l, matched: true, how: "localhost probe of /api/info"}
				byPort[l.Port] = a
			} else if a.how == "" || strings.HasPrefix(a.how, "process") {
				a.how = a.how + "; localhost probe of /api/info"
			}
			a.version = pr.Version
			for _, other := range raw {
				if other.Port != l.Port {
					continue
				}
				osc := Scope(other.Addr)
				if rank[osc] > rank[a.scope] {
					a.scope = osc
				}
				a.addrs = append(a.addrs, other.Addr)
			}
		}
	}

	for port, a := range byPort {
		if a == nil || !a.matched {
			continue
		}
		exposed := a.scope != "loopback"
		if a.version != "" {
			s.observe("vibe-kanban", a.version, fmt.Sprintf("running service on port %d", port), exposed)
		}
		ev := []string{
			fmt.Sprintf("port %d bound to %s (%s)", port, strings.Join(dedupe(a.addrs), ","), a.scope),
			"identification: " + a.how,
			"CVE-2026-160695: local API accepts a matching Origin/Host pair, which DNS rebinding can forge",
		}
		if a.l.Process != "" {
			ev = append(ev, fmt.Sprintf("process: %s (pid %d)", a.l.Process, a.l.PID))
		}
		if cmd := clipCmdline(a.l.Cmdline); cmd != "" {
			ev = append(ev, "command: "+cmd)
		}
		if a.version != "" {
			ev = append(ev, "version reported by localhost probe: "+a.version)
		}
		f := model.Finding{
			Rule: "service.vibe-kanban", Check: "services",
			Path: fmt.Sprintf("tcp/%d", port), Evidence: ev,
			Key:  fmt.Sprintf("vibe-kanban|%d", port),
			Refs: []string{"CVE-2026-160695"},
		}
		if exposed {
			f.Severity = model.High
			f.Title = fmt.Sprintf("Vibe Kanban local API is reachable beyond localhost (port %d)", port)
			f.Impact = "The Vibe Kanban API has no authentication. Anyone who can reach the port can read config and, on versions before 0.1.47, a web page can do the same through DNS rebinding."
			f.Fix = "Bind Vibe Kanban to 127.0.0.1 and upgrade to 0.1.47 or later."
		} else {
			f.Severity = model.Info
			f.Title = fmt.Sprintf("Vibe Kanban local API listening on localhost only (port %d)", port)
			f.Impact = "Only processes on this machine can open a TCP connection. On versions before 0.1.47 a malicious web page can still reach the API through DNS rebinding while it is running."
			f.Fix = "Keep Vibe Kanban bound to 127.0.0.1 and upgrade to 0.1.47 or later."
		}
		s.add(f)
		listed := false
		for _, li := range s.rep.Inventory.Listeners {
			if li.Port == port {
				listed = true
				break
			}
		}
		if !listed {
			s.rep.Inventory.Listeners = append(s.rep.Inventory.Listeners, model.Listener{
				Port: port, Addr: strings.Join(dedupe(a.addrs), ","), Scope: a.scope,
				Process: a.l.Process, PID: a.l.PID, Service: "Vibe Kanban local API",
				Confidence: "likely", Version: a.version,
			})
		}
		if s.cfg.Probe {
			s.checkVibeHostOrigin(port)
		}
	}
}

func (s *Scanner) checkVibeHostOrigin(port int) {
	probe := s.cfg.VibeHostProbe
	if probe == nil {
		if s.cfg.Prober != nil {
			return
		}
		probe = defaultVibeHostProbe
	}
	res := probe(port)
	if s.cfg.DebugProbe != nil && res.Trace != "" {
		s.cfg.DebugProbe(res.Trace)
	}
	if !res.Reached || !res.Vulnerable {
		return
	}
	s.add(model.Finding{
		Rule:     "service.vibe-kanban-host-origin",
		Check:    "services",
		Severity: model.High,
		Title:    fmt.Sprintf("Vibe Kanban accepts a rebound Host/Origin pair on port %d", port),
		Path:     fmt.Sprintf("tcp/%d", port),
		Evidence: []string{
			fmt.Sprintf("GET http://127.0.0.1:%d%s with Host: %s and Origin: http://%s", port, res.Path, vibeRebindHost, vibeRebindHost),
			fmt.Sprintf("HTTP %d with a Vibe Kanban /api/info body", res.Status),
			"the probe stayed on loopback and did not open the terminal WebSocket or change config",
		},
		Impact: "A web page can DNS-rebind its hostname to 127.0.0.1 so the browser sends Host and Origin set to the attacker's domain. Before 0.1.47 Vibe Kanban accepted that pair, letting the page read config, add MCP servers with attacker-chosen commands, and run commands through the terminal WebSocket.",
		Fix:    "Upgrade Vibe Kanban to 0.1.47 or later (`npx vibe-kanban@latest`). Until then, stop Vibe Kanban when you are not using it and do not browse untrusted sites while it is running.",
		Key:    fmt.Sprintf("vibe-host|%d", port),
		Refs:   []string{"CVE-2026-160695"},
	})
}

// vibeInfoJSON is a tiny helper for tests that need a wrapped /api/info document.
func vibeInfoJSON(version string) []byte {
	doc := map[string]any{
		"success": true,
		"data": map[string]any{
			"version":    version,
			"machine_id": "test-machine",
			"config":     map[string]any{"theme": "SYSTEM"},
			"executors":  map[string]any{},
		},
	}
	b, _ := json.Marshal(doc)
	return b
}
