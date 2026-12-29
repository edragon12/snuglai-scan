package scan

import (
	"fmt"
	"strings"

	"snuglai-scan/internal/model"
)

// checkUITARSMCP flags a UI-TARS / Agent Infra MCP HTTP listener. Identification
// uses the process name and command line. An optional localhost GET is used
// only when probes are enabled; the probe never POSTs and never runs a command.
func (s *Scanner) checkUITARSMCP(raw []RawListener) {
	type agg struct {
		scope string
		addrs []string
		l     RawListener
		how   string
	}
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	byPort := map[int]*agg{}
	for _, l := range raw {
		how := uiTARSMCPMatch(l.Process, l.Cmdline)
		if how == "" {
			continue
		}
		sc := Scope(l.Addr)
		a := byPort[l.Port]
		if a == nil {
			a = &agg{scope: sc, l: l, how: how}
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
			if byPort[l.Port] != nil {
				continue
			}
			if !uiTARSProbeCandidate(l) {
				continue
			}
			pr := prober(l.Port, []string{"ui-tars-mcp"})
			for _, tl := range pr.Trace {
				if s.cfg.DebugProbe != nil {
					s.cfg.DebugProbe(tl)
				}
			}
			if pr.Service != "ui-tars-mcp" {
				continue
			}
			sc := Scope(l.Addr)
			a := &agg{scope: sc, l: l, how: "localhost GET probe"}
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
			byPort[l.Port] = a
		}
	}

	for port, a := range byPort {
		if a == nil {
			continue
		}
		exposed := a.scope != "loopback"
		ev := []string{
			fmt.Sprintf("port %d bound to %s (%s)", port, strings.Join(dedupe(a.addrs), ","), a.scope),
			"identification: " + a.how,
			"CVE-2026-81735 / GHSA-h392-jwjc-v348: UI-TARS MCP HTTP servers have no patched npm release",
		}
		if a.l.Process != "" {
			ev = append(ev, fmt.Sprintf("process: %s (pid %d)", a.l.Process, a.l.PID))
		}
		if cmd := clipCmdline(a.l.Cmdline); cmd != "" {
			ev = append(ev, "command: "+cmd)
		}
		f := model.Finding{
			Rule: "service.ui-tars-mcp", Check: "services",
			Path: fmt.Sprintf("tcp/%d", port), Evidence: ev,
			Key:  fmt.Sprintf("ui-tars-mcp|%d", port),
			Refs: []string{"CVE-2026-81735", "GHSA-h392-jwjc-v348"},
		}
		if exposed {
			f.Severity = model.Critical
			f.Title = fmt.Sprintf("UI-TARS MCP HTTP server is reachable beyond localhost (port %d)", port)
			f.Impact = "The UI-TARS / Agent Infra MCP HTTP servers have no patched npm release. CVE-2026-81735 (CVSS 10.0, actively exploited) is unauthenticated remote command execution. A listener on 0.0.0.0 or :: is reachable from other hosts."
			f.Fix = "Stop the server or bind it to 127.0.0.1 only, and require Host and Origin checks. Remove mcp-http-server, @agent-infra/mcp-server-commands, and @agent-infra/mcp-server-filesystem if unused."
		} else {
			f.Severity = model.Info
			f.Title = fmt.Sprintf("UI-TARS MCP HTTP server listening on localhost only (port %d)", port)
			f.Impact = "The unpatched UI-TARS MCP HTTP server is bound to loopback. DNS rebinding can still reach a localhost listener from a malicious web page (GHSA-h392-jwjc-v348)."
			f.Fix = "Keep the server bound to 127.0.0.1, require Host and Origin checks, and remove the packages if unused."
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
				Process: a.l.Process, PID: a.l.PID, Service: "UI-TARS MCP HTTP server",
				Confidence: "likely",
			})
		}
	}
}

func uiTARSMCPMatch(process, cmdline string) string {
	blob := strings.ToLower(process + " " + cmdline)
	switch {
	case strings.Contains(blob, "ui-tars") || strings.Contains(blob, "ui_tars") || strings.Contains(blob, "uitars"):
		return "process or command line names UI-TARS"
	case strings.Contains(blob, "mcp-http-server"):
		return "process or command line names mcp-http-server"
	case strings.Contains(blob, "@agent-infra/mcp-server-commands") || strings.Contains(blob, "agent-infra/mcp-server-commands"):
		return "process or command line names @agent-infra/mcp-server-commands"
	case strings.Contains(blob, "@agent-infra/mcp-server-filesystem") || strings.Contains(blob, "agent-infra/mcp-server-filesystem"):
		return "process or command line names @agent-infra/mcp-server-filesystem"
	}
	return ""
}

func uiTARSMCPBody(b []byte) bool {
	lowb := strings.ToLower(string(b))
	if strings.Contains(lowb, "ui-tars") || strings.Contains(lowb, "mcp-http-server") {
		return true
	}
	if strings.Contains(lowb, "agent-infra") && strings.Contains(lowb, "mcp") {
		return true
	}
	return strings.Contains(lowb, "jsonrpc") && strings.Contains(lowb, "mcp")
}

func uiTARSProbeCandidate(l RawListener) bool {
	if uiTARSMCPMatch(l.Process, l.Cmdline) != "" {
		return true
	}
	blob := strings.ToLower(l.Process + " " + l.Cmdline)
	return strings.Contains(blob, "mcp-http") || (strings.Contains(blob, "npx") && strings.Contains(blob, "agent-infra"))
}
