package scan

import (
	"fmt"
	"strings"

	"snuglai-scan/internal/model"
)

// checkPulumiMCP flags a Pulumi MCP HTTP listener. Identification uses the
// process name and command line. An optional localhost GET is used only when
// probes are enabled; the probe never POSTs and never runs a command.
// A listener is reported only when the installed or pinned version is still
// affected, or when no version was observed.
func (s *Scanner) checkPulumiMCP(raw []RawListener) {
	if !s.pulumiMCPListenerRelevant() {
		return
	}
	byPort := s.collectMCPHTTPListeners(raw, pulumiMCPMatch, pulumiMCPProbeCandidate, "pulumi-mcp")

	for port, a := range byPort {
		if a == nil {
			continue
		}
		exposed := a.scope != "loopback"
		ev := []string{
			fmt.Sprintf("port %d bound to %s (%s)", port, strings.Join(dedupe(a.addrs), ","), a.scope),
			"identification: " + a.how,
			"CVE-2026-82515 / CVE-2026-82516: Pulumi MCP Server before 0.3.0; HTTP transport on affected versions binds to all interfaces by default and creates sessions without credentials",
		}
		if a.l.Process != "" {
			ev = append(ev, fmt.Sprintf("process: %s (pid %d)", a.l.Process, a.l.PID))
		}
		if cmd := clipCmdline(a.l.Cmdline); cmd != "" {
			ev = append(ev, "command: "+cmd)
		}
		f := model.Finding{
			Rule: "service.pulumi-mcp", Check: "services",
			Path: fmt.Sprintf("tcp/%d", port), Evidence: ev,
			Key:  fmt.Sprintf("pulumi-mcp|%d", port),
			Refs: []string{"CVE-2026-82515", "CVE-2026-82516"},
		}
		if exposed {
			f.Severity = model.Critical
			f.Title = fmt.Sprintf("Pulumi MCP HTTP server is reachable beyond localhost (port %d)", port)
			f.Impact = "On @pulumi/mcp-server before 0.3.0, the HTTP transport binds to all interfaces by default and creates sessions without credentials. An unauthenticated caller can make the server load and run a provider, exposing the Pulumi token and cloud credentials (CVE-2026-82515, CVSS 9.8). A listener on 0.0.0.0 or :: is reachable from other hosts."
			f.Fix = "Upgrade to 0.3.0 or later, prefer stdio or bind to 127.0.0.1, and rotate Pulumi and cloud credentials if the listener was exposed."
		} else {
			f.Severity = model.Info
			f.Title = fmt.Sprintf("Pulumi MCP HTTP server listening on localhost only (port %d)", port)
			f.Impact = "The Pulumi MCP HTTP server is bound to loopback. On versions before 0.3.0 the HTTP transport still creates sessions without credentials, so a local caller can load and run a provider."
			f.Fix = "Upgrade to 0.3.0 or later and prefer stdio. Keep any HTTP listener bound to 127.0.0.1."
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
				Process: a.l.Process, PID: a.l.PID, Service: "Pulumi MCP HTTP server",
				Confidence: "likely",
			})
		}
	}
}

func (s *Scanner) pulumiMCPListenerRelevant() bool {
	tbl := loadVulns()
	saw := false
	for _, o := range s.obs {
		if o.Product != "pulumi-mcp" || o.Version == "" {
			continue
		}
		saw = true
		for _, e := range tbl.Entries {
			if e.Product == "pulumi-mcp" && versionAffected(o.Version, e) {
				return true
			}
		}
	}
	return !saw
}

func pulumiMCPMatch(process, cmdline string) string {
	blob := strings.ToLower(process + " " + cmdline)
	switch {
	case strings.Contains(blob, "@pulumi/mcp-server"):
		return "process or command line names @pulumi/mcp-server"
	case strings.Contains(blob, "pulumi/mcp-server"):
		return "process or command line names pulumi/mcp-server"
	case strings.Contains(blob, "pulumi-mcp-server"):
		return "process or command line names pulumi-mcp-server"
	case strings.Contains(blob, "mcp/pulumi"):
		return "process or command line names mcp/pulumi"
	}
	return ""
}

func pulumiMCPBody(b []byte) bool {
	lowb := strings.ToLower(string(b))
	if strings.Contains(lowb, "pulumi") && strings.Contains(lowb, "mcp") {
		return true
	}
	return strings.Contains(lowb, "@pulumi/mcp-server")
}

func pulumiMCPProbeCandidate(l RawListener) bool {
	if pulumiMCPMatch(l.Process, l.Cmdline) != "" {
		return true
	}
	blob := strings.ToLower(l.Process + " " + l.Cmdline)
	return strings.Contains(blob, "pulumi") && strings.Contains(blob, "mcp")
}
