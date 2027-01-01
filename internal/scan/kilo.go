package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"snuglai-scan/internal/model"
)

const (
	kiloDaemonPortStart = 4097
	kiloDaemonPortEnd   = 4116
)

// observeKiloCLIInstalls records Kilo CLI versions from on-disk package metadata.
// It never executes the kilo binary and never reads daemon state files, which
// can contain the daemon password and token.
func (s *Scanner) observeKiloCLIInstalls() {
	s.observeNpmPackage("@kilocode/cli", "kilo-cli")
	s.observeNpxPackage("@kilocode/cli", "kilo-cli")
	s.observeHomebrewFormula("kilo", "kilo-cli")
	candidates := []string{
		s.home("kilocode"),
		s.home("kilo"),
		s.home("src", "kilocode"),
		s.home("projects", "kilocode"),
		s.home("code", "kilocode"),
	}
	for _, p := range s.walk.kiloCLIRoots {
		candidates = append(candidates, p)
	}
	seen := map[string]bool{}
	for _, root := range candidates {
		if root == "" || seen[root] || !isDir(root) {
			continue
		}
		seen[root] = true
		if ver := kiloCLIVersionAt(root); ver != "" {
			s.observe("kilo-cli", ver, "Kilo CLI checkout "+s.display(root), false)
		}
	}
}

func kiloCLIVersionAt(root string) string {
	for _, rel := range []string{"packages/opencode/package.json", "package.json"} {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var meta npmPackageJSON
		if json.Unmarshal(b, &meta) != nil || meta.Version == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(meta.Name))
		if name != "@kilocode/cli" && name != "kilocode" {
			continue
		}
		return meta.Version
	}
	return ""
}

func kiloCLIMatch(process, cmdline string) string {
	blob := strings.ToLower(process + " " + cmdline)
	switch {
	case strings.Contains(blob, "@kilocode/cli"):
		return "process or command line names @kilocode/cli"
	case strings.Contains(blob, "kilocode"):
		return "process or command line names kilocode"
	case kiloProcessName(process):
		return "process name is kilo"
	case strings.Contains(blob, "/kilo ") || strings.HasSuffix(strings.TrimSpace(blob), "/kilo") || strings.Contains(blob, " kilo "):
		return "command line names the kilo binary"
	}
	return ""
}

func kiloProcessName(process string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(process)))
	base = strings.TrimSuffix(base, ".exe")
	return base == "kilo" || base == "kilocode"
}

func kiloDaemonPort(port int) bool {
	return port >= kiloDaemonPortStart && port <= kiloDaemonPortEnd
}

func kiloCLIBody(b []byte) bool {
	lowb := strings.ToLower(string(b))
	if strings.Contains(lowb, "kilo") && (strings.Contains(lowb, "healthy") || strings.Contains(lowb, "version")) {
		return true
	}
	m := jsonObj(b)
	return m != nil && hasKey(m, "healthy") && field(m, "version") != ""
}

func kiloCLIVersionFromHealth(b []byte) string {
	v := field(jsonObj(b), "version")
	if v != "" && len(ParseVersion(v)) > 0 {
		return v
	}
	return ""
}

// checkKiloCLIDaemon notes a Kilo CLI daemon listener on ports 4097-4116.
// Identification uses the process name and command line. An optional localhost
// GET /global/health may confirm identity. The probe never sends credentials
// and never attempts a login. daemon.json is not read.
func (s *Scanner) checkKiloCLIDaemon(raw []RawListener) {
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	type agg struct {
		scope string
		addrs []string
		l     RawListener
		how   string
	}
	byPort := map[int]*agg{}
	for _, l := range raw {
		if !kiloDaemonPort(l.Port) {
			continue
		}
		how := kiloCLIMatch(l.Process, l.Cmdline)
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
	}

	if s.cfg.Probe {
		prober := s.cfg.Prober
		if prober == nil {
			prober = defaultProber(newProbeClient())
		}
		seen := map[int]bool{}
		for _, l := range raw {
			if !kiloDaemonPort(l.Port) || seen[l.Port] || byPort[l.Port] != nil {
				continue
			}
			seen[l.Port] = true
			pr := prober(l.Port, []string{"kilo-cli"})
			for _, tl := range pr.Trace {
				if s.cfg.DebugProbe != nil {
					s.cfg.DebugProbe(tl)
				}
			}
			if pr.Service != "kilo-cli" {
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
			if pr.Version != "" {
				s.observe("kilo-cli", pr.Version, fmt.Sprintf("running Kilo CLI daemon on port %d", l.Port), a.scope != "loopback")
			}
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
			"CVE-2026-163694: Kilo CLI before 7.4.1 accepts hard-coded kilo:kilo credentials on the background daemon; this check never sends those credentials and never logs in",
		}
		if a.l.Process != "" {
			ev = append(ev, fmt.Sprintf("process: %s (pid %d)", a.l.Process, a.l.PID))
		}
		if cmd := clipCmdline(a.l.Cmdline); cmd != "" {
			ev = append(ev, "command: "+cmd)
		}
		f := model.Finding{
			Rule: "service.kilo-cli", Check: "services",
			Path: fmt.Sprintf("tcp/%d", port), Evidence: ev,
			Key:  fmt.Sprintf("kilo-cli|%d", port),
			Refs: []string{"CVE-2026-163694"},
		}
		if exposed {
			f.Severity = model.High
			f.Title = fmt.Sprintf("Kilo CLI daemon is reachable beyond localhost (port %d)", port)
			f.Impact = "The Kilo CLI background daemon is listening beyond loopback. On versions before 7.4.1 it accepts the public kilo:kilo login, so a remote caller who can reach the port can approve tool permissions and run commands as the local user (CVE-2026-163694). DNS rebinding can also reach a loopback listener from a malicious web page."
			f.Fix = "Upgrade Kilo CLI to 7.4.1 or later, restart the daemon, and bind it to 127.0.0.1 only."
		} else {
			f.Severity = model.Info
			f.Title = fmt.Sprintf("Kilo CLI daemon listening on localhost only (port %d)", port)
			f.Impact = "The Kilo CLI daemon is bound to loopback. On versions before 7.4.1 a malicious web page can still reach it with DNS rebinding, use the hard-coded kilo:kilo login, approve tool permissions, and run commands as the local user."
			f.Fix = "Upgrade Kilo CLI to 7.4.1 or later and restart the daemon. Keep it bound to 127.0.0.1."
		}
		s.add(f)
		if exposed {
			s.markProductExposed("kilo-cli")
		}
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
				Process: a.l.Process, PID: a.l.PID, Service: "Kilo CLI daemon",
				Confidence: "likely",
			})
		}
	}
}

func (s *Scanner) markProductExposed(product string) {
	for i := range s.obs {
		if s.obs[i].Product == product {
			s.obs[i].Exposed = true
		}
	}
}

func (s *Scanner) annotateKiloCLIFindings() {
	var notes []string
	for _, li := range s.rep.Inventory.Listeners {
		if li.Service != "Kilo CLI daemon" {
			continue
		}
		notes = append(notes, fmt.Sprintf("Kilo CLI daemon listening on port %d bound to %s (%s); credentials were not sent", li.Port, li.Addr, li.Scope))
	}
	if len(notes) == 0 {
		return
	}
	note := strings.Join(notes, "; ")
	for i := range s.rep.Findings {
		f := &s.rep.Findings[i]
		if f.Rule == "vuln.KILOCLI-001" {
			f.Evidence = append(f.Evidence, note)
		}
	}
}
