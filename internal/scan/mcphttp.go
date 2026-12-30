package scan

// mcpHTTPAgg is one listening MCP HTTP port after addresses on that port are merged.
type mcpHTTPAgg struct {
	scope string
	addrs []string
	l     RawListener
	how   string
}

// collectMCPHTTPListeners identifies MCP HTTP listeners from the process name
// and command line. When probes are enabled, an optional localhost GET may
// confirm identity for ports that were not already matched. The probe never
// POSTs and never runs a command. --no-probe skips the GET.
func (s *Scanner) collectMCPHTTPListeners(
	raw []RawListener,
	match func(process, cmdline string) string,
	probeCandidate func(RawListener) bool,
	probeService string,
) map[int]*mcpHTTPAgg {
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	byPort := map[int]*mcpHTTPAgg{}
	for _, l := range raw {
		how := match(l.Process, l.Cmdline)
		if how == "" {
			continue
		}
		sc := Scope(l.Addr)
		a := byPort[l.Port]
		if a == nil {
			a = &mcpHTTPAgg{scope: sc, l: l, how: how}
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
			if !probeCandidate(l) {
				continue
			}
			pr := prober(l.Port, []string{probeService})
			for _, tl := range pr.Trace {
				if s.cfg.DebugProbe != nil {
					s.cfg.DebugProbe(tl)
				}
			}
			if pr.Service != probeService {
				continue
			}
			sc := Scope(l.Addr)
			a := &mcpHTTPAgg{scope: sc, l: l, how: "localhost GET probe"}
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
	return byPort
}
