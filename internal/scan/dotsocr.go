package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"snuglai-scan/internal/model"
)

// checkDotsOCRBatchDemo flags the unpatched dots.ocr batch Gradio demo
// (demo/demo_gradio_batch.py, CVE-2026-160205) when it is listening beyond
// loopback. Identification uses the listening process name and command line.
// An optional localhost GET is used only when probes are enabled.
func (s *Scanner) checkDotsOCRBatchDemo(raw []RawListener) {
	type agg struct {
		scope   string
		addrs   []string
		l       RawListener
		matched bool
		how     string
	}
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	byPort := map[int]*agg{}
	for _, l := range raw {
		how := dotsOCRBatchMatch(l.Process, l.Cmdline)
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
			if byPort[l.Port] != nil {
				continue
			}
			if !dotsOCRProbeCandidate(l) {
				continue
			}
			pr := prober(l.Port, []string{"dots-ocr-batch"})
			for _, tl := range pr.Trace {
				if s.cfg.DebugProbe != nil {
					s.cfg.DebugProbe(tl)
				}
			}
			if pr.Service != "dots-ocr-batch" {
				continue
			}
			sc := Scope(l.Addr)
			a := &agg{scope: sc, l: l, matched: true, how: "localhost probe of Gradio /config or /"}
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
		if a == nil || !a.matched {
			continue
		}
		exposed := a.scope != "loopback"
		ev := []string{
			fmt.Sprintf("port %d bound to %s (%s)", port, strings.Join(dedupe(a.addrs), ","), a.scope),
			"identification: " + a.how,
			"CVE-2026-160205: unauthenticated code execution in demo/demo_gradio_batch.py through commit 36d7248",
		}
		if a.l.Process != "" {
			ev = append(ev, fmt.Sprintf("process: %s (pid %d)", a.l.Process, a.l.PID))
		}
		if cmd := clipCmdline(a.l.Cmdline); cmd != "" {
			ev = append(ev, "command: "+cmd)
		}
		f := model.Finding{
			Rule: "service.dots-ocr-batch", Check: "services",
			Path: fmt.Sprintf("tcp/%d", port), Evidence: ev,
			Key:  fmt.Sprintf("dots-ocr-batch|%d", port),
			Refs: []string{"CVE-2026-160205"},
		}
		if exposed {
			f.Severity = model.Critical
			f.Title = fmt.Sprintf("dots.ocr batch Gradio demo is reachable beyond localhost (port %d, CVE-2026-160205)", port)
			f.Impact = "The dots.ocr batch demo binds Gradio with no login. Anyone who can reach the port can run Python on this machine through the advanced script panel. The issue is unpatched through commit 36d7248. NVD severity: critical (CVSS 4.0 9.3)."
			f.Fix = "Stop exposing the demo or bind it to 127.0.0.1. Change both server_name values in demo/demo_gradio_batch.py from 0.0.0.0 to 127.0.0.1, or stop the process."
		} else {
			f.Severity = model.Info
			f.Title = fmt.Sprintf("dots.ocr batch Gradio demo listening on localhost only (port %d)", port)
			f.Impact = "The unpatched batch demo is bound to loopback, so other machines cannot reach it. Any local process can still use the unauthenticated script panel."
			f.Fix = "Keep the demo bound to 127.0.0.1. Do not change server_name to 0.0.0.0."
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
				Process: a.l.Process, PID: a.l.PID, Service: "dots.ocr batch Gradio demo",
				Confidence: "likely",
			})
		}
	}
}

func dotsOCRBatchMatch(process, cmdline string) string {
	blob := strings.ToLower(process + " " + cmdline)
	if strings.Contains(blob, "demo_gradio_batch") {
		return "command line contains demo_gradio_batch"
	}
	dots := strings.Contains(blob, "dots.ocr") || strings.Contains(blob, "dots_ocr") || strings.Contains(blob, "dots-ocr")
	if !dots {
		return ""
	}
	if strings.Contains(blob, "gradio") || strings.Contains(blob, "batch") {
		return "process or command line names the dots.ocr batch Gradio demo"
	}
	return ""
}

func dotsOCRProbeCandidate(l RawListener) bool {
	if l.Port == 7860 {
		return true
	}
	blob := strings.ToLower(l.Process + " " + l.Cmdline)
	return strings.Contains(blob, "gradio") || strings.Contains(blob, "python")
}

func dotsOCRBatchBody(b []byte) bool {
	low := strings.ToLower(string(b))
	if strings.Contains(low, "demo_gradio_batch") {
		return true
	}
	dots := strings.Contains(low, "dots.ocr") || strings.Contains(low, "dots_ocr") || strings.Contains(low, "dots-ocr")
	return dots && (strings.Contains(low, "gradio") || strings.Contains(low, "batch") || strings.Contains(low, "ocr"))
}

func clipCmdline(cmd string) string {
	cmd = strings.Join(strings.Fields(cmd), " ")
	if len(cmd) > 180 {
		return cmd[:180] + "…"
	}
	return cmd
}

func (s *Scanner) fillListenerCmdlines(raw []RawListener) {
	for i := range raw {
		if raw[i].PID <= 0 {
			continue
		}
		if raw[i].Cmdline == "" {
			raw[i].Cmdline = s.readPIDCmdline(raw[i].PID)
		}
		if raw[i].Process == "" {
			raw[i].Process = processBase(raw[i].Cmdline)
		} else if raw[i].PID > 0 {
			raw[i].Process = preferFullProcessName(raw[i].Process, processBase(raw[i].Cmdline))
		}
	}
}

func (s *Scanner) readPIDCmdline(pid int) string {
	switch s.cfg.OS {
	case "linux":
		p := filepath.Join(s.cfg.SysRoot, "proc", strconv.Itoa(pid), "cmdline")
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			return ""
		}
		if len(b) > 4096 {
			b = b[:4096]
		}
		return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	case "darwin":
		out, err := runCmd("ps", "-p", strconv.Itoa(pid), "-o", "command=")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	case "windows":
		out, err := runCmd("powershell", "-NoProfile", "-Command",
			fmt.Sprintf("(Get-CimInstance Win32_Process -Filter \"ProcessId=%d\").CommandLine", pid))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}
	return ""
}

func processBase(cmdline string) string {
	fields := strings.Fields(cmdline)
	if len(fields) == 0 {
		return ""
	}
	return filepath.Base(fields[0])
}
