package scan

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	airPlayReceiverName = "macOS AirPlay Receiver"
	lsofCommandWidth    = 9 // default lsof COMMAND column width
)

// lsofListenArgs asks lsof for listening TCP sockets with untruncated command names.
func lsofListenArgs() []string {
	return []string{"+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN"}
}

func lsofEstablishedArgs() []string {
	return []string{"+c", "0", "-nP", "-iTCP", "-sTCP:ESTABLISHED"}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// lsofCommandPID splits an lsof row into COMMAND and PID. With +c 0 the command
// may contain spaces, so the PID is the first integer field after COMMAND.
func lsofCommandPID(fields []string) (cmd string, pid int, ok bool) {
	if len(fields) < 2 {
		return "", 0, false
	}
	pidIdx := -1
	for i := 1; i < len(fields); i++ {
		if isDigits(fields[i]) {
			pidIdx = i
			break
		}
	}
	if pidIdx < 1 {
		return "", 0, false
	}
	pid, err := strconv.Atoi(fields[pidIdx])
	if err != nil || pid <= 0 {
		return "", 0, false
	}
	return unescapeLsof(strings.Join(fields[:pidIdx], " ")), pid, true
}

func looksTruncatedLsof(name string) bool {
	return len(name) == lsofCommandWidth
}

// preferFullProcessName keeps current unless full is a longer expansion of it
// (lsof 9-character truncation, Linux comm, or an empty collected name).
func preferFullProcessName(current, full string) string {
	current = strings.TrimSpace(current)
	full = strings.TrimSpace(full)
	if full == "" {
		return current
	}
	if current == "" {
		return full
	}
	if strings.EqualFold(current, full) {
		return full
	}
	cl, fl := strings.ToLower(current), strings.ToLower(full)
	if strings.HasPrefix(fl, cl) && len(full) > len(current) {
		return full
	}
	if looksTruncatedLsof(current) && len(full) > len(current) {
		return full
	}
	return current
}

func processBlob(process, cmdline string) string {
	return strings.ToLower(strings.TrimSpace(process + " " + cmdline))
}

func isAirPlayProcess(process, cmdline string) bool {
	p := strings.ToLower(strings.TrimSpace(process))
	blob := processBlob(process, cmdline)
	if strings.Contains(blob, "controlcenter") || strings.Contains(blob, "airplay receiver") || strings.Contains(blob, "airplayreceiver") {
		return true
	}
	// Default lsof COMMAND width truncates ControlCenter to ControlCe.
	if p == "controlce" || strings.HasPrefix(p, "controlce") {
		return true
	}
	return false
}

func isAirPlayPort(port int) bool {
	return port == 5000 || port == 7000
}

func genericProcess(process string) bool {
	p := strings.ToLower(strings.TrimSpace(process))
	if p == "" {
		return true
	}
	switch p {
	case "node", "python", "python3", "ruby", "java", "dotnet", "php", "perl",
		"docker", "docker-proxy", "vpnkit", "com.docker.backend", "com.docke":
		return true
	}
	if strings.HasPrefix(p, "python") || strings.HasPrefix(p, "com.docker") || strings.HasPrefix(p, "com.docke") {
		return true
	}
	return false
}

func listenerHintsMatch(cands []svcDef, process, cmdline string) *svcDef {
	blob := processBlob(process, cmdline)
	if strings.TrimSpace(blob) == "" {
		return nil
	}
	for i := range cands {
		for _, h := range cands[i].Hints {
			if h != "" && strings.Contains(blob, h) {
				return &cands[i]
			}
		}
	}
	return nil
}

func knownUnrelatedOwner(process, cmdline string, cands []svcDef) bool {
	if isAirPlayProcess(process, cmdline) {
		return true
	}
	if listenerHintsMatch(cands, process, cmdline) != nil {
		return false
	}
	if genericProcess(process) {
		return false
	}
	return strings.TrimSpace(process) != "" || strings.TrimSpace(cmdline) != ""
}

func guaardvarkPort(port int) bool {
	return port == 5000 || port == 5055
}

func (s *Scanner) lookupPIDName(pid int) string {
	if pid <= 0 {
		return ""
	}
	if s.pidNameCache == nil {
		s.pidNameCache = map[int]string{}
	}
	if v, ok := s.pidNameCache[pid]; ok {
		return v
	}
	name := s.readPIDName(pid)
	s.pidNameCache[pid] = name
	return name
}

func (s *Scanner) readPIDName(pid int) string {
	switch s.cfg.OS {
	case "linux":
		return linuxPIDName(filepath.Join(s.cfg.SysRoot, "proc"), pid)
	case "darwin":
		if s.cfg.SysRoot != "/" && s.cfg.Listeners != nil {
			return ""
		}
		out, err := runCmd("ps", "-p", strconv.Itoa(pid), "-o", "comm=")
		if err != nil {
			return ""
		}
		return filepath.Base(strings.TrimSpace(out))
	case "windows":
		return windowsPIDName(pid)
	}
	return ""
}

func linuxPIDName(proc string, pid int) string {
	dir := filepath.Join(proc, strconv.Itoa(pid))
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil && exe != "" {
		base := filepath.Base(exe)
		if base != "" && base != "." && base != string(filepath.Separator) {
			return base
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil && len(b) > 0 {
		if len(b) > 4096 {
			b = b[:4096]
		}
		if base := processBase(strings.ReplaceAll(string(b), "\x00", " ")); base != "" {
			return base
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

func windowsPIDName(pid int) string {
	out, err := runCmd("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH")
	if err != nil || strings.TrimSpace(out) == "" {
		return ""
	}
	r := csv.NewReader(strings.NewReader(out))
	r.LazyQuotes = true
	rec, err := r.Read()
	if err != nil || len(rec) == 0 {
		return ""
	}
	name := strings.TrimSpace(rec[0])
	name = strings.TrimSuffix(name, ".exe")
	name = strings.TrimSuffix(name, ".EXE")
	if strings.EqualFold(name, "INFO:") || strings.Contains(strings.ToLower(name), "no tasks") {
		return ""
	}
	return name
}

func (s *Scanner) enrichListenerNames(raw []RawListener) {
	for i := range raw {
		if raw[i].PID <= 0 {
			continue
		}
		raw[i].Process = preferFullProcessName(raw[i].Process, s.lookupPIDName(raw[i].PID))
		if raw[i].Process == "" {
			raw[i].Process = processBase(raw[i].Cmdline)
		}
	}
}

func (s *Scanner) enrichConnNames(raw []RawConn) {
	for i := range raw {
		if raw[i].PID <= 0 {
			continue
		}
		raw[i].Process = preferFullProcessName(raw[i].Process, s.lookupPIDName(raw[i].PID))
		if raw[i].Process == "" {
			raw[i].Process = processBase(raw[i].Cmdline)
		}
	}
}
