package scan

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"snuglai-scan/internal/model"
)

const connectionCaveat = "Connections are a point-in-time snapshot of sockets this computer already has open. Nothing was captured, probed, or sent to another host."

const (
	maxConnNodes = 80
	maxConnEdges = 120
	maxRawConns  = 400
)

// RawConn is one established TCP socket.
type RawConn struct {
	LocalAddr  string
	LocalPort  int
	RemoteAddr string
	RemotePort int
	PID        int
	Process    string
	Cmdline    string
}

// productHint maps a process/command substring or well-known port to a short product name.
type productHint struct {
	Name  string
	Hints []string
	Ports []int
	AI    bool
}

var productHints = []productHint{
	{Name: "Ollama", Hints: []string{"ollama"}, Ports: []int{11434}, AI: true},
	{Name: "Open WebUI", Hints: []string{"open-webui", "open_webui", "openwebui"}, Ports: []int{3000, 8080}, AI: true},
	{Name: "LiteLLM", Hints: []string{"litellm"}, Ports: []int{4000}, AI: true},
	{Name: "n8n", Hints: []string{"n8n"}, Ports: []int{5678}, AI: true},
	{Name: "Langflow", Hints: []string{"langflow"}, Ports: []int{7860}, AI: true},
	{Name: "ComfyUI", Hints: []string{"comfy"}, Ports: []int{8188}, AI: true},
	{Name: "LM Studio", Hints: []string{"lm studio", "lmstudio", "lm-studio"}, Ports: []int{1234}, AI: true},
	{Name: "Jan", Hints: []string{"jan"}, Ports: []int{1337}, AI: true},
	{Name: "GPT4All", Hints: []string{"gpt4all"}, Ports: []int{4891}, AI: true},
	{Name: "vLLM", Hints: []string{"vllm"}, Ports: []int{8000}, AI: true},
	{Name: "LibreChat", Hints: []string{"librechat"}, Ports: []int{3080}, AI: true},
	{Name: "Magnitude", Hints: []string{"magnitude"}, Ports: []int{10100}, AI: true},
	{Name: "Guaardvark", Hints: []string{"guaardvark"}, Ports: []int{5000, 5055}, AI: true},
	{Name: "Kilo CLI", Hints: []string{"kilo", "kilocode"}, Ports: []int{4097, 4098, 4099, 4100}, AI: true},
}

// ClassifyZone returns loopback, lan, tailnet, or internet for an IP address.
func ClassifyZone(addr string) string {
	a := strings.Trim(strings.TrimSpace(addr), "[]")
	if i := strings.LastIndex(a, "%"); i >= 0 {
		a = a[:i]
	}
	if a == "" || a == "*" {
		return "internet"
	}
	if strings.HasPrefix(strings.ToLower(a), "::ffff:") {
		a = a[7:]
	}
	ip := net.ParseIP(a)
	if ip == nil {
		if strings.EqualFold(a, "localhost") {
			return "loopback"
		}
		return "internet"
	}
	if ip.IsLoopback() {
		return "loopback"
	}
	if isTailnetIP(ip) {
		return "tailnet"
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "lan"
	}
	// Unique-local IPv6 that is not Tailscale is treated as local network.
	if ip.To4() == nil && len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc {
		return "lan"
	}
	return "internet"
}

func isTailnetIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 100 && v4[1]&0xc0 == 64
	}
	_, n, err := net.ParseCIDR("fd7a:115c:a1e0::/48")
	return err == nil && n.Contains(ip)
}

func exposureForScope(scope string) string {
	switch scope {
	case "loopback":
		return "localhost"
	case "interface":
		return "lan"
	default:
		return "internet"
	}
}

func exposureForZone(zone string) string {
	switch zone {
	case "loopback":
		return "localhost"
	case "lan", "tailnet":
		return "lan"
	default:
		return "internet"
	}
}

func worseExposure(a, b string) string {
	rank := map[string]int{"localhost": 0, "lan": 1, "internet": 2}
	if rank[b] > rank[a] {
		return b
	}
	if a == "" {
		return b
	}
	return a
}

// ProductName returns the recognized product name, or the process name.
func ProductName(process, cmdline string, port int, inventory []model.Listener) (name string, ai bool) {
	blob := strings.ToLower(process + " " + cmdline)
	for _, h := range productHints {
		for _, hint := range h.Hints {
			if hint != "" && strings.Contains(blob, hint) {
				return h.Name, h.AI
			}
		}
	}
	if isAirPlayProcess(process, cmdline) {
		return airPlayReceiverName, false
	}
	for _, li := range inventory {
		if port > 0 && li.Port == port && li.Service != "" {
			ai := li.Service != airPlayReceiverName
			return shortProduct(li.Service), ai
		}
	}
	if port > 0 && !isAirPlayProcess(process, cmdline) && (process == "" || genericProcess(process) || ambiguousProcess(process)) {
		for _, h := range productHints {
			if h.Name == "Guaardvark" {
				continue
			}
			for _, p := range h.Ports {
				if p == port && (process == "" || ambiguousProcess(process) || genericProcess(process)) {
					// Port-only match is used only when the process is missing or generic.
					if process == "" || h.Name == "Ollama" || h.Name == "n8n" {
						return h.Name, h.AI
					}
				}
			}
		}
		if _, ok := svcPorts[port]; ok && process == "" && !guaardvarkPort(port) {
			return svcPorts[port][0].Name, true
		}
	}
	if process != "" {
		return process, false
	}
	if port > 0 {
		return "unidentified", false
	}
	return "unidentified", false
}

func shortProduct(s string) string {
	switch {
	case strings.HasPrefix(s, "LiteLLM"):
		return "LiteLLM"
	case strings.HasPrefix(s, "LM Studio"):
		return "LM Studio"
	case strings.HasPrefix(s, "Jan "):
		return "Jan"
	case strings.HasPrefix(s, "GPT4All"):
		return "GPT4All"
	case strings.HasPrefix(s, "vLLM"):
		return "vLLM"
	case strings.HasPrefix(s, "Magnitude"):
		return "Magnitude"
	case strings.HasPrefix(s, "Gradio"):
		return "Gradio"
	}
	return s
}

func ambiguousProcess(p string) bool {
	switch strings.ToLower(p) {
	case "node", "python", "python3", "ruby", "java", "dotnet", "com.docker.backend", "docker-proxy":
		return true
	}
	return false
}

func portLabel(product string, port int) string {
	if product == "" {
		return fmt.Sprintf(":%d", port)
	}
	return fmt.Sprintf("%s :%d", product, port)
}

func zoneTitle(zone string) string {
	switch zone {
	case "loopback":
		return "This computer"
	case "lan":
		return "Local network"
	case "tailnet":
		return "Tailnet"
	default:
		return "Internet"
	}
}

// ---- collection ----------------------------------------------------------------

func (s *Scanner) listEstablished() ([]RawConn, error) {
	if s.cfg.Connections != nil {
		return s.cfg.Connections()
	}
	switch s.cfg.OS {
	case "linux":
		return listLinuxEstablished(filepath.Join(s.cfg.SysRoot, "proc"))
	case "darwin":
		if s.cfg.SysRoot != "/" {
			if out, err := s.netRun("lsof_established"); err == nil {
				return parseLsofEstablished(out), nil
			}
			if out, err := s.netRun("netstat_tcp"); err == nil {
				return parseNetstatBSDEstablished(out), nil
			}
			return nil, fmt.Errorf("no fixture established connections")
		}
		out, err := runCmd("lsof", lsofEstablishedArgs()...)
		if err != nil && len(out) == 0 {
			out, err = runCmd("lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED")
		}
		if err == nil || len(out) > 0 {
			cs := parseLsofEstablished(out)
			s.enrichConnNames(cs)
			return cs, nil
		}
		out, err = runCmd("netstat", "-an", "-p", "tcp")
		return parseNetstatBSDEstablished(out), err
	case "windows":
		if s.cfg.SysRoot != "/" {
			if out, err := s.netRun("netstat_win"); err == nil {
				return parseNetstatWinEstablished(out), nil
			}
			return nil, fmt.Errorf("no fixture established connections")
		}
		out, err := runCmd("netstat", "-ano", "-p", "TCP")
		return parseNetstatWinEstablished(out), err
	}
	return nil, fmt.Errorf("unsupported OS %s", s.cfg.OS)
}

func parseLsofEstablished(out string) []RawConn {
	var res []RawConn
	for _, ln := range strings.Split(out, "\n") {
		if !strings.Contains(ln, "ESTABLISHED") || strings.HasPrefix(ln, "COMMAND") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 9 {
			continue
		}
		name := f[len(f)-2]
		if f[len(f)-1] != "(ESTABLISHED)" {
			name = f[len(f)-1]
		}
		local, remote, ok := splitArrow(name)
		if !ok {
			continue
		}
		lh, lp, ok1 := splitHostPort(local)
		rh, rp, ok2 := splitHostPort(remote)
		if !ok1 || !ok2 {
			continue
		}
		cmd, pid, ok := lsofCommandPID(f)
		if !ok {
			pid, _ = strconv.Atoi(f[1])
			cmd = unescapeLsof(f[0])
		}
		res = append(res, RawConn{LocalAddr: lh, LocalPort: lp, RemoteAddr: rh, RemotePort: rp, PID: pid, Process: cmd})
	}
	return res
}

func splitArrow(name string) (local, remote string, ok bool) {
	i := strings.Index(name, "->")
	if i < 0 {
		return "", "", false
	}
	return name[:i], name[i+2:], true
}

func parseNetstatBSDEstablished(out string) []RawConn {
	var res []RawConn
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") {
			continue
		}
		st := strings.ToUpper(f[len(f)-1])
		if st != "ESTABLISHED" {
			continue
		}
		lh, lp, ok1 := splitHostPort(f[3])
		rh, rp, ok2 := splitHostPort(f[4])
		if !ok1 || !ok2 {
			continue
		}
		res = append(res, RawConn{LocalAddr: lh, LocalPort: lp, RemoteAddr: rh, RemotePort: rp})
	}
	return res
}

func parseNetstatWinEstablished(out string) []RawConn {
	var res []RawConn
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 || f[0] != "TCP" || !strings.EqualFold(f[3], "ESTABLISHED") {
			continue
		}
		lh, lp, ok1 := splitHostPort(f[1])
		rh, rp, ok2 := splitHostPort(f[2])
		if !ok1 || !ok2 {
			continue
		}
		pid := 0
		if len(f) >= 5 {
			pid, _ = strconv.Atoi(f[4])
		}
		res = append(res, RawConn{LocalAddr: lh, LocalPort: lp, RemoteAddr: rh, RemotePort: rp, PID: pid})
	}
	return res
}

type procEst struct {
	LocalAddr, RemoteAddr string
	LocalPort, RemotePort int
	Inode                 string
}

func parseProcNetEstablished(r io.Reader) []procEst {
	var res []procEst
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "01" {
			continue
		}
		lip, lp, ok1 := parseProcAddr(f[1])
		rip, rp, ok2 := parseProcAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		res = append(res, procEst{lip, rip, lp, rp, f[9]})
	}
	return res
}

func parseProcAddr(s string) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.ParseInt(s[i+1:], 16, 32)
	if err != nil {
		return "", 0, false
	}
	ip := hexIP(s[:i])
	if ip == "" {
		return "", 0, false
	}
	return ip, int(port), true
}

func listLinuxEstablished(proc string) ([]RawConn, error) {
	var socks []procEst
	var firstErr error
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		fh, err := os.Open(filepath.Join(proc, f))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		socks = append(socks, parseProcNetEstablished(fh)...)
		fh.Close()
	}
	if len(socks) == 0 && firstErr != nil {
		return nil, firstErr
	}
	owner := linuxSocketOwners(proc)
	var res []RawConn
	for _, sk := range socks {
		o := owner[sk.Inode]
		res = append(res, RawConn{
			LocalAddr: sk.LocalAddr, LocalPort: sk.LocalPort,
			RemoteAddr: sk.RemoteAddr, RemotePort: sk.RemotePort,
			PID: o.PID, Process: preferFullProcessName(o.Process, linuxPIDName(proc, o.PID)),
		})
	}
	return res, nil
}

// ---- graph ---------------------------------------------------------------------

func (s *Scanner) attachConnectionMap(n *model.Network) {
	if n == nil {
		return
	}
	listeners, _ := s.listListeners()
	if s.cfg.Listeners == nil {
		s.fillListenerCmdlines(listeners)
		s.enrichListenerNames(listeners)
	}
	conns, err := s.listEstablished()
	if err != nil && len(conns) == 0 {
		s.note("connection map: established sockets unavailable: " + firstLine(err.Error()))
	}
	if s.cfg.Connections == nil {
		s.fillConnCmdlines(conns)
		s.enrichConnNames(conns)
	}
	if len(conns) > maxRawConns {
		conns = conns[:maxRawConns]
	}
	cm := BuildConnectionMap(listeners, conns, s.rep.Inventory.Listeners, s.readFirewall())
	n.ConnectionMap = cm
	if cm != nil {
		n.Sources = append(n.Sources, cm.Sources...)
	}
}

func (s *Scanner) fillConnCmdlines(raw []RawConn) {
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

// BuildConnectionMap turns listeners and established sockets into a labeled graph.
func BuildConnectionMap(listeners []RawListener, conns []RawConn, inventory []model.Listener, fw model.FirewallInfo) *model.ConnectionMap {
	cm := &model.ConnectionMap{
		Nodes:    []model.ConnNode{},
		Edges:    []model.ConnEdge{},
		Firewall: fw,
		Sources:  []string{"listening sockets", "established TCP connections"},
		Caveat:   connectionCaveat,
	}
	if fw.Status == "" {
		cm.Firewall.Status = "unknown"
	}

	type listenAgg struct {
		port    int
		scope   string
		addrs   []string
		process string
		pid     int
		cmd     string
	}
	byPort := map[int]*listenAgg{}
	rank := map[string]int{"loopback": 0, "interface": 1, "all-interfaces": 2}
	listenPorts := map[int]bool{}
	for _, l := range listeners {
		sc := Scope(l.Addr)
		a := byPort[l.Port]
		if a == nil {
			a = &listenAgg{port: l.Port, scope: sc, process: l.Process, pid: l.PID, cmd: l.Cmdline}
			byPort[l.Port] = a
		}
		if rank[sc] > rank[a.scope] {
			a.scope = sc
		}
		a.addrs = append(a.addrs, l.Addr)
		if a.process == "" {
			a.process, a.pid, a.cmd = l.Process, l.PID, l.Cmdline
		}
		listenPorts[l.Port] = true
	}

	nodes := map[string]model.ConnNode{}
	addNode := func(n model.ConnNode) {
		if _, ok := nodes[n.ID]; !ok {
			nodes[n.ID] = n
		}
	}

	for _, z := range []string{"loopback", "lan", "tailnet", "internet"} {
		addNode(model.ConnNode{ID: "zone:" + z, Kind: "zone", Label: zoneTitle(z), Zone: z, Exposure: exposureForZone(z)})
	}

	procID := func(process string, pid int, product string) string {
		if product != "" && product != process {
			return "proc:" + product
		}
		if process != "" {
			return "proc:" + process
		}
		if pid > 0 {
			return fmt.Sprintf("proc:pid-%d", pid)
		}
		return "proc:unknown"
	}

	var ports []int
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	for _, port := range ports {
		a := byPort[port]
		product, ai := ProductName(a.process, a.cmd, port, inventory)
		pid := a.pid
		proc := a.process
		id := procID(proc, pid, product)
		exp := exposureForScope(a.scope)
		addNode(model.ConnNode{
			ID: id, Kind: "process", Label: product, Product: productIfAI(product, ai),
			Process: proc, PID: pid, Exposure: exp, AI: ai,
		})
		if existing, ok := nodes[id]; ok {
			existing.Exposure = worseExposure(existing.Exposure, exp)
			existing.AI = existing.AI || ai
			nodes[id] = existing
		}
		portID := fmt.Sprintf("port:%d", port)
		addNode(model.ConnNode{
			ID: portID, Kind: "port", Label: portLabel(product, port), Product: productIfAI(product, ai),
			Process: proc, PID: pid, Port: port, Bind: strings.Join(dedupe(a.addrs), ","),
			Scope: a.scope, Exposure: exp, AI: ai,
		})
		cm.Edges = append(cm.Edges, model.ConnEdge{
			From: id, To: portID, Kind: "listen",
			Label:    fmt.Sprintf("%s listens on :%d (%s)", product, port, bindWords(a.scope)),
			Count:    1,
			Exposure: exp,
			Loopback: a.scope == "loopback",
		})
	}

	type edgeKey struct{ from, to, kind string }
	agg := map[edgeKey]*model.ConnEdge{}
	addEdge := func(e model.ConnEdge) {
		k := edgeKey{e.From, e.To, e.Kind}
		if prev, ok := agg[k]; ok {
			prev.Count += e.Count
			prev.Exposure = worseExposure(prev.Exposure, e.Exposure)
			return
		}
		cp := e
		if cp.Count == 0 {
			cp.Count = 1
		}
		agg[k] = &cp
	}

	for _, c := range conns {
		localZone := ClassifyZone(c.LocalAddr)
		remoteZone := ClassifyZone(c.RemoteAddr)
		product, ai := ProductName(c.Process, c.Cmdline, 0, inventory)
		fromProc := procID(c.Process, c.PID, product)
		if _, ok := nodes[fromProc]; !ok {
			addNode(model.ConnNode{
				ID: fromProc, Kind: "process", Label: product, Product: productIfAI(product, ai),
				Process: c.Process, PID: c.PID, Exposure: exposureForZone(remoteZone), AI: ai,
			})
		}

		// Loopback sockets that do not touch a known listener are leftover noise.
		if remoteZone == "loopback" && !listenPorts[c.RemotePort] && !listenPorts[c.LocalPort] {
			continue
		}

		// Local client talking to a local listener: Open WebUI -> Ollama :11434
		if listenPorts[c.RemotePort] && (remoteZone == "loopback" || isLocalAddr(c.RemoteAddr, listeners)) {
			server := byPort[c.RemotePort]
			serverName, serverAI := ProductName(server.process, server.cmd, server.port, inventory)
			clientName := product
			if clientName == "" || clientName == "unknown" {
				clientName = c.Process
			}
			if clientName == "" {
				clientName = "local process"
			}
			portID := fmt.Sprintf("port:%d", c.RemotePort)
			addEdge(model.ConnEdge{
				From: fromProc, To: portID, Kind: "established",
				Label:    fmt.Sprintf("%s -> %s", clientName, portLabel(serverName, c.RemotePort)),
				Count:    1,
				Exposure: "localhost",
				Loopback: true,
			})
			_ = serverAI
			continue
		}

		// Inbound: remote peer connected to a local listener.
		if listenPorts[c.LocalPort] && remoteZone != "loopback" {
			server := byPort[c.LocalPort]
			serverName, _ := ProductName(server.process, server.cmd, server.port, inventory)
			peerID := peerNodeID(c.RemoteAddr, remoteZone)
			addNode(model.ConnNode{
				ID: peerID, Kind: "peer", Label: c.RemoteAddr, Zone: remoteZone,
				Exposure: exposureForZone(remoteZone),
			})
			portID := fmt.Sprintf("port:%d", c.LocalPort)
			addEdge(model.ConnEdge{
				From: peerID, To: portID, Kind: "established",
				Label:    fmt.Sprintf("%s -> %s", c.RemoteAddr, portLabel(serverName, c.LocalPort)),
				Count:    1,
				Exposure: exposureForZone(remoteZone),
				Loopback: false,
			})
			addEdge(model.ConnEdge{
				From: peerID, To: "zone:" + remoteZone, Kind: "established",
				Label:    zoneTitle(remoteZone),
				Count:    1,
				Exposure: exposureForZone(remoteZone),
			})
			continue
		}

		// Outbound from this computer to a peer.
		if remoteZone != "loopback" && !listenPorts[c.LocalPort] {
			peerID := peerNodeID(c.RemoteAddr, remoteZone)
			addNode(model.ConnNode{
				ID: peerID, Kind: "peer", Label: peerLabel(c.RemoteAddr, c.RemotePort), Zone: remoteZone,
				Exposure: exposureForZone(remoteZone), Port: c.RemotePort,
			})
			clientName := product
			if clientName == "" {
				clientName = "local process"
			}
			addEdge(model.ConnEdge{
				From: fromProc, To: peerID, Kind: "established",
				Label:    fmt.Sprintf("%s -> %s", clientName, peerLabel(c.RemoteAddr, c.RemotePort)),
				Count:    1,
				Exposure: exposureForZone(remoteZone),
			})
			_ = localZone
		}
	}

	for _, e := range agg {
		cm.Edges = append(cm.Edges, *e)
	}

	// Stable node order: processes, ports, zones, peers.
	order := map[string]int{"process": 0, "port": 1, "zone": 2, "peer": 3}
	for _, n := range nodes {
		cm.Nodes = append(cm.Nodes, n)
	}
	sort.SliceStable(cm.Nodes, func(i, j int) bool {
		if order[cm.Nodes[i].Kind] != order[cm.Nodes[j].Kind] {
			return order[cm.Nodes[i].Kind] < order[cm.Nodes[j].Kind]
		}
		if cm.Nodes[i].Port != cm.Nodes[j].Port {
			return cm.Nodes[i].Port < cm.Nodes[j].Port
		}
		return cm.Nodes[i].Label < cm.Nodes[j].Label
	})
	sort.SliceStable(cm.Edges, func(i, j int) bool {
		if cm.Edges[i].Kind != cm.Edges[j].Kind {
			return cm.Edges[i].Kind < cm.Edges[j].Kind
		}
		if cm.Edges[i].Label != cm.Edges[j].Label {
			return cm.Edges[i].Label < cm.Edges[j].Label
		}
		return cm.Edges[i].From < cm.Edges[j].From
	})

	if len(cm.Nodes) > maxConnNodes || len(cm.Edges) > maxConnEdges {
		cm = capConnectionMap(cm)
	}
	return cm
}

func productIfAI(name string, ai bool) string {
	if ai {
		return name
	}
	return ""
}

func bindWords(scope string) string {
	switch scope {
	case "loopback":
		return "this computer only"
	case "interface":
		return "one network interface"
	default:
		return "all interfaces"
	}
}

func peerNodeID(addr, zone string) string {
	return "peer:" + zone + ":" + addr
}

func peerLabel(addr string, port int) string {
	if port > 0 {
		return fmt.Sprintf("%s:%d", addr, port)
	}
	return addr
}

func isLocalAddr(addr string, listeners []RawListener) bool {
	if ClassifyZone(addr) == "loopback" {
		return true
	}
	for _, l := range listeners {
		if l.Addr == addr {
			return true
		}
	}
	return false
}

func capConnectionMap(cm *model.ConnectionMap) *model.ConnectionMap {
	keep := map[string]bool{}
	var nodes []model.ConnNode
	// Always keep zones, AI nodes, and exposed ports.
	for _, n := range cm.Nodes {
		if n.Kind == "zone" || n.AI || n.Exposure == "internet" || n.Exposure == "lan" {
			keep[n.ID] = true
			nodes = append(nodes, n)
		}
	}
	for _, n := range cm.Nodes {
		if keep[n.ID] {
			continue
		}
		if len(nodes) >= maxConnNodes {
			cm.Omitted++
			continue
		}
		keep[n.ID] = true
		nodes = append(nodes, n)
	}
	var edges []model.ConnEdge
	for _, e := range cm.Edges {
		if !keep[e.From] || !keep[e.To] {
			cm.Omitted++
			continue
		}
		if len(edges) >= maxConnEdges {
			cm.Omitted++
			continue
		}
		edges = append(edges, e)
	}
	cm.Nodes, cm.Edges = nodes, edges
	return cm
}

func (s *Scanner) attachConnectionFindings() {
	if s.rep.Network == nil || s.rep.Network.ConnectionMap == nil {
		return
	}
	byPort := map[int][]string{}
	for _, f := range s.rep.Findings {
		if f.Severity < model.Low {
			continue
		}
		port := findingPort(f)
		if port > 0 {
			byPort[port] = append(byPort[port], f.ID)
		}
	}
	cm := s.rep.Network.ConnectionMap
	for i := range cm.Nodes {
		n := &cm.Nodes[i]
		if n.Port > 0 {
			n.FindingIDs = append([]string(nil), byPort[n.Port]...)
		}
	}
	// Copy finding badges onto the owning process.
	portFindings := map[string][]string{}
	for _, n := range cm.Nodes {
		if n.Kind == "port" && len(n.FindingIDs) > 0 {
			portFindings[n.Process] = append(portFindings[n.Process], n.FindingIDs...)
			if n.Product != "" {
				portFindings[n.Product] = append(portFindings[n.Product], n.FindingIDs...)
			}
		}
	}
	for i := range cm.Nodes {
		n := &cm.Nodes[i]
		if n.Kind != "process" {
			continue
		}
		ids := append([]string(nil), portFindings[n.Process]...)
		ids = append(ids, portFindings[n.Product]...)
		ids = append(ids, portFindings[n.Label]...)
		n.FindingIDs = dedupe(ids)
	}
}

func findingPort(f model.Finding) int {
	if strings.HasPrefix(f.Path, "tcp/") {
		p, _ := strconv.Atoi(strings.TrimPrefix(f.Path, "tcp/"))
		return p
	}
	return 0
}
