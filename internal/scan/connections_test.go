package scan

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"snuglai-scan/internal/fixture"
	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
)

func TestClassifyZone(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":           "loopback",
		"::1":                 "loopback",
		"localhost":           "loopback",
		"192.168.1.88":        "lan",
		"10.0.0.5":            "lan",
		"172.18.0.4":          "lan",
		"169.254.10.2":        "lan",
		"fe80::1":             "lan",
		"fd00::5":             "lan",
		"100.64.0.1":          "tailnet",
		"100.102.1.20":        "tailnet",
		"100.127.255.254":     "tailnet",
		"fd7a:115c:a1e0::20":  "tailnet",
		"8.8.8.8":             "internet",
		"1.1.1.1":             "internet",
		"2001:db8::1":         "internet",
		"::ffff:192.168.1.10": "lan",
	}
	for addr, want := range cases {
		if got := ClassifyZone(addr); got != want {
			t.Errorf("ClassifyZone(%q)=%q want %q", addr, got, want)
		}
	}
}

func TestProductNameAndPortLabel(t *testing.T) {
	inv := []model.Listener{{Port: 11434, Service: "Ollama"}, {Port: 4000, Service: "LiteLLM proxy"}}
	if name, ai := ProductName("ollama", "", 11434, inv); name != "Ollama" || !ai {
		t.Errorf("ollama: %q ai=%v", name, ai)
	}
	if name, _ := ProductName("litellm", "", 4000, inv); name != "LiteLLM" {
		t.Errorf("litellm short name: %q", name)
	}
	if name, ai := ProductName("n8n", "n8n start", 5678, nil); name != "n8n" || !ai {
		t.Errorf("n8n: %q ai=%v", name, ai)
	}
	if name, ai := ProductName("node", "node /opt/open-webui/backend/open-webui serve", 3000, nil); name != "Open WebUI" || !ai {
		t.Errorf("open webui from cmdline: %q ai=%v", name, ai)
	}
	if name, ai := ProductName("sshd", "", 22, nil); name != "sshd" || ai {
		t.Errorf("plain process: %q ai=%v", name, ai)
	}
	if name, ai := ProductName("", "", 22, nil); name != "unidentified" || ai {
		t.Errorf("missing process: %q ai=%v", name, ai)
	}
	if got := portLabel("Ollama", 11434); got != "Ollama :11434" {
		t.Errorf("port label %q", got)
	}
}

func TestBuildConnectionMapAggregationAndLabels(t *testing.T) {
	listeners := []RawListener{
		{Addr: "127.0.0.1", Port: 11434, Process: "ollama", PID: 11},
		{Addr: "0.0.0.0", Port: 3000, Process: "node", PID: 12, Cmdline: "open-webui serve"},
		{Addr: "127.0.0.1", Port: 4000, Process: "litellm", PID: 13},
		{Addr: "0.0.0.0", Port: 5678, Process: "n8n", PID: 14},
	}
	conns := []RawConn{
		{LocalAddr: "127.0.0.1", LocalPort: 49153, RemoteAddr: "127.0.0.1", RemotePort: 11434, Process: "node", Cmdline: "open-webui serve", PID: 12},
		{LocalAddr: "127.0.0.1", LocalPort: 49154, RemoteAddr: "127.0.0.1", RemotePort: 11434, Process: "node", Cmdline: "open-webui serve", PID: 12},
		{LocalAddr: "192.168.1.42", LocalPort: 3000, RemoteAddr: "192.168.1.88", RemotePort: 54321, Process: "node", Cmdline: "open-webui serve", PID: 12},
		{LocalAddr: "100.101.102.103", LocalPort: 11434, RemoteAddr: "100.102.1.20", RemotePort: 57868, Process: "ollama", PID: 11},
	}
	inv := []model.Listener{
		{Port: 11434, Service: "Ollama", Scope: "loopback"},
		{Port: 3000, Service: "Open WebUI", Scope: "all-interfaces"},
		{Port: 4000, Service: "LiteLLM proxy", Scope: "loopback"},
	}
	cm := BuildConnectionMap(listeners, conns, inv, model.FirewallInfo{Status: "on", Source: "test"})
	if cm == nil || len(cm.Nodes) == 0 || len(cm.Edges) == 0 {
		t.Fatal("empty connection map")
	}
	labels := map[string]bool{}
	for _, n := range cm.Nodes {
		labels[n.Label] = true
	}
	for _, want := range []string{"Ollama", "Open WebUI", "LiteLLM", "n8n", "Ollama :11434", "Open WebUI :3000", "LiteLLM :4000", "n8n :5678", "This computer", "Local network", "Tailnet", "Internet"} {
		if !labels[want] {
			t.Errorf("missing node label %q in %v", want, labels)
		}
	}
	var webuiToOllama *model.ConnEdge
	for i := range cm.Edges {
		if cm.Edges[i].Label == "Open WebUI -> Ollama :11434" {
			webuiToOllama = &cm.Edges[i]
		}
	}
	if webuiToOllama == nil {
		t.Fatalf("missing aggregated edge Open WebUI -> Ollama :11434; edges=%v", edgeLabels(cm))
	}
	if webuiToOllama.Count != 2 {
		t.Errorf("repeated connection count=%d want 2", webuiToOllama.Count)
	}
	foundLAN, foundTail := false, false
	for _, n := range cm.Nodes {
		if n.Kind == "peer" && n.Label == "192.168.1.88" && n.Zone == "lan" {
			foundLAN = true
		}
		if n.Kind == "peer" && n.Label == "100.102.1.20" && n.Zone == "tailnet" {
			foundTail = true
		}
	}
	if !foundLAN || !foundTail {
		t.Errorf("peers missing lan=%v tailnet=%v nodes=%v", foundLAN, foundTail, nodeLabels(cm))
	}
	var n8nPort *model.ConnNode
	for i := range cm.Nodes {
		if cm.Nodes[i].Label == "n8n :5678" {
			n8nPort = &cm.Nodes[i]
		}
	}
	if n8nPort == nil || n8nPort.Exposure != "internet" || n8nPort.Scope != "all-interfaces" {
		t.Errorf("n8n all-interfaces exposure: %+v", n8nPort)
	}
}

func TestParseEstablishedFormats(t *testing.T) {
	lsof := parseLsofEstablished("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode 12 u IPv4 0x1 0t0 TCP 127.0.0.1:49153->127.0.0.1:11434 (ESTABLISHED)\n")
	if len(lsof) != 1 || lsof[0].RemotePort != 11434 || lsof[0].Process != "node" {
		t.Errorf("lsof established: %+v", lsof)
	}
	bsd := parseNetstatBSDEstablished("tcp4 0 0 127.0.0.1.11434 127.0.0.1.49153 ESTABLISHED\n")
	if len(bsd) != 1 || bsd[0].LocalPort != 11434 {
		t.Errorf("bsd established: %+v", bsd)
	}
	win := parseNetstatWinEstablished("  TCP    127.0.0.1:49153    127.0.0.1:11434    ESTABLISHED    12\n")
	if len(win) != 1 || win[0].PID != 12 || win[0].RemotePort != 11434 {
		t.Errorf("win established: %+v", win)
	}
}

func TestConnectionMapJSONShapeAndFixture(t *testing.T) {
	p, err := fixture.Build(t.TempDir(), "linux")
	if err != nil {
		t.Fatal(err)
	}
	r := Run(Config{Home: p.Home, SysRoot: p.SysRoot, OS: "linux", Env: func(string) string { return "" }})
	if r.Network == nil || r.Network.ConnectionMap == nil {
		t.Fatal("connection_map missing from report")
	}
	cm := r.Network.ConnectionMap
	if cm.Firewall.Status != "on" {
		t.Errorf("fixture firewall status=%q want on", cm.Firewall.Status)
	}
	jb, err := report.JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(jb, &raw); err != nil {
		t.Fatal(err)
	}
	netw, _ := raw["network"].(map[string]any)
	got, _ := netw["connection_map"].(map[string]any)
	if got == nil {
		t.Fatal("JSON missing network.connection_map")
	}
	for _, k := range []string{"nodes", "edges", "firewall", "sources", "caveat"} {
		if _, ok := got[k]; !ok {
			t.Errorf("connection_map missing %s", k)
		}
	}
	html, err := report.HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(html)
	for _, want := range []string{"Connection map", "Ollama :11434", "Open WebUI", "Hide loopback", "AI services only", "Connections (plain table)"} {
		if !strings.Contains(s, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	pdf, err := report.PDF(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pdf), "Connection map") {
		t.Error("PDF missing connection map table")
	}
}

func TestFirewallUnknownWithoutReadableState(t *testing.T) {
	s := &Scanner{cfg: Config{OS: "linux", SysRoot: t.TempDir(), NetCmd: func(string) (string, error) {
		return "", os.ErrPermission
	}}}
	fw := s.readFirewall()
	if fw.Status != "unknown" {
		t.Errorf("unreadable firewall should be unknown, got %+v", fw)
	}
}

func edgeLabels(cm *model.ConnectionMap) []string {
	var out []string
	for _, e := range cm.Edges {
		out = append(out, e.Label)
	}
	return out
}

func nodeLabels(cm *model.ConnectionMap) []string {
	var out []string
	for _, n := range cm.Nodes {
		out = append(out, n.Label)
	}
	return out
}
