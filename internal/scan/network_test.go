package scan

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"snuglai-scan/internal/fixture"
	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
)

func ifaceByName(ifs []rawIface, n string) *rawIface {
	for i := range ifs {
		if ifs[i].Name == n {
			return &ifs[i]
		}
	}
	return nil
}

func TestParseLinuxIPAddrRouteNeigh(t *testing.T) {
	ifs := parseIPAddr(fixture.LinuxIPAddr)
	if len(ifs) != 7 {
		t.Fatalf("want 7 interfaces, got %d", len(ifs))
	}
	if e := ifaceByName(ifs, "enp3s0"); e == nil || !e.Up || e.Addrs[0] != "192.168.1.42/24" {
		t.Errorf("enp3s0: %+v", e)
	}
	if w := ifaceByName(ifs, "wlp2s0"); w == nil || w.Up {
		t.Errorf("wlp2s0 (NO-CARRIER/DOWN) must not be up: %+v", w)
	}
	if v := ifaceByName(ifs, "veth12ab34c"); v == nil {
		t.Errorf("veth with @ suffix must parse")
	}
	built := buildIfaces(ifs)
	var names []string
	kinds := map[string]string{}
	for _, f := range built {
		names = append(names, f.Name)
		kinds[f.Name] = f.Kind
	}
	if strings.Join(names, ",") != "lo,enp3s0,docker0,br-3f9a1c2d4e5b,tailscale0" {
		t.Errorf("interfaces: %v", names)
	}
	if kinds["lo"] != "loopback" || kinds["enp3s0"] != "ethernet" || kinds["docker0"] != "docker" || kinds["br-3f9a1c2d4e5b"] != "docker" || kinds["tailscale0"] != "tailscale" {
		t.Errorf("kinds: %v", kinds)
	}
	for _, f := range built {
		for _, a := range f.Addrs {
			if strings.HasPrefix(a, "fe80") {
				t.Errorf("link-local v6 leaked into map: %s", a)
			}
		}
	}
	gw, dev := parseIPRoute(fixture.LinuxIPRoute)
	if gw != "192.168.1.1" || dev != "enp3s0" {
		t.Errorf("gateway = %q %q (lowest metric wins)", gw, dev)
	}
	nb, v6 := parseIPNeigh(linuxNeighForTest())
	if len(nb) != 3 || v6 != 1 {
		t.Errorf("neigh: %d entries, %d v6 skipped: %+v", len(nb), v6, nb)
	}
	if nb[0].MAC != "78:8a:20:11:22:33" || nb[0].State != "reachable" || nb[0].Iface != "enp3s0" {
		t.Errorf("first neighbor: %+v", nb[0])
	}
}

func linuxNeighForTest() string {
	return "192.168.1.1 dev enp3s0 lladdr 78:8A:20:11:22:33 REACHABLE\n" +
		"192.168.1.99 dev enp3s0  FAILED\n" +
		"192.168.1.100 dev enp3s0 INCOMPLETE\n" +
		"224.0.0.251 dev enp3s0 lladdr 01:00:5e:00:00:fb PERMANENT\n" +
		"192.168.1.255 dev enp3s0 lladdr ff:ff:ff:ff:ff:ff PERMANENT\n" +
		"192.168.1.20 dev enp3s0 lladdr 00:80:77:ab:cd:ef STALE\n" +
		"172.17.0.2 dev docker0 lladdr 02:42:ac:11:00:02 REACHABLE\n" +
		"fe80::1 dev enp3s0 lladdr 78:8a:20:11:22:33 router STALE\n"
}

func TestParseResolvConfAndSystemdStub(t *testing.T) {
	got := parseResolvConf(fixture.LinuxResolvConf)
	if strings.Join(got, ",") != "192.168.1.1,1.1.1.1" {
		t.Errorf("dns: %v", got)
	}
	if g := parseResolvConf("nameserver fe80::1%eth0\n# nameserver 9.9.9.9\n"); len(g) != 1 || g[0] != "fe80::1" {
		t.Errorf("zone id / comments: %v", g)
	}
}

func TestParseMacOSOutputs(t *testing.T) {
	ifs := parseIfconfig(fixture.MacIfconfig)
	built := buildIfaces(ifs)
	got := map[string]model.NetIface{}
	var names []string
	for _, f := range built {
		got[f.Name] = f
		names = append(names, f.Name)
	}
	// en1 is inactive, awdl0 is IPv6-link-local only, utun4 has only link-local v6
	if strings.Join(names, ",") != "lo0,en0,bridge100,utun3" {
		t.Fatalf("interfaces: %v", names)
	}
	if got["en0"].Addrs[0] != "192.168.1.42/24" {
		t.Errorf("netmask hex conversion: %v", got["en0"].Addrs)
	}
	if got["utun3"].Kind != "tailscale" || got["bridge100"].Kind != "bridge" || got["lo0"].Kind != "loopback" || got["en0"].Kind != "ethernet" {
		t.Errorf("kinds: %+v", got)
	}
	if got["utun3"].Addrs[0] != "100.101.102.103/32" {
		t.Errorf("utun3 addr: %v", got["utun3"].Addrs)
	}
	gw, dev := parseNetstatRN(fixture.MacNetstatRN)
	if gw != "192.168.1.1" || dev != "en0" {
		t.Errorf("netstat -rn: %q %q (scoped/link# default must be ignored)", gw, dev)
	}
	dns := parseScutilDNS(fixture.MacScutilDNS)
	if strings.Join(dedupe(dns), ",") != "192.168.1.1,1.1.1.1" {
		t.Errorf("scutil dns: %v", dns)
	}
	arp := "? (10.0.0.1) at 0:80:77:a:b:c on en0 ifscope [ethernet]\n? (10.0.0.2) at (incomplete) on en0 ifscope [ethernet]\nmdns.mcast.net (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n? (10.0.0.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
	nb := parseArpAn(arp)
	if len(nb) != 1 || nb[0].MAC != "00:80:77:0a:0b:0c" {
		t.Errorf("arp -an normalization/filtering: %+v", nb)
	}
}

func TestParseProcArp(t *testing.T) {
	txt := "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         78:8a:20:11:22:33     *        eth0\n192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	nb := parseProcArp(txt)
	if len(nb) != 1 || nb[0].IP != "192.168.1.1" {
		t.Errorf("proc arp: %+v", nb)
	}
}

func TestMaskVendorAndPrivateMAC(t *testing.T) {
	if MaskMAC("a4:83:e7:9c:41:d2") != "a4:83:e7:xx:xx:xx" {
		t.Error("mask")
	}
	if v := vendorFor("a4:83:e7:9c:41:d2"); v != "Apple" {
		t.Errorf("vendor %q", v)
	}
	if v := vendorFor("da:a1:19:7f:2b:c6"); !strings.Contains(v, "Private") {
		t.Errorf("locally administered MAC must be flagged private/randomized, got %q", v)
	}
	if v := vendorFor("02:42:ac:11:00:02"); v != "Docker container" {
		t.Errorf("docker mac: %q", v)
	}
	if v := vendorFor("00:11:22:33:44:55"); v != "" {
		t.Errorf("unknown OUI must give no vendor, got %q", v)
	}
	if normalizeMAC("0:80:77:a:b:c") != "00:80:77:0a:0b:0c" || normalizeMAC("garbage") != "" {
		t.Error("normalizeMAC")
	}
}

func TestNeighborCapKeepsGatewayFirst(t *testing.T) {
	var sb strings.Builder
	for i := 2; i < 40; i++ {
		fmt.Fprintf(&sb, "192.168.1.%d dev eth0 lladdr 3c:07:54:00:00:%02x STALE\n", i, i)
	}
	sb.WriteString("192.168.1.250 dev eth0 lladdr 78:8a:20:11:22:33 REACHABLE\n") // gateway, sorted last by IP
	r := runNet(t, "linux", map[string]string{
		"ip_addr":  "2: eth0: <BROADCAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 192.168.1.5/24 scope global eth0\n",
		"ip_route": "default via 192.168.1.250 dev eth0\n",
		"ip_neigh": sb.String(),
	}, false)
	n := r.Network
	if len(n.Neighbors) != 20 || n.NeighborsTotal != 39 || n.NeighborsOmitted != 19 {
		t.Fatalf("cap: shown=%d total=%d omitted=%d", len(n.Neighbors), n.NeighborsTotal, n.NeighborsOmitted)
	}
	if !n.Neighbors[0].Gateway || n.Neighbors[0].IP != "192.168.1.250" {
		t.Errorf("gateway must come first: %+v", n.Neighbors[0])
	}
}

// runNet runs the scanner with an injected read-only command table (no real commands run).
func runNet(t *testing.T, goos string, cmds map[string]string, showMACs bool) *model.Report {
	t.Helper()
	dir := t.TempDir()
	p, err := fixture.Build(dir, goos)
	if err != nil {
		t.Fatal(err)
	}
	return Run(Config{Home: p.Home, SysRoot: p.SysRoot, OS: goos, Arch: "test", Env: func(string) string { return "" }, ShowMACs: showMACs,
		NetCmd: func(key string) (string, error) {
			if v, ok := cmds[key]; ok {
				return v, nil
			}
			return "", fmt.Errorf("not available in test")
		}})
}

func TestRunNetworkLinuxFixture(t *testing.T) {
	r, p := runFixture(t, "linux", false, "")
	n := r.Network
	if n == nil {
		t.Fatal("no network")
	}
	if n.Gateway != "192.168.1.1" || n.GatewayIface != "enp3s0" {
		t.Errorf("gateway %q %q", n.Gateway, n.GatewayIface)
	}
	if strings.Join(n.DNS, ",") != "192.168.1.1,1.1.1.1" {
		t.Errorf("dns %v", n.DNS)
	}
	if len(n.Neighbors) != 8 || !n.Neighbors[0].Gateway || n.Neighbors[0].Vendor != "Ubiquiti" {
		t.Errorf("neighbors: %+v", n.Neighbors)
	}
	if len(n.DockerNetworks) != 2 || n.DockerNetworks[1].Name != "ai-stack_default" || n.DockerNetworks[1].Containers != 3 {
		t.Errorf("docker nets: %+v", n.DockerNetworks)
	}
	kinds := map[string]bool{}
	for _, f := range n.Interfaces {
		kinds[f.Kind] = true
	}
	for _, k := range []string{"loopback", "ethernet", "docker", "tailscale"} {
		if !kinds[k] {
			t.Errorf("missing interface kind %s", k)
		}
	}
	assertMACsMasked(t, r, p, false)
	if n.Caveat != report.NetworkCaveat || !strings.Contains(n.Caveat, "no network scanning") {
		t.Error("caveat")
	}
}

func TestRunNetworkDarwinFixture(t *testing.T) {
	r, p := runFixture(t, "darwin", false, "")
	n := r.Network
	if n == nil {
		t.Fatal("no network")
	}
	if n.Gateway != "192.168.1.1" || n.GatewayIface != "en0" {
		t.Errorf("gateway %q %q", n.Gateway, n.GatewayIface)
	}
	if strings.Join(n.DNS, ",") != "192.168.1.1,1.1.1.1" {
		t.Errorf("dns %v", n.DNS)
	}
	if len(n.Neighbors) != 7 {
		t.Errorf("want 7 usable neighbors (incomplete/broadcast/multicast dropped), got %d: %+v", len(n.Neighbors), n.Neighbors)
	}
	for _, nb := range n.Neighbors {
		if nb.IP == "192.168.1.20" && nb.Vendor != "Brother" {
			t.Errorf("non-zero-padded macOS MAC not normalized for vendor lookup: %+v", nb)
		}
	}
	assertMACsMasked(t, r, p, false)
}

func TestShowMACsUnmasks(t *testing.T) {
	dir := t.TempDir()
	p, _ := fixture.Build(dir, "linux")
	r := Run(Config{Home: p.Home, SysRoot: p.SysRoot, OS: "linux", Env: func(string) string { return "" }, ShowMACs: true})
	jb, _ := report.JSON(r)
	if !strings.Contains(string(jb), p.MACs["laptop"]) || r.Network.MACsMasked {
		t.Error("--show-macs must include full MACs in JSON")
	}
}

func assertMACsMasked(t *testing.T, r *model.Report, p *fixture.Planted, _ bool) {
	t.Helper()
	jb, _ := report.JSON(r)
	hb, _ := report.HTML(r)
	var tb bytes.Buffer
	report.Text(&tb, r, false, "/x/r.html", "/x/r.json")
	for name, out := range map[string]string{"json": string(jb), "html": string(hb), "text": tb.String()} {
		for k, mac := range p.MACs {
			if strings.Contains(out, mac) {
				t.Errorf("[%s] full MAC for %s leaked", name, k)
			}
			if strings.Contains(out, mac[9:]) { // device-specific half
				t.Errorf("[%s] device half of MAC for %s leaked", name, k)
			}
		}
	}
	if !strings.Contains(string(jb), "78:8a:20:xx:xx:xx") {
		t.Error("masked gateway MAC missing from JSON")
	}
}

// TestNetworkStepOnlyUsesReadOnlyCommands records every command key the network step asks for and
// asserts it is on the passive allow-list (no ping, nmap, traceroute, arp -s, ...).
func TestNetworkStepOnlyUsesReadOnlyCommands(t *testing.T) {
	allowed := map[string]bool{}
	for k, argv := range netCommands {
		allowed[k] = true
		switch argv[0] {
		case "ping", "nmap", "traceroute", "tracert", "nslookup", "dig", "host", "arping", "nc", "curl":
			t.Errorf("active tool %s in allow-list", argv[0])
		}
		if argv[0] == "arp" && (len(argv) != 2 || argv[1] != "-an") {
			t.Errorf("arp may only be run as `arp -an` (print cache): %v", argv)
		}
		if argv[0] == "ip" && argv[len(argv)-1] != "addr" && argv[len(argv)-1] != "route" && argv[len(argv)-1] != "neigh" {
			t.Errorf("ip subcommand must be a read-only show: %v", argv)
		}
	}
	for _, goos := range []string{"linux", "darwin"} {
		var asked []string
		dir := t.TempDir()
		p, _ := fixture.Build(dir, goos)
		Run(Config{Home: p.Home, SysRoot: p.SysRoot, OS: goos, Env: func(string) string { return "" },
			NetCmd: func(key string) (string, error) { asked = append(asked, key); return "", fmt.Errorf("none") }})
		if len(asked) == 0 {
			t.Errorf("%s: network step asked for nothing", goos)
		}
		for _, k := range asked {
			if !allowed[k] && k != "docker_network" {
				t.Errorf("%s: command key %q is not on the passive allow-list", goos, k)
			}
		}
	}
}

func TestNetworkMissingCommandsDegradeGracefully(t *testing.T) {
	r := runNet(t, "linux", map[string]string{}, false)
	if r.Network == nil || len(r.Network.Interfaces) != 0 || r.Network.Gateway != "" {
		t.Errorf("expected empty-but-present network: %+v", r.Network)
	}
	if _, err := report.HTML(r); err != nil {
		t.Fatal(err)
	}
}
