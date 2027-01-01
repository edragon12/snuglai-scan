package scan

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"snuglai-scan/internal/model"
)

// The network map is PASSIVE ONLY. It reads state this computer already has:
//   interfaces (ip addr / ifconfig), routes (ip route / netstat -rn), the DNS configuration
//   (resolv.conf / scutil --dns), the ARP/neighbor cache (ip neigh / arp -an) and Docker's
//   network list (docker network ls/inspect). It never pings, scans, resolves names, or sends
//   any packet to another host. `arp -an` / `ip neigh` only print the existing cache.

const networkCaveat = "Built from this computer's view only (no network scanning); devices that haven't talked to this computer recently won't appear."

const maxNeighbors = 20

// netCommands is the complete allow-list of external commands used by the network map.
var netCommands = map[string][]string{
	"ip_addr":    {"ip", "addr"},
	"ip_route":   {"ip", "route"},
	"ip_neigh":   {"ip", "neigh"},
	"ifconfig":   {"ifconfig"},
	"netstat_rn": {"netstat", "-rn", "-f", "inet"},
	"arp_an":     {"arp", "-an"},
	"scutil_dns": {"scutil", "--dns"},
	// Connection map and firewall: still read-only, never sudo.
	"lsof_listen":            {"lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN"},
	"lsof_established":       {"lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:ESTABLISHED"},
	"netstat_tcp":            {"netstat", "-an", "-p", "tcp"},
	"netstat_win":            {"netstat", "-ano", "-p", "TCP"},
	"socketfilterfw_global":  {"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"},
	"socketfilterfw_stealth": {"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"},
	"ufw_status":             {"ufw", "status"},
	"nft_tables":             {"nft", "list", "tables"},
	"netsh_fw":               {"netsh", "advfirewall", "show", "currentprofile"},
}

var extraBinDirs = []string{"/sbin", "/usr/sbin", "/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"}

func lookTool(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, d := range extraBinDirs {
		p := filepath.Join(d, name)
		if isExecFile(p) {
			return p, true
		}
	}
	return "", false
}

// netRun returns the output of an allow-listed read-only command (or the test/fixture substitute).
func (s *Scanner) netRun(key string) (string, error) {
	if s.cfg.NetCmd != nil {
		return s.cfg.NetCmd(key)
	}
	if s.cfg.SysRoot != "/" { // fixture mode: canned command outputs live under <sysroot>/fixture-cmds
		b, err := os.ReadFile(filepath.Join(s.cfg.SysRoot, "fixture-cmds", key+".txt"))
		return string(b), err
	}
	argv, ok := netCommands[key]
	if !ok {
		return "", fmt.Errorf("command %q is not allow-listed", key)
	}
	bin, found := lookTool(argv[0])
	if !found {
		return "", fmt.Errorf("%s not found", argv[0])
	}
	return runCmd(bin, argv[1:]...)
}

func (s *Scanner) netFixtureMode() bool { return s.cfg.NetCmd != nil || s.cfg.SysRoot != "/" }

// ---- intermediate types --------------------------------------------------------------------

type rawIface struct {
	Name  string
	Up    bool
	Addrs []string // CIDR strings
	Flags string
}

type rawNeighbor struct {
	IP, MAC, Iface, State string
}

// ---- Linux: ip addr -------------------------------------------------------------------------

var (
	ipAddrHdr = regexp.MustCompile(`^\d+:\s+([^:\s@]+)(?:@\S+)?:\s+<([^>]*)>.*?(?:\bstate (\w+))?`)
	ipInet    = regexp.MustCompile(`^\s+inet6?\s+(\S+)`)
)

func parseIPAddr(text string) []rawIface {
	var out []rawIface
	var cur *rawIface
	for _, ln := range strings.Split(text, "\n") {
		if m := ipAddrHdr.FindStringSubmatch(ln); m != nil {
			state := ""
			if i := strings.Index(ln, " state "); i >= 0 {
				state = strings.Fields(ln[i+7:])[0]
			}
			up := strings.Contains(","+m[2]+",", ",UP,") && state != "DOWN"
			out = append(out, rawIface{Name: m[1], Up: up, Flags: m[2]})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := ipInet.FindStringSubmatch(ln); m != nil {
			cur.Addrs = append(cur.Addrs, m[1])
		}
	}
	return out
}

// ---- macOS: ifconfig ------------------------------------------------------------------------

var (
	ifcHdr   = regexp.MustCompile(`^([A-Za-z0-9._\-]+):\s+flags=\w+<([^>]*)>`)
	ifcInet4 = regexp.MustCompile(`^\s+inet\s+(\d+\.\d+\.\d+\.\d+)(?:\s+-->\s+\S+)?\s+netmask\s+(0x[0-9a-fA-F]+)`)
	ifcInet6 = regexp.MustCompile(`^\s+inet6\s+([0-9a-fA-F:]+)(?:%\S+)?\s+prefixlen\s+(\d+)`)
	ifcState = regexp.MustCompile(`^\s+status:\s+(\w+)`)
)

func hexMaskBits(h string) int {
	v, err := strconv.ParseUint(strings.TrimPrefix(h, "0x"), 16, 32)
	if err != nil {
		return 32
	}
	n := 0
	for i := 31; i >= 0 && v&(1<<uint(i)) != 0; i-- {
		n++
	}
	return n
}

func parseIfconfig(text string) []rawIface {
	var out []rawIface
	var cur *rawIface
	inactive := map[string]bool{}
	for _, ln := range strings.Split(text, "\n") {
		if m := ifcHdr.FindStringSubmatch(ln); m != nil {
			out = append(out, rawIface{Name: m[1], Up: strings.Contains(","+m[2]+",", ",UP,"), Flags: m[2]})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := ifcInet4.FindStringSubmatch(ln); m != nil {
			cur.Addrs = append(cur.Addrs, fmt.Sprintf("%s/%d", m[1], hexMaskBits(m[2])))
		} else if m := ifcInet6.FindStringSubmatch(ln); m != nil {
			cur.Addrs = append(cur.Addrs, m[1]+"/"+m[2])
		} else if m := ifcState.FindStringSubmatch(ln); m != nil && m[1] != "active" {
			inactive[cur.Name] = true
		}
	}
	for i := range out {
		if inactive[out[i].Name] {
			out[i].Up = false
		}
	}
	return out
}

// ---- routes --------------------------------------------------------------------------------

var ipv4Re = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

func parseIPRoute(text string) (gw, iface string) {
	best := int(^uint(0) >> 1)
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if len(f) < 3 || f[0] != "default" {
			continue
		}
		metric, g, dev := 0, "", ""
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "via":
				g = f[i+1]
			case "dev":
				dev = f[i+1]
			case "metric":
				metric, _ = strconv.Atoi(f[i+1])
			}
		}
		if g != "" && metric < best {
			best, gw, iface = metric, g, dev
		}
	}
	return
}

func parseNetstatRN(text string) (gw, iface string) {
	var fgw, fif string
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 || f[0] != "default" || !ipv4Re.MatchString(f[1]) {
			continue
		}
		if fgw == "" {
			fgw, fif = f[1], f[3]
		}
		if !strings.Contains(f[2], "I") { // skip interface-scoped duplicates
			return f[1], f[3]
		}
	}
	return fgw, fif
}

// ---- neighbors ---------------------------------------------------------------------------------

func normalizeMAC(m string) string {
	m = strings.ToLower(strings.ReplaceAll(m, "-", ":"))
	p := strings.Split(m, ":")
	if len(p) != 6 {
		return ""
	}
	for i := range p {
		if len(p[i]) == 1 {
			p[i] = "0" + p[i]
		}
		if len(p[i]) != 2 {
			return ""
		}
		if _, err := strconv.ParseUint(p[i], 16, 8); err != nil {
			return ""
		}
	}
	return strings.Join(p, ":")
}

func usableNeighbor(ip, mac string) bool {
	if mac == "" || mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" || strings.HasPrefix(mac, "01:00:5e") || strings.HasPrefix(mac, "33:33:") {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil || p.To4() == nil || p.IsMulticast() || p.IsLoopback() || p.IsUnspecified() || strings.HasSuffix(ip, ".255") {
		return false
	}
	return true
}

func parseIPNeigh(text string) (out []rawNeighbor, skippedV6 int) {
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		ip := f[0]
		if strings.Contains(ip, ":") {
			skippedV6++
			continue
		}
		var dev, mac, state string
		for i := 1; i < len(f); i++ {
			switch f[i] {
			case "dev":
				if i+1 < len(f) {
					dev = f[i+1]
				}
			case "lladdr":
				if i+1 < len(f) {
					mac = normalizeMAC(f[i+1])
				}
			}
		}
		state = f[len(f)-1]
		if state == "FAILED" || state == "INCOMPLETE" || !usableNeighbor(ip, mac) {
			continue
		}
		out = append(out, rawNeighbor{ip, mac, dev, strings.ToLower(state)})
	}
	return
}

var arpRe = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:\-]+|\(incomplete\)) on (\S+)`)

func parseArpAn(text string) (out []rawNeighbor) {
	for _, ln := range strings.Split(text, "\n") {
		m := arpRe.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		mac := normalizeMAC(m[2])
		if !usableNeighbor(m[1], mac) {
			continue
		}
		out = append(out, rawNeighbor{m[1], mac, m[3], "cached"})
	}
	return
}

func parseProcArp(text string) (out []rawNeighbor) {
	for i, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if i == 0 || len(f) < 6 {
			continue
		}
		if f[2] == "0x0" { // incomplete
			continue
		}
		mac := normalizeMAC(f[3])
		if usableNeighbor(f[0], mac) {
			out = append(out, rawNeighbor{f[0], mac, f[5], "cached"})
		}
	}
	return
}

// ---- DNS ------------------------------------------------------------------------------------------

func parseResolvConf(text string) (servers []string) {
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && f[0] == "nameserver" {
			servers = append(servers, strings.SplitN(f[1], "%", 2)[0])
		}
	}
	return
}

var scutilNS = regexp.MustCompile(`nameserver\[\d+\]\s*:\s*(\S+)`)

func parseScutilDNS(text string) (servers []string) {
	for _, m := range scutilNS.FindAllStringSubmatch(text, -1) {
		servers = append(servers, strings.SplitN(m[1], "%", 2)[0])
	}
	return
}

// ---- classification / vendors / masking ----------------------------------------------------------

func inCGNAT(ip net.IP) bool {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return ip.To4() != nil && n.Contains(ip)
}

var skipIfacePrefix = []string{"awdl", "llw", "ap", "gif", "stf", "anpi", "p2p", "XHC", "pktap", "vmenet", "ipsec0", "sit", "ip6tnl", "dummy", "bond_slave"}

func hasPrefixAny(s string, p []string) bool {
	for _, x := range p {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

func classifyIface(name string, addrs []string) (kind, label string) {
	ln := strings.ToLower(name)
	cg := false
	for _, a := range addrs {
		if ip, _, err := net.ParseCIDR(a); err == nil && inCGNAT(ip) {
			cg = true
		}
	}
	switch {
	case ln == "lo" || ln == "lo0":
		return "loopback", "loopback"
	case strings.HasPrefix(ln, "tailscale") || (cg && (strings.HasPrefix(ln, "utun") || strings.HasPrefix(ln, "tun") || strings.HasPrefix(ln, "wg"))):
		return "tailscale", "Tailscale"
	case hasPrefixAny(ln, []string{"utun", "tun", "tap", "wg", "ppp", "zt", "nordlynx", "gpd", "proton", "ipsec", "vpn"}):
		return "vpn", "VPN"
	case ln == "docker0" || strings.HasPrefix(ln, "br-") || strings.HasPrefix(ln, "veth"):
		return "docker", "Docker bridge"
	case strings.HasPrefix(ln, "virbr") || strings.HasPrefix(ln, "bridge") || strings.HasPrefix(ln, "vmnet") || strings.HasPrefix(ln, "vboxnet") || strings.HasPrefix(ln, "lxcbr") || strings.HasPrefix(ln, "cni") || strings.HasPrefix(ln, "flannel"):
		return "bridge", "virtual bridge / VM network"
	case strings.HasPrefix(ln, "wl"):
		return "wifi", "Wi-Fi"
	case strings.HasPrefix(ln, "en") || strings.HasPrefix(ln, "eth"):
		return "ethernet", "Ethernet / Wi-Fi"
	}
	return "other", ""
}

func buildIfaces(raw []rawIface) []model.NetIface {
	var out []model.NetIface
	for _, r := range raw {
		if !r.Up || hasPrefixAny(r.Name, skipIfacePrefix) {
			continue
		}
		var addrs []string
		for _, a := range r.Addrs {
			ip, _, err := net.ParseCIDR(a)
			if err != nil {
				continue
			}
			if ip.To4() == nil {
				if ip.IsLinkLocalUnicast() || ip.IsLoopback() || ip.IsMulticast() {
					continue
				}
			}
			addrs = append(addrs, a)
		}
		if len(addrs) == 0 {
			continue
		}
		k, label := classifyIface(r.Name, addrs)
		out = append(out, model.NetIface{Name: r.Name, Kind: k, Addrs: addrs, Label: label})
	}
	return out
}

// ouiVendors is a small best-effort embedded table (first three octets). It is NOT complete
// and may contain mistakes; unknown prefixes simply show no vendor.
var ouiVendors = map[string]string{
	"b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi", "d8:3a:dd": "Raspberry Pi", "2c:cf:67": "Raspberry Pi", "28:cd:c1": "Raspberry Pi",
	"24:5a:4c": "Ubiquiti", "fc:ec:da": "Ubiquiti", "78:8a:20": "Ubiquiti", "80:2a:a8": "Ubiquiti", "74:ac:b9": "Ubiquiti", "f0:9f:c2": "Ubiquiti", "44:d9:e7": "Ubiquiti", "b4:fb:e4": "Ubiquiti", "68:d7:9a": "Ubiquiti",
	"00:03:93": "Apple", "3c:07:54": "Apple", "f0:18:98": "Apple", "a4:83:e7": "Apple", "28:cf:e9": "Apple", "70:56:81": "Apple", "ac:de:48": "Apple", "d0:03:4b": "Apple", "f4:5c:89": "Apple", "8c:85:90": "Apple",
	"00:0c:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware", "00:15:5d": "Microsoft Hyper-V", "08:00:27": "VirtualBox",
	"f4:f5:d8": "Google", "3c:5a:b4": "Google", "54:60:09": "Google", "44:65:0d": "Amazon", "74:c2:46": "Amazon", "f0:27:2d": "Amazon", "68:54:fd": "Amazon",
	"00:0e:58": "Sonos", "5c:aa:fd": "Sonos", "78:28:ca": "Sonos", "b8:e9:37": "Sonos",
	"b0:a7:37": "Roku", "dc:3a:5e": "Roku", "cc:6d:a0": "Roku",
	"50:c7:bf": "TP-Link", "f4:f2:6d": "TP-Link", "98:da:c4": "TP-Link", "14:cc:20": "TP-Link",
	"00:14:6c": "Netgear", "a0:04:60": "Netgear", "9c:3d:cf": "Netgear",
	"00:11:32": "Synology", "24:5e:be": "QNAP", "00:08:9b": "QNAP",
	"24:0a:c4": "Espressif (IoT)", "30:ae:a4": "Espressif (IoT)", "84:cc:a8": "Espressif (IoT)", "a4:cf:12": "Espressif (IoT)",
	"00:17:88": "Philips Hue", "00:1b:21": "Intel", "3c:97:0e": "Intel", "00:14:22": "Dell", "f8:bc:12": "Dell", "00:1b:78": "HP", "3c:d9:2b": "HP",
	"00:00:0c": "Cisco", "00:18:0a": "Cisco Meraki", "e0:55:3d": "Cisco Meraki", "88:15:44": "Cisco Meraki",
	"00:12:47": "Samsung", "00:80:77": "Brother", "00:00:85": "Canon", "00:00:48": "Epson",
}

func vendorFor(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	if b, err := strconv.ParseUint(mac[:2], 16, 8); err == nil && b&0x02 != 0 {
		if strings.HasPrefix(mac, "02:42") {
			return "Docker container"
		}
		return "Private/randomized address"
	}
	return ouiVendors[mac[:8]]
}

// MaskMAC keeps the vendor prefix and hides the device-specific half.
func MaskMAC(mac string) string {
	if len(mac) != 17 {
		return "xx:xx:xx:xx:xx:xx"
	}
	return mac[:8] + ":xx:xx:xx"
}

// ---- collection -------------------------------------------------------------------------------------

func (s *Scanner) checkNetwork() {
	n := &model.Network{Interfaces: []model.NetIface{}, DNS: []string{}, Neighbors: []model.Neighbor{}, DockerNetworks: []model.DockerNet{}, Caveat: networkCaveat, MACsMasked: !s.cfg.ShowMACs}
	used := func(src string) { n.Sources = append(n.Sources, src) }
	var raws []rawNeighbor
	var gw, gwIf string
	switch s.cfg.OS {
	case "darwin":
		if out, err := s.netRun("ifconfig"); err == nil {
			n.Interfaces = buildIfaces(parseIfconfig(out))
			used("ifconfig")
		} else {
			s.note("network map: ifconfig unavailable: " + firstLine(err.Error()))
		}
		if out, err := s.netRun("netstat_rn"); err == nil {
			gw, gwIf = parseNetstatRN(out)
			used("netstat -rn")
		}
		if out, err := s.netRun("arp_an"); err == nil {
			raws = parseArpAn(out)
			used("arp -an (existing cache)")
		}
		if out, err := s.netRun("scutil_dns"); err == nil {
			n.DNS = dedupe(parseScutilDNS(out))
			used("scutil --dns")
		}
	case "linux":
		if out, err := s.netRun("ip_addr"); err == nil {
			n.Interfaces = buildIfaces(parseIPAddr(out))
			used("ip addr")
		} else {
			s.note("network map: `ip addr` unavailable: " + firstLine(err.Error()))
		}
		if out, err := s.netRun("ip_route"); err == nil {
			gw, gwIf = parseIPRoute(out)
			used("ip route")
		}
		var v6 int
		if out, err := s.netRun("ip_neigh"); err == nil {
			raws, v6 = parseIPNeigh(out)
			used("ip neigh (existing cache)")
		} else if b, err := os.ReadFile(filepath.Join(s.cfg.SysRoot, "proc/net/arp")); err == nil {
			raws = parseProcArp(string(b))
			used("/proc/net/arp (existing cache)")
		}
		_ = v6
		if b, err := os.ReadFile(filepath.Join(s.cfg.SysRoot, "etc/resolv.conf")); err == nil {
			n.DNS = dedupe(parseResolvConf(string(b)))
			used("/etc/resolv.conf")
			if len(n.DNS) == 1 && (n.DNS[0] == "127.0.0.53" || n.DNS[0] == "127.0.0.54") {
				n.DNSNote = "systemd-resolved local stub"
				if b2, err := os.ReadFile(filepath.Join(s.cfg.SysRoot, "run/systemd/resolve/resolv.conf")); err == nil {
					if up := parseResolvConf(string(b2)); len(up) > 0 {
						n.DNS = dedupe(up)
						n.DNSNote = "upstream resolvers behind the systemd-resolved stub"
						used("/run/systemd/resolve/resolv.conf")
					}
				}
			}
		}
	default:
		s.note("network map: not implemented for " + s.cfg.OS + " in this version")
	}
	n.Gateway, n.GatewayIface = gw, gwIf
	if len(n.DNS) > 6 {
		n.DNS = n.DNS[:6]
	}

	// neighbors: gateway first, then non-virtual interfaces, then by IP
	ifOrder := map[string]int{}
	for i, f := range n.Interfaces {
		o := i
		if f.Kind == "docker" || f.Kind == "bridge" {
			o += 1000
		}
		ifOrder[f.Name] = o
	}
	seen := map[string]bool{}
	var all []model.Neighbor
	for _, r := range raws {
		if seen[r.IP] {
			continue
		}
		seen[r.IP] = true
		mac := MaskMAC(r.MAC)
		if s.cfg.ShowMACs {
			mac = r.MAC
		}
		all = append(all, model.Neighbor{IP: r.IP, MAC: mac, Vendor: vendorFor(r.MAC), Iface: r.Iface, State: r.State, Gateway: r.IP == gw})
	}
	ipNum := func(ip string) uint32 {
		p := net.ParseIP(ip).To4()
		if p == nil {
			return 0
		}
		return uint32(p[0])<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3])
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Gateway != all[j].Gateway {
			return all[i].Gateway
		}
		oi, oj := ifOrder[all[i].Iface], ifOrder[all[j].Iface]
		if oi != oj {
			return oi < oj
		}
		return ipNum(all[i].IP) < ipNum(all[j].IP)
	})
	n.NeighborsTotal = len(all)
	if len(all) > maxNeighbors {
		n.NeighborsOmitted = len(all) - maxNeighbors
		all = all[:maxNeighbors]
	}
	n.Neighbors = all

	n.DockerNetworks = s.dockerNetworks(n.Interfaces)
	if n.DockerNetworks == nil {
		n.DockerNetworks = []model.DockerNet{}
	}
	if n.Sources == nil {
		n.Sources = []string{}
	}
	if len(n.DockerNetworks) > 0 {
		used("docker networks")
	}
	s.rep.Network = n
	s.attachConnectionMap(n)
}

// dockerNetworks lists Docker networks (read-only `docker network inspect`) or, failing that,
// derives them from bridge interfaces.
func (s *Scanner) dockerNetworks(ifs []model.NetIface) []model.DockerNet {
	var out []model.DockerNet
	parse := func(text string) {
		for _, ln := range strings.Split(text, "\n") {
			f := strings.Split(strings.TrimSpace(ln), "|")
			if len(f) < 4 || f[0] == "" || f[0] == "host" || f[0] == "none" {
				continue
			}
			var subs []string
			for _, x := range strings.Split(f[2], ",") {
				if x = strings.TrimSpace(x); x != "" {
					subs = append(subs, x)
				}
			}
			c, _ := strconv.Atoi(strings.TrimSpace(f[3]))
			out = append(out, model.DockerNet{Name: f[0], Driver: f[1], Subnets: subs, Containers: c, Source: "docker network"})
		}
	}
	if !s.cfg.NoDocker {
		if s.netFixtureMode() {
			if text, err := s.netRun("docker_network"); err == nil {
				parse(text)
			}
		} else if bin, ok := lookTool("docker"); ok && s.cfg.SysRoot == "/" {
			if names, err := runCmd(bin, "network", "ls", "--format", "{{.Name}}"); err == nil {
				args := []string{"network", "inspect", "--format", "{{.Name}}|{{.Driver}}|{{range .IPAM.Config}}{{.Subnet}},{{end}}|{{len .Containers}}"}
				args = append(args, strings.Fields(names)...)
				if len(args) > 5 {
					if text, err := runCmd(bin, args...); err == nil {
						parse(text)
					}
				}
			}
		}
	}
	if len(out) == 0 {
		for _, f := range ifs {
			if f.Kind == "docker" || f.Kind == "bridge" {
				out = append(out, model.DockerNet{Name: f.Name, Subnets: f.Addrs, Source: "interface"})
			}
		}
	}
	return out
}
