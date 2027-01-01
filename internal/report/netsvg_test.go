package report_test

import (
	"encoding/xml"
	"html"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"

	"snuglai-scan/internal/fixture"
	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
	"snuglai-scan/internal/scan"
)

func demo(t *testing.T, goos string) *model.Report {
	t.Helper()
	p, err := fixture.Build(t.TempDir(), goos)
	if err != nil {
		t.Fatal(err)
	}
	return scan.Run(scan.Config{Home: p.Home, SysRoot: p.SysRoot, OS: goos, Env: func(string) string { return "" }, Client: "Example Co",
		Listeners: func() ([]scan.RawListener, error) {
			return []scan.RawListener{{Addr: "0.0.0.0", Port: 11434, Process: "ollama"}, {Addr: "::", Port: 3000, Process: "node"}, {Addr: "127.0.0.1", Port: 7860, Process: "python"}}, nil
		}})
}

func TestNetworkSVGWellFormedSelfContainedAndRed(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		r := demo(t, goos)
		svg := string(report.NetworkSVG(r))
		if svg == "" {
			t.Fatal("empty svg")
		}
		dec := xml.NewDecoder(strings.NewReader(svg))
		for {
			if _, err := dec.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("[%s] svg is not well-formed XML: %v", goos, err)
			}
		}
		low := strings.ToLower(svg)
		for _, bad := range []string{"<script", "onload", "onclick", "http://", "https://", "xlink:href", "<image", "<foreignobject"} {
			if strings.Contains(low, bad) && !(bad == "http://" && strings.Count(low, "http://") == 1 && strings.Contains(low, `xmlns="http://www.w3.org/2000/svg"`)) {
				t.Errorf("[%s] svg contains %q", goos, bad)
			}
		}
		exposed := 0
		for _, l := range r.Inventory.Listeners {
			if l.Scope != "loopback" {
				exposed++
			}
		}
		if exposed < 2 {
			t.Fatalf("demo fixture should expose >=2 services, got %d", exposed)
		}
		if got := strings.Count(svg, `class="svc-exposed"`); got != exposed {
			t.Errorf("[%s] red services in svg = %d, exposed listeners = %d", goos, got, exposed)
		}
		if got := strings.Count(svg, `class="svc-local"`); got != len(r.Inventory.Listeners)-exposed {
			t.Errorf("[%s] green services = %d", goos, got)
		}
		if !strings.Contains(svg, "192.168.1.1") || !strings.Contains(svg, "Ubiquiti") {
			t.Errorf("[%s] gateway missing from svg", goos)
		}
	}
}

func TestHTMLContainsMapCaveatAndNoScript(t *testing.T) {
	r := demo(t, "linux")
	b, err := report.HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	want := "Built from this computer's view only (no network scanning); devices that haven't talked to this computer recently won't appear."
	if !strings.Contains(html.UnescapeString(s), want) || report.NetworkCaveat != want {
		t.Error("exact caveat line missing")
	}
	if !strings.Contains(s, "<svg") {
		t.Error("svg missing")
	}
	stripped := stripConnMapScripts(s)
	if regexp.MustCompile(`(?i)<script`).MatchString(stripped) {
		t.Error("unexpected script present")
	}
	if !strings.Contains(s, `id="snuglai-connmap-js"`) || !strings.Contains(s, "Connection map") {
		t.Error("connection map missing from HTML")
	}
	// network unavailable -> graceful text, no svg
	r.Network = nil
	b, _ = report.HTML(r)
	if strings.Contains(string(b), "<svg") || !strings.Contains(string(b), "network map is unavailable") {
		t.Error("nil network handling")
	}
}

func stripConnMapScripts(s string) string {
	re := regexp.MustCompile(`(?is)<script[^>]*id="snuglai-connmap-(?:data|js)"[^>]*>.*?</script>`)
	return re.ReplaceAllString(s, "")
}

func TestSVGEscapesHostileText(t *testing.T) {
	r := &model.Report{Host: model.Host{Hostname: `</text><script>alert(1)</script>`}, Network: &model.Network{
		Interfaces: []model.NetIface{{Name: `<x>"&`, Kind: "ethernet", Addrs: []string{"10.0.0.2/24"}}},
		Neighbors:  []model.Neighbor{{IP: "10.0.0.9", MAC: "aa:bb:cc:xx:xx:xx", Vendor: `<b>evil</b>`}},
	}}
	svg := string(report.NetworkSVG(r))
	if strings.Contains(svg, "<script") || strings.Contains(svg, "<b>") {
		t.Fatal("unescaped markup in svg")
	}
	dec := xml.NewDecoder(strings.NewReader(svg))
	for {
		if _, err := dec.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

func demoV6(t *testing.T, show bool, ls []scan.RawListener) *model.Report {
	t.Helper()
	p, err := fixture.Build(t.TempDir(), "linux")
	if err != nil {
		t.Fatal(err)
	}
	return scan.Run(scan.Config{Home: p.Home, SysRoot: p.SysRoot, OS: "linux", Env: func(string) string { return "" }, ShowIPv6: show,
		Listeners: func() ([]scan.RawListener, error) { return ls, nil }})
}

var v6Listeners = []scan.RawListener{
	{Addr: "0.0.0.0", Port: 11434, Process: "ollama"},
	{Addr: "::", Port: 3000, Process: "node"},
	{Addr: "::1", Port: 7860, Process: "python"},
}

func viewBox(svg string) string {
	return regexp.MustCompile(`viewBox="[^"]+"`).FindString(svg)
}

func TestIPv6HiddenByDefault(t *testing.T) {
	r := demoV6(t, false, v6Listeners)
	svg := string(report.NetworkSVG(r))
	b, _ := report.HTML(r)
	h := string(b)
	for _, bad := range []string{"fd7a:", "fe80:", "::1", "a1e0"} {
		if strings.Contains(svg, bad) {
			t.Errorf("svg shows IPv6 %q by default", bad)
		}
		if strings.Contains(h, bad) {
			t.Errorf("html shows IPv6 %q by default", bad)
		}
	}
	if strings.Count(svg, "IPv6 enabled") < 2 { // enp3s0? (only tailscale0 has v6 in fixture) + docker/vpn boxes
		t.Errorf("expected 'IPv6 enabled' tags, got %d", strings.Count(svg, "IPv6 enabled"))
	}
	if !strings.Contains(svg, "100.101.102.103/32") {
		t.Error("IPv4 address must remain visible")
	}
	if !strings.Contains(svg, "IPv6 loopback") {
		t.Error("loopback-only IPv6 service should read 'IPv6 loopback'")
	}
	// v0.2.2: the JSON network section hides IPv6 too, with a count; listener binds stay (inventory)
	jb, _ := report.JSON(r)
	if strings.Contains(string(jb), "fd7a:") || !strings.Contains(string(jb), `"ipv6_hidden"`) || !strings.Contains(string(jb), `"ipv6_enabled": true`) {
		t.Error("JSON network section must hide IPv6 and record ipv6_hidden counts")
	}
	if !strings.Contains(string(jb), `"::1"`) {
		t.Error("JSON inventory must keep listener bind addresses")
	}
}

func TestShowIPv6JSONKeepsIPv6(t *testing.T) {
	r := demoV6(t, true, v6Listeners)
	jb, _ := report.JSON(r)
	if !strings.Contains(string(jb), "fd7a:115c:a1e0::1/128") || strings.Contains(string(jb), "ipv6_hidden") {
		t.Error("--show-ipv6 JSON must keep full IPv6 data and no hidden note")
	}
}

func TestShowIPv6ShowsEverything(t *testing.T) {
	hid := demoV6(t, false, v6Listeners)
	shw := demoV6(t, true, v6Listeners)
	svg := string(report.NetworkSVG(shw))
	b, _ := report.HTML(shw)
	if !strings.Contains(svg, "fd7a:115c:a1e0::1/128") || strings.Contains(svg, "IPv6 enabled") {
		t.Error("--show-ipv6 must show full addresses and no tags")
	}
	if !strings.Contains(string(b), "::1") {
		t.Error("--show-ipv6 html must keep ::1")
	}
	if viewBox(svg) != viewBox(string(report.NetworkSVG(hid))) {
		t.Errorf("diagram size must not depend on IPv6 display: %s vs %s", viewBox(svg), viewBox(string(report.NetworkSVG(hid))))
	}
}

func TestIPv6ExposedServiceStaysVisible(t *testing.T) {
	ls := append([]scan.RawListener{}, v6Listeners...)
	ls = append(ls, scan.RawListener{Addr: "fd00::5", Port: 8188, Process: "python"})
	r := demoV6(t, false, ls)
	svg := string(report.NetworkSVG(r))
	if !strings.Contains(svg, "EXPOSED on IPv6 (::)") {
		t.Errorf("service bound to :: must be flagged with its IPv6 bind in the diagram")
	}
	if !strings.Contains(svg, "fd00::5") {
		t.Errorf("service bound to a ULA address must show it in the diagram")
	}
	b, _ := report.HTML(r)
	h := string(b)
	if !strings.Contains(h, "bound to ::") || !strings.Contains(h, "<code>::</code>") {
		t.Error("finding evidence / inventory must keep the non-loopback IPv6 bind")
	}
	if strings.Count(svg, `class="svc-exposed"`) < 3 {
		t.Error("v6-exposed services must be red")
	}
}

// ---- v0.2.2: IPv6 hiding applies to every label ----------------------------------------

var v6Literal = regexp.MustCompile(`(?i)[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*(?:%[a-z0-9]+)?`)

// ipv6Literals returns every IPv6 address literal in s (the unspecified address :: is not one).
func ipv6Literals(s string) []string {
	var out []string
	for _, m := range v6Literal.FindAllString(s, -1) {
		a := strings.SplitN(strings.SplitN(m, "/", 2)[0], "%", 2)[0]
		if ip := net.ParseIP(a); ip != nil && a != "::" {
			out = append(out, m)
		}
	}
	return out
}

func v6OnlyReport(show bool) *model.Report {
	return &model.Report{
		Host:     model.Host{Hostname: "lab", OS: "linux", Arch: "amd64"},
		ShowIPv6: show,
		Network: &model.Network{
			Interfaces: []model.NetIface{
				{Name: "eth0", Kind: "ethernet", Addrs: []string{"192.168.1.20/24", "2600:1700:a0:a5d0::20/64", "fe80::1c2b:3d4e:5f60:7182/64"}},
				{Name: "ts0", Kind: "tailscale", Addrs: []string{"100.64.0.2/32", "fd7a:115c:a1e0::2/128"}, Label: "Tailscale"},
			},
			Gateway: "2600:1700:a0:a5d0::1", GatewayIface: "eth0",
			DNS:            []string{"2600:1700:a0:a5d0::1", "2001:4860:4860::8888"},
			Neighbors:      []model.Neighbor{{IP: "192.168.1.1", MAC: "aa:bb:cc:xx:xx:xx", Vendor: "Ubiquiti"}, {IP: "fe80::aaaa:bbbb:cccc:dddd", MAC: "aa:bb:cc:xx:xx:xx"}},
			NeighborsTotal: 2,
			DockerNetworks: []model.DockerNet{{Name: "br-1", Subnets: []string{"172.18.0.0/16", "fd00:dead:beef::/64"}, Source: "docker network"}},
			MACsMasked:     true,
		},
	}
}

func TestIPv6DNSServerHiddenInDiagramHTMLAndJSON(t *testing.T) {
	r := v6OnlyReport(false)
	svg := string(report.NetworkSVG(r))
	if !strings.Contains(svg, "IPv6 DNS server (hidden)") || !strings.Contains(svg, "IPv6 gateway (hidden)") {
		t.Errorf("expected placeholders for the hidden IPv6 DNS server and gateway in the diagram")
	}
	if strings.Contains(svg, "DNS server (public)") {
		t.Error("an IPv6-only DNS server must not be drawn as a public DNS server box")
	}
	b, err := report.HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if bad := ipv6Literals(string(b)); len(bad) > 0 {
		t.Errorf("IPv6 literals in default HTML: %v", bad)
	}
	jb, _ := report.JSON(r)
	if bad := ipv6Literals(string(jb)); len(bad) > 0 {
		t.Errorf("IPv6 literals in default JSON: %v", bad)
	}
	if !strings.Contains(string(jb), `"ipv6_hidden"`) || !strings.Contains(string(jb), `"dns_servers": 2`) {
		t.Errorf("JSON must count the hidden IPv6 entries: %s", jb)
	}
	// the caller's report is not modified by rendering
	if len(r.Network.DNS) != 2 || r.Network.Gateway == "" {
		t.Error("rendering must not modify the report")
	}
	// the IPv4 information is still there
	if !strings.Contains(string(b), "192.168.1.20/24") || !strings.Contains(string(b), "192.168.1.1") {
		t.Error("IPv4 data must remain visible")
	}
}

func TestIPv6DNSServerShownWithShowIPv6(t *testing.T) {
	r := v6OnlyReport(true)
	b, _ := report.HTML(r)
	if len(ipv6Literals(string(b))) < 3 || !strings.Contains(string(b), "2001:4860:4860::8888") {
		t.Error("--show-ipv6 must show the IPv6 DNS server and the other IPv6 addresses")
	}
	if strings.Contains(string(b), "(hidden)") {
		t.Error("--show-ipv6 must not draw hidden placeholders")
	}
	jb, _ := report.JSON(r)
	if !strings.Contains(string(jb), "2001:4860:4860::8888") || strings.Contains(string(jb), "ipv6_hidden") {
		t.Error("--show-ipv6 JSON keeps IPv6 entries")
	}
}

func TestIPv6MixedDNSKeepsIPv4AndMarksHidden(t *testing.T) {
	r := v6OnlyReport(false)
	r.Network.DNS = []string{"1.1.1.1", "2606:4700:4700::1111"}
	svg := string(report.NetworkSVG(r))
	if !strings.Contains(svg, "1.1.1.1") || !strings.Contains(svg, "IPv6 DNS server (hidden)") || strings.Contains(svg, "2606:") {
		t.Error("mixed DNS list: want IPv4 shown and one hidden-IPv6 placeholder")
	}
}

func TestHideIPv6Literals_SafetyNet(t *testing.T) {
	// a stray IPv6 literal that no structured path knows about (here: in a finding's evidence text)
	r := v6OnlyReport(false)
	r.Findings = []model.Finding{{ID: "AIR-001", Severity: model.Low, Title: "x", Evidence: []string{"resolver 2600:1700:a0:a5d0::1 answered; scope fe80::1%en0; time 09:12:30; mac aa:bb:cc:xx:xx:xx"}}}
	b, _ := report.HTML(r)
	if bad := ipv6Literals(string(b)); len(bad) > 0 {
		t.Errorf("stray IPv6 literal not hidden: %v", bad)
	}
	if !strings.Contains(string(b), "09:12:30") || !strings.Contains(string(b), "aa:bb:cc:xx:xx:xx") {
		t.Error("safety net must not touch times or masked MACs")
	}
}
