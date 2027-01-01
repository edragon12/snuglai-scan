package report

import (
	"fmt"
	"html"
	"html/template"
	"net"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

// NetworkSVG renders the passive network map as a self-contained inline SVG (no scripts, no
// external references, no fonts to load). Everything shown was already known to this computer.
func NetworkSVG(r *model.Report) template.HTML {
	n := r.Network
	if n == nil {
		return ""
	}
	if !r.ShowIPv6 {
		// IPv6 hiding applies to every label in the diagram (idempotent if the scanner already did it).
		n = n.WithoutIPv6()
	}
	hidden := model.IPv6Hidden{}
	if n.IPv6Hidden != nil {
		hidden = *n.IPv6Hidden
	}
	gwHidden := n.Gateway == "" && hidden.Gateway > 0
	hasGW := n.Gateway != "" || gwHidden
	d := &svgDoc{}
	const W = 960

	esc := func(s string) string { return html.EscapeString(s) }
	_ = esc

	// ---------- Row A/B: internet, gateway, DNS ----------
	gwVendor := ""
	for _, nb := range n.Neighbors {
		if nb.Gateway {
			gwVendor = nb.Vendor
		}
	}
	var dns []string
	dnsIsGW := false
	for _, s := range n.DNS {
		if s == n.Gateway && n.Gateway != "" {
			dnsIsGW = true
			continue
		}
		dns = append(dns, s)
	}
	type dnsBox struct{ lab, sub string }
	var boxes []dnsBox
	for _, s := range dns {
		lab := "DNS server"
		if isPublicIP(s) {
			lab = "DNS server (public)"
		}
		boxes = append(boxes, dnsBox{lab, truncate(s, 40)})
	}
	if hidden.DNSServers > 0 {
		sub := "address not shown"
		if hidden.DNSServers > 1 {
			sub = fmt.Sprintf("%d addresses not shown", hidden.DNSServers)
		}
		boxes = append(boxes, dnsBox{"IPv6 DNS server (hidden)", sub})
	}
	more := 0
	if len(boxes) > 3 {
		more = len(boxes) - 3
		boxes = boxes[:3]
	}
	dnsH := len(boxes)*38 + func() int {
		if more > 0 {
			return 18
		}
		return 0
	}()
	rowBH := 60
	if dnsH > rowBH {
		rowBH = dnsH
	}
	y := 8
	// Internet
	d.box(400, y, 160, 36, 18, "#f4f6fa", "#8a94a3", "")
	d.text(480, y+23, 14, "middle", "700", "#1c2230", "Internet")
	inetBottom := y + 36
	rowBTop := inetBottom + 34
	gwY := rowBTop + (rowBH-60)/2
	if hasGW {
		d.line(480, inetBottom, 480, gwY, "#8a94a3", 2, "")
		d.box(380, gwY, 200, 60, 10, "#e8f1fb", "#4c8cd4", "")
		title := "Router / gateway"
		if dnsIsGW {
			title = "Router / gateway + DNS"
		}
		d.text(480, gwY+22, 13, "middle", "700", "#020c27", title)
		if gwHidden {
			d.text(480, gwY+39, 12, "middle", "400", "#586274", "IPv6 gateway (hidden)")
		} else {
			d.text(480, gwY+39, 12, "middle", "400", "#1c2230", n.Gateway)
		}
		sub := ""
		if gwVendor != "" {
			sub = gwVendor
		}
		if n.GatewayIface != "" {
			if sub != "" {
				sub += " · "
			}
			sub += "via " + n.GatewayIface
		}
		d.text(480, gwY+54, 10.5, "middle", "400", "#586274", sub)
	} else {
		d.line(480, inetBottom, 480, gwY, "#c4cad4", 2, "6 4")
		d.box(380, gwY, 200, 60, 10, "#f4f6fa", "#c4cad4", "6 4")
		d.text(480, gwY+27, 13, "middle", "600", "#586274", "No default route found")
		d.text(480, gwY+45, 10.5, "middle", "400", "#8a94a3", "(offline or VPN-only?)")
	}
	for i, b := range boxes {
		cy := rowBTop + i*38
		d.box(40, cy, 250, 32, 8, "#fff", "#8a94a3", "")
		d.text(54, cy+14, 11.5, "start", "700", "#1c2230", b.lab)
		d.text(54, cy+27, 11, "start", "400", "#586274", b.sub)
		if hasGW {
			d.line(290, cy+16, 380, gwY+30, "#8a94a3", 1.5, "5 4")
		}
	}
	if more > 0 {
		d.text(54, rowBTop+len(boxes)*38+12, 11, "start", "400", "#586274", fmt.Sprintf("+%d more DNS server(s)", more))
	}
	if len(n.DNS) == 0 && hidden.DNSServers == 0 {
		d.text(54, rowBTop+20, 11.5, "start", "400", "#8a94a3", "DNS servers: none found")
	}
	if n.DNSNote != "" && len(n.DNS)+hidden.DNSServers > 0 {
		d.text(40, rowBTop+rowBH+4, 10, "start", "400", "#8a94a3", truncate("DNS: "+n.DNSNote, 60))
	}
	rowBBottom := rowBTop + rowBH

	// ---------- Row C: this computer ----------
	hostTop := rowBBottom + 40
	var svcs []model.Listener
	for _, l := range r.Inventory.Listeners {
		if l.Service == "macOS AirPlay Receiver" {
			continue
		}
		svcs = append(svcs, l)
	}
	sort.SliceStable(svcs, func(i, j int) bool {
		ei, ej := svcs[i].Scope != "loopback", svcs[j].Scope != "loopback"
		if ei != ej {
			return ei
		}
		return svcs[i].Port < svcs[j].Port
	})
	hiddenSvcs := 0
	if len(svcs) > 10 {
		hiddenSvcs = len(svcs) - 10
		svcs = svcs[:10]
	}
	ifs := n.Interfaces
	hiddenIfs := 0
	if len(ifs) > 10 {
		hiddenIfs = len(ifs) - 10
		ifs = ifs[:10]
	}
	rows := len(ifs)
	if len(svcs) > rows {
		rows = len(svcs)
	}
	if rows < 1 {
		rows = 1
	}
	const rowH = 50
	hostH := 58 + rows*rowH + 6
	if hiddenIfs > 0 || hiddenSvcs > 0 {
		hostH += 16
	}
	if hasGW {
		d.line(480, gwY+60, 480, hostTop, "#4c8cd4", 2, "")
		if n.GatewayIface != "" {
			d.text(490, hostTop-12, 10.5, "start", "400", "#586274", "local network ("+n.GatewayIface+")")
		}
	}
	d.box(20, hostTop, W-40, hostH, 14, "#fbfcfe", "#020c27", "")
	d.attrLast(`stroke-width="2"`)
	hn := r.Host.Hostname
	if hn == "" {
		hn = "this computer"
	}
	d.text(36, hostTop+24, 15, "start", "700", "#020c27", truncate("This computer: "+hn, 60))
	d.text(W-36, hostTop+24, 11, "end", "400", "#586274", truncate(r.Host.OS+"/"+r.Host.Arch, 30))
	d.text(36, hostTop+44, 10.5, "start", "700", "#586274", "NETWORK INTERFACES")
	d.text(500, hostTop+44, 10.5, "start", "700", "#586274", "AI SERVICES (RED = REACHABLE FROM OTHER DEVICES)")
	for i, f := range ifs {
		fy := hostTop + 54 + i*rowH
		fill, stroke := kindColors(f.Kind)
		d.box(36, fy, 430, 42, 8, fill, stroke, "")
		d.text(48, fy+17, 12, "start", "700", "#1c2230", truncate(f.Name, 22))
		lab := f.Label
		d.text(454, fy+17, 10.5, "end", "400", "#586274", truncate(lab, 30))
		addrs, v6 := splitAddrs(f.Addrs, r.ShowIPv6)
		v6 = v6 || f.IPv6
		if len(addrs) > 2 {
			addrs = addrs[:2]
		}
		line, lim := strings.Join(addrs, "   "), 62
		if v6 {
			lim = 44
			d.tag(454, fy+22, "IPv6 enabled")
		}
		if line == "" {
			line = "no IPv4 address"
		}
		d.text(48, fy+33, 11, "start", "400", "#1c2230", truncate(line, lim))
	}
	if len(ifs) == 0 {
		d.text(48, hostTop+78, 12, "start", "400", "#8a94a3", "No active interfaces found")
	}
	exposed := 0
	for i, l := range svcs {
		fy := hostTop + 54 + i*rowH
		isExp := l.Scope != "loopback"
		fill, stroke := "#e9f7ef", "#1e9e5a"
		cls := "svc-local"
		if isExp {
			fill, stroke, cls = "#fde8e6", "#d03226", "svc-exposed"
			exposed++
		}
		d.box(500, fy, 424, 42, 8, fill, stroke, "")
		d.attrLast(`class="` + cls + `" stroke-width="` + map[bool]string{true: "2.5", false: "1.5"}[isExp] + `"`)
		name := l.Service
		if name == "" {
			name = l.Process
		}
		if name == "" {
			name = "service"
		}
		head := fmt.Sprintf("%s  :%d", name, l.Port)
		if l.Confidence == "possible" {
			head += "  (unconfirmed)"
		}
		d.text(512, fy+17, 12, "start", "700", "#1c2230", truncate(head, 52))
		var sub string
		if isExp {
			sub = "EXPOSED: " + reachText(n, l)
			if v6 := exposedV6(l); len(v6) > 0 {
				// real exposure over IPv6: always shown, even with IPv6 hiding on
				rt := reachTextMax(n, l, 2)
				if strings.HasPrefix(rt, "all interfaces: ") {
					sub = "EXPOSED on IPv6 (" + strings.Join(v6, ", ") + ") and IPv4: " + strings.TrimPrefix(rt, "all interfaces: ")
				} else {
					sub = "EXPOSED on IPv6 (" + strings.Join(v6, ", ") + "): " + rt
				}
			}
		} else {
			sub = "Private: only this computer can connect (" + privateAddr(l.Addr, r.ShowIPv6) + ")"
		}
		col := "#a5002a"
		if !isExp {
			col = "#146c3e"
		}
		d.text(512, fy+33, 10.5, "start", "600", col, truncate(sub, 78))
		if l.Version != "" {
			d.text(912, fy+17, 10.5, "end", "400", "#586274", truncate("v"+l.Version, 14))
		}
	}
	if len(svcs) == 0 {
		d.text(512, hostTop+78, 12, "start", "400", "#586274", "No AI services were found listening on this computer.")
	}
	if hiddenIfs > 0 {
		d.text(48, hostTop+hostH-10, 10.5, "start", "400", "#586274", fmt.Sprintf("+%d more interface(s) not shown", hiddenIfs))
	}
	if hiddenSvcs > 0 {
		d.text(512, hostTop+hostH-10, 10.5, "start", "400", "#586274", fmt.Sprintf("+%d more service(s) not shown (see Inventory)", hiddenSvcs))
	}
	hostBottom := hostTop + hostH

	// ---------- Row D: neighbors, VPN, Docker ----------
	dTop := hostBottom + 36
	nbRows := (len(n.Neighbors) + 1) / 2
	nbH := 44 + nbRows*38 + 8
	if len(n.Neighbors) == 0 {
		nbH = 80
	}
	if n.NeighborsOmitted > 0 {
		nbH += 16
	}
	// right column boxes
	var vpns []model.NetIface
	for _, f := range n.Interfaces {
		if f.Kind == "tailscale" || f.Kind == "vpn" {
			vpns = append(vpns, f)
		}
	}
	vpnRows := len(vpns)
	if vpnRows == 0 {
		vpnRows = 1
	}
	if vpnRows > 6 {
		vpnRows = 6
	}
	vpnH := 40 + vpnRows*34 + 4
	dk := n.DockerNetworks
	dkMore := 0
	if len(dk) > 6 {
		dkMore = len(dk) - 6
		dk = dk[:6]
	}
	dkRows := len(dk)
	if dkRows == 0 {
		dkRows = 1
	}
	dkH := 40 + dkRows*34 + 4
	if dkMore > 0 {
		dkH += 14
	}
	rightH := vpnH + 14 + dkH
	rowDH := nbH
	if rightH > rowDH {
		rowDH = rightH
	}
	nbx, nbw := 20, 580
	rx, rw := 620, 320
	d.line(250, hostBottom, 250, dTop, "#4c8cd4", 2, "")
	d.line(780, hostBottom, 780, dTop, "#8567e3", 2, "")
	d.box(nbx, dTop, nbw, rowDH, 12, "#fff", "#c4cad4", "")
	hdr := "Devices on the local network that this computer already knows about"
	d.text(nbx+14, dTop+20, 12.5, "start", "700", "#020c27", hdr)
	shown := len(n.Neighbors)
	d.text(nbx+14, dTop+35, 10.5, "start", "400", "#586274", fmt.Sprintf("From this computer's ARP/neighbor cache. %d shown of %d. MAC addresses are %s.", shown, n.NeighborsTotal, map[bool]string{true: "partly masked", false: "shown in full"}[n.MACsMasked]))
	for i, nb := range n.Neighbors {
		cx := nbx + 12 + (i%2)*284
		cy := dTop + 44 + (i/2)*38
		stroke, sw := "#c4cad4", "1"
		fill := "#f9fafc"
		if nb.Gateway {
			stroke, sw, fill = "#4c8cd4", "2", "#e8f1fb"
		}
		d.box(cx, cy, 274, 33, 7, fill, stroke, "")
		d.attrLast(`stroke-width="` + sw + `"`)
		l1 := nb.IP
		if nb.Vendor != "" {
			l1 += " · " + nb.Vendor
		}
		if nb.Gateway {
			l1 = nb.IP + " · gateway"
			if nb.Vendor != "" {
				l1 += " · " + nb.Vendor
			}
		}
		d.text(cx+9, cy+14, 11.5, "start", "700", "#1c2230", truncate(l1, 42))
		l2 := nb.MAC
		if nb.Iface != "" {
			l2 += " · " + nb.Iface
		}
		d.text(cx+9, cy+27, 10, "start", "400", "#586274", truncate(l2, 50))
	}
	if len(n.Neighbors) == 0 {
		d.text(nbx+14, dTop+62, 12, "start", "400", "#586274", "No neighbor entries were in this computer's cache.")
	}
	if n.NeighborsOmitted > 0 {
		d.text(nbx+14, dTop+rowDH-8, 10.5, "start", "700", "#586274", fmt.Sprintf("+%d more device(s) not shown", n.NeighborsOmitted))
	}

	// VPN box
	d.box(rx, dTop, rw, vpnH, 12, "#f6f3fe", "#8567e3", "")
	d.text(rx+14, dTop+22, 12.5, "start", "700", "#020c27", "VPN / Tailscale")
	if len(vpns) == 0 {
		d.text(rx+14, dTop+48, 11.5, "start", "400", "#586274", "No VPN or Tailscale interface is active.")
	}
	for i, f := range vpns {
		if i >= 6 {
			break
		}
		cy := dTop + 32 + i*34
		d.box(rx+10, cy, rw-20, 30, 7, "#fff", "#8567e3", "")
		addrs, v6 := splitAddrs(f.Addrs, r.ShowIPv6)
		v6 = v6 || f.IPv6
		nl := 34
		if v6 {
			nl = 28
			d.tag(rx+rw-18, cy+4, "IPv6 enabled")
		}
		d.text(rx+19, cy+13, 11.5, "start", "700", "#1c2230", truncate(f.Name+" · "+f.Label, nl))
		d.text(rx+19, cy+25, 10, "start", "400", "#586274", truncate(strings.Join(addrs, "  "), 52))
	}
	// Docker box
	dkTop := dTop + vpnH + 14
	d.box(rx, dkTop, rw, dkH, 12, "#eaf8fb", "#1cb4cc", "")
	d.text(rx+14, dkTop+22, 12.5, "start", "700", "#020c27", "Docker networks")
	if len(dk) == 0 {
		d.text(rx+14, dkTop+48, 11.5, "start", "400", "#586274", "No Docker networks found.")
	}
	for i, k := range dk {
		cy := dkTop + 32 + i*34
		d.box(rx+10, cy, rw-20, 30, 7, "#fff", "#1cb4cc", "")
		subs, v6 := splitAddrs(k.Subnets, r.ShowIPv6)
		v6 = v6 || k.IPv6
		nl := 34
		if v6 {
			nl = 28
			d.tag(rx+rw-18, cy+4, "IPv6 enabled")
		}
		d.text(rx+19, cy+13, 11.5, "start", "700", "#1c2230", truncate(k.Name, nl))
		sub := strings.Join(subs, ", ")
		if k.Source == "docker network" {
			sub += fmt.Sprintf(" · %d container(s)", k.Containers)
		}
		d.text(rx+19, cy+25, 10, "start", "400", "#586274", truncate(strings.TrimPrefix(sub, " · "), 52))
	}
	if dkMore > 0 {
		d.text(rx+14, dkTop+dkH-8, 10.5, "start", "400", "#586274", fmt.Sprintf("+%d more", dkMore))
	}

	// ---------- legend ----------
	ly := dTop + rowDH + 22
	lx := 20
	legend := []struct{ fill, stroke, text, dash string }{
		{"#fde8e6", "#d03226", "AI service reachable beyond this computer", ""},
		{"#e9f7ef", "#1e9e5a", "AI service on this computer only", ""},
		{"#e8f1fb", "#4c8cd4", "Network interface / gateway", ""},
		{"#f6f3fe", "#8567e3", "VPN", ""},
		{"#eaf8fb", "#1cb4cc", "Docker", ""},
	}
	pos := []int{0, 255, 485, 700, 770}
	for i, e := range legend {
		d.box(lx+pos[i], ly, 14, 14, 3, e.fill, e.stroke, "")
		d.text(lx+pos[i]+20, ly+11, 10.5, "start", "400", "#1c2230", e.text)
	}
	H := ly + 26
	body := d.b.String()
	aiListeners := 0
	for _, l := range r.Inventory.Listeners {
		if l.Service != "macOS AirPlay Receiver" {
			aiListeners++
		}
	}
	title := fmt.Sprintf("Network map of this computer: %d interface(s), %d device(s) in the neighbor cache, %d AI service(s) of which %d reachable beyond this computer", len(n.Interfaces), n.NeighborsTotal, aiListeners, exposed)
	return template.HTML(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="100%%" role="img" aria-label="%s" font-family="Helvetica, Arial, sans-serif"><title>%s</title>%s</svg>`, W, H, html.EscapeString(title), html.EscapeString(title), body))
}

type svgDoc struct {
	b    strings.Builder
	last int // offset of the last element's closing "/>" so attributes can be appended
}

func (d *svgDoc) box(x, y, w, h, rx int, fill, stroke, dash string) {
	da := ""
	if dash != "" {
		da = ` stroke-dasharray="` + dash + `"`
	}
	d.b.WriteString(fmt.Sprintf(`<rect x="%d" y="%d" width="%d" height="%d" rx="%d" fill="%s" stroke="%s" stroke-width="1.5"%s`, x, y, w, h, rx, fill, stroke, da))
	d.last = d.b.Len()
	d.b.WriteString("/>")
}

// attrLast adds attributes to the most recent rect (an attribute that is already set wins in
// SVG only for the first occurrence, so duplicated stroke-width is replaced here).
func (d *svgDoc) attrLast(attr string) {
	s := d.b.String()
	head := s[:d.last]
	if strings.HasPrefix(attr, "stroke-width=") || strings.Contains(attr, " stroke-width=") {
		// drop the default stroke-width from the head
		i := strings.LastIndex(head, ` stroke-width="1.5"`)
		if i >= 0 {
			head = head[:i] + head[i+len(` stroke-width="1.5"`):]
		}
	}
	d.b.Reset()
	d.b.WriteString(head)
	d.b.WriteString(" " + attr + "/>")
	d.last = len(head)
}

func (d *svgDoc) text(x, y int, size float64, anchor, weight, fill, s string) {
	if s == "" {
		return
	}
	d.b.WriteString(fmt.Sprintf(`<text x="%d" y="%d" font-size="%g" text-anchor="%s" font-weight="%s" fill="%s">%s</text>`, x, y, size, anchor, weight, fill, html.EscapeString(s)))
}

func (d *svgDoc) line(x1, y1, x2, y2 int, stroke string, w float64, dash string) {
	da := ""
	if dash != "" {
		da = ` stroke-dasharray="` + dash + `"`
	}
	d.b.WriteString(fmt.Sprintf(`<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="%g"%s/>`, x1, y1, x2, y2, stroke, w, da))
}

// tag draws a small pill whose right edge is at xr and top at y.
func (d *svgDoc) tag(xr, y int, txt string) {
	w := 66
	d.b.WriteString(fmt.Sprintf(`<rect x="%d" y="%d" width="%d" height="13" rx="6.5" fill="#fff" stroke="#8a94a3" stroke-width="0.8"/>`, xr-w, y, w))
	d.text(xr-w/2, y+9, 8.5, "middle", "600", "#586274", txt)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func kindColors(kind string) (fill, stroke string) {
	switch kind {
	case "tailscale", "vpn":
		return "#f6f3fe", "#8567e3"
	case "docker", "bridge":
		return "#eaf8fb", "#1cb4cc"
	case "loopback":
		return "#f1f3f7", "#8a94a3"
	case "ethernet", "wifi":
		return "#e8f1fb", "#4c8cd4"
	}
	return "#f4f6fa", "#8a94a3"
}

func isPublicIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	}
	return true
}

func isV6(a string) bool { return strings.Contains(a, ":") }

// splitAddrs returns the addresses to print. Unless showV6 is set, IPv6 entries are dropped and
// the second result says whether any were hidden (drawn as a small "IPv6 enabled" tag).
func splitAddrs(in []string, showV6 bool) (out []string, hasV6 bool) {
	for _, a := range in {
		if isV6(a) && !showV6 {
			hasV6 = true
			continue
		}
		out = append(out, a)
	}
	return
}

// exposedV6 lists the non-loopback IPv6 addresses an AI service is bound to. These stay visible
// even when IPv6 addresses are otherwise hidden, because they are a real exposure.
func exposedV6(l model.Listener) []string {
	var out []string
	for _, a := range strings.Split(l.Addr, ",") {
		a = strings.Trim(strings.TrimSpace(a), "[]")
		if !isV6(a) {
			continue
		}
		if ip := net.ParseIP(strings.SplitN(a, "%", 2)[0]); ip != nil && ip.IsLoopback() {
			continue
		}
		out = append(out, a)
	}
	return out
}

func privateAddr(a string, showV6 bool) string {
	if a == "" {
		return "127.0.0.1"
	}
	var out []string
	v6 := false
	for _, x := range strings.Split(a, ",") {
		if isV6(x) && !showV6 {
			v6 = true
			continue
		}
		out = append(out, x)
	}
	if len(out) == 0 && v6 {
		return "IPv6 loopback"
	}
	if v6 {
		out = append(out, "IPv6 loopback")
	}
	return strings.Join(out, ", ")
}

// reachText says, in plain words, which networks can reach an exposed listener.
func reachText(n *model.Network, l model.Listener) string { return reachTextMax(n, l, 3) }

func reachTextMax(n *model.Network, l model.Listener, max int) string {
	// bound to one specific address: only the interface that owns it
	if l.Scope == "interface" {
		for _, f := range n.Interfaces {
			for _, a := range f.Addrs {
				if ip, cidr, err := net.ParseCIDR(a); err == nil && ip.String() == strings.Trim(l.Addr, "[]") {
					return "reachable via " + f.Name + " (" + cidr.String() + ")"
				}
			}
		}
		return "reachable via " + l.Addr
	}
	var nets []string
	seen := map[string]bool{}
	for _, f := range n.Interfaces {
		if f.Kind == "loopback" {
			continue
		}
		for _, a := range f.Addrs {
			ip, cidr, err := net.ParseCIDR(a)
			if err != nil || ip.To4() == nil {
				continue
			}
			s := cidr.String()
			if ones, bits := cidr.Mask.Size(); ones == bits {
				s = ip.String()
			}
			if f.Kind == "tailscale" {
				s = "Tailscale"
			}
			if !seen[s] {
				seen[s] = true
				nets = append(nets, s)
			}
		}
	}
	if len(nets) == 0 {
		return "all network interfaces"
	}
	if len(nets) > max {
		return fmt.Sprintf("all interfaces: %s, +%d more", strings.Join(nets[:max], ", "), len(nets)-max)
	}
	return "all interfaces: " + strings.Join(nets, ", ")
}
