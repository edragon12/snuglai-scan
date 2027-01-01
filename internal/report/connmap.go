package report

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"strings"

	"snuglai-scan/internal/model"
)

const connectionMapCaveat = "Connections are a point-in-time snapshot of sockets this computer already has open. Nothing was captured, probed, or sent to another host."

// ConnectionMapHTML renders the labeled connection map: filter controls, an SVG
// canvas filled by a small inline script, a details panel, and a plain table
// fallback for accessibility, print, and readers without JavaScript.
func ConnectionMapHTML(r *model.Report) template.HTML {
	if r == nil || r.Network == nil || r.Network.ConnectionMap == nil {
		return template.HTML(`<p class="note" style="margin:10px 0 0">The connection map is unavailable for this report.</p>`)
	}
	cm := r.Network.ConnectionMap
	if !r.ShowIPv6 {
		if hidden, _ := cmWithoutIPv6(cm); hidden != nil {
			cm = hidden
		}
	}
	attachReportFindings(r, cm)

	var b strings.Builder
	b.WriteString(`<div class="connmap" id="connmap">`)
	b.WriteString(`<h3 style="margin:16px 0 8px">Connection map</h3>`)
	b.WriteString(`<p class="note" style="margin:0 0 8px">Every local listener and established connection this computer already knows about, labeled with the program, port, and who is talking. Green is localhost only, amber is LAN or Tailnet, red is all interfaces or the internet.</p>`)
	b.WriteString(firewallLine(cm.Firewall))
	b.WriteString(`<div class="connfilters" role="group" aria-label="Connection map filters">`)
	b.WriteString(`<label><input type="checkbox" id="conn-hide-loopback"> Hide loopback</label>`)
	b.WriteString(`<label><input type="checkbox" id="conn-ai-only"> AI services only</label>`)
	b.WriteString(`</div>`)
	b.WriteString(`<div class="connlayout">`)
	b.WriteString(`<div class="conncanvas">`)
	b.WriteString(connMapSVG(cm))
	b.WriteString(`</div>`)
	b.WriteString(`<aside class="conndetail" id="connmap-detail" aria-live="polite"><p class="note">Hover or click a node or connection for details.</p></aside>`)
	b.WriteString(`</div>`)
	b.WriteString(connectionTable(cm))
	b.WriteString(`<p class="note" style="margin:8px 0 0">`)
	b.WriteString(html.EscapeString(connectionMapCaveat))
	b.WriteString(`</p>`)
	if cm.Omitted > 0 {
		b.WriteString(fmt.Sprintf(`<p class="note">%d quieter connection(s) were omitted to keep the report small.</p>`, cm.Omitted))
	}
	b.WriteString(`</div>`)

	payload, err := json.Marshal(cm)
	if err != nil {
		payload = []byte(`{"nodes":[],"edges":[]}`)
	}
	safe := strings.ReplaceAll(string(payload), "<", "\\u003c")
	b.WriteString(`<script type="application/json" id="snuglai-connmap-data">`)
	b.WriteString(safe)
	b.WriteString(`</script>`)
	b.WriteString(`<script id="snuglai-connmap-js">`)
	b.WriteString(connMapJS)
	b.WriteString(`</script>`)
	return template.HTML(b.String())
}

func cmWithoutIPv6(cm *model.ConnectionMap) (*model.ConnectionMap, int) {
	n := &model.Network{ConnectionMap: cm}
	h := n.WithoutIPv6()
	if h == nil {
		return cm, 0
	}
	hidden := 0
	if h.IPv6Hidden != nil {
		hidden = h.IPv6Hidden.ConnPeers
	}
	return h.ConnectionMap, hidden
}

func attachReportFindings(r *model.Report, cm *model.ConnectionMap) {
	if cm == nil {
		return
	}
	byPort := map[int][]string{}
	for _, f := range r.Findings {
		if f.Severity < model.Low {
			continue
		}
		if strings.HasPrefix(f.Path, "tcp/") {
			var port int
			fmt.Sscanf(strings.TrimPrefix(f.Path, "tcp/"), "%d", &port)
			if port > 0 {
				byPort[port] = append(byPort[port], f.ID)
			}
		}
	}
	for i := range cm.Nodes {
		n := &cm.Nodes[i]
		if n.Port > 0 && len(n.FindingIDs) == 0 {
			n.FindingIDs = append([]string(nil), byPort[n.Port]...)
		}
	}
}

func firewallLine(fw model.FirewallInfo) string {
	status := fw.Status
	if status == "" {
		status = "unknown"
	}
	detail := fw.Detail
	if fw.Stealth != "" {
		if detail != "" {
			detail += "; "
		}
		detail += "stealth mode " + fw.Stealth
	}
	if fw.Source != "" {
		if detail != "" {
			detail += " "
		}
		detail += "(" + fw.Source + ")"
	}
	return fmt.Sprintf(`<p class="fwline"><b>Firewall:</b> %s%s</p>`, html.EscapeString(status), optionalDetail(detail))
}

func optionalDetail(d string) string {
	if strings.TrimSpace(d) == "" {
		return ""
	}
	return " — " + html.EscapeString(d)
}

func connectionTable(cm *model.ConnectionMap) string {
	var b strings.Builder
	b.WriteString(`<table class="conntable"><caption>Connections (plain table)</caption><thead><tr>`)
	b.WriteString(`<th>From</th><th>To</th><th>Kind</th><th>Exposure</th><th>Count</th><th>Findings</th>`)
	b.WriteString(`</tr></thead><tbody>`)
	nodes := map[string]model.ConnNode{}
	for _, n := range cm.Nodes {
		nodes[n.ID] = n
	}
	rows := 0
	for _, e := range cm.Edges {
		if e.Kind == "established" && strings.HasPrefix(e.To, "zone:") {
			continue
		}
		from, to := nodes[e.From], nodes[e.To]
		findings := append([]string(nil), from.FindingIDs...)
		findings = append(findings, to.FindingIDs...)
		b.WriteString(`<tr class="exp-`)
		b.WriteString(html.EscapeString(e.Exposure))
		b.WriteString(`"><td>`)
		b.WriteString(html.EscapeString(nodeTitle(from, e.From)))
		b.WriteString(`</td><td>`)
		b.WriteString(html.EscapeString(nodeTitle(to, e.To)))
		b.WriteString(`</td><td>`)
		b.WriteString(html.EscapeString(e.Label))
		b.WriteString(`</td><td>`)
		b.WriteString(html.EscapeString(exposureWords(e.Exposure)))
		b.WriteString(`</td><td>`)
		b.WriteString(fmt.Sprintf("%d", e.Count))
		b.WriteString(`</td><td>`)
		b.WriteString(findingLinks(findings))
		b.WriteString(`</td></tr>`)
		rows++
	}
	if rows == 0 {
		b.WriteString(`<tr><td colspan="6">No listening sockets or established connections were recorded.</td></tr>`)
	}
	b.WriteString(`</tbody></table>`)
	return b.String()
}

func nodeTitle(n model.ConnNode, id string) string {
	if n.Label != "" {
		return n.Label
	}
	return id
}

func exposureWords(e string) string {
	switch e {
	case "localhost":
		return "localhost only"
	case "lan":
		return "LAN or Tailnet"
	case "internet":
		return "all interfaces / internet"
	}
	return e
}

func findingLinks(ids []string) string {
	seen := map[string]bool{}
	var parts []string
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		parts = append(parts, `<a href="#`+html.EscapeString(id)+`">`+html.EscapeString(id)+`</a>`)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " ")
}

type connPos struct{ x, y, w, h int }

func connMapSVG(cm *model.ConnectionMap) string {
	nodes := cm.Nodes
	edges := cm.Edges
	cols := map[string][]model.ConnNode{}
	for _, n := range nodes {
		cols[n.Kind] = append(cols[n.Kind], n)
	}
	rowH := 46
	maxRows := 1
	for _, k := range []string{"process", "port", "zone", "peer"} {
		if len(cols[k]) > maxRows {
			maxRows = len(cols[k])
		}
	}
	H := 36 + maxRows*rowH + 16
	if H < 280 {
		H = 280
	}
	pos := map[string]connPos{}
	place := func(list []model.ConnNode, x int) {
		for i, n := range list {
			pos[n.ID] = connPos{x, 28 + i*rowH, 168, 38}
		}
	}
	place(cols["process"], 16)
	place(cols["port"], 230)
	place(cols["zone"], 500)
	place(cols["peer"], 730)
	colors := map[string][2]string{
		"localhost": {"#e9f7ef", "#1e9e5a"},
		"lan":       {"#fff6e0", "#c48a00"},
		"internet":  {"#fde8e6", "#d03226"},
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg id="connmap-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 %d" width="100%%" role="img" aria-label="Labeled connection map of local programs, ports, and peers">`, H)
	b.WriteString(`<text x="16" y="18" font-size="11" font-weight="700" fill="#586274">PROGRAMS</text>`)
	b.WriteString(`<text x="230" y="18" font-size="11" font-weight="700" fill="#586274">PORTS</text>`)
	b.WriteString(`<text x="500" y="18" font-size="11" font-weight="700" fill="#586274">ZONES</text>`)
	b.WriteString(`<text x="730" y="18" font-size="11" font-weight="700" fill="#586274">PEERS</text>`)
	for _, e := range edges {
		if e.Kind == "established" && strings.HasPrefix(e.To, "zone:") {
			continue
		}
		a, ok1 := pos[e.From]
		c, ok2 := pos[e.To]
		if !ok1 || !ok2 {
			continue
		}
		x1, y1 := a.x+a.w, a.y+a.h/2
		x2, y2 := c.x, c.y+c.h/2
		if a.x > c.x {
			x1, x2 = a.x, c.x+c.w
		}
		col := "#c48a00"
		if pair, ok := colors[e.Exposure]; ok {
			col = pair[1]
		}
		sw := "1.4"
		if e.Count > 1 {
			sw = "2.4"
		}
		fmt.Fprintf(&b, `<path d="M%d %d C %d %d, %d %d, %d %d" fill="none" stroke="%s" stroke-width="%s"/>`, x1, y1, x1+36, y1, x2-36, y2, x2, y2, col, sw)
		if e.Kind == "established" {
			lab := e.Label
			if e.Count > 1 {
				lab += fmt.Sprintf(" ×%d", e.Count)
			}
			fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="9" text-anchor="middle" fill="#1c2230">%s</text>`, (x1+x2)/2, (y1+y2)/2-4, html.EscapeString(lab))
		}
	}
	for _, n := range nodes {
		p, ok := pos[n.ID]
		if !ok {
			continue
		}
		fill, stroke := "#f4f6fa", "#8a94a3"
		if pair, ok := colors[n.Exposure]; ok {
			fill, stroke = pair[0], pair[1]
		}
		fmt.Fprintf(&b, `<g class="connnode" data-node="%s">`, html.EscapeString(n.ID))
		full := n.Label
		if n.Process != "" && n.Process != n.Label {
			full = n.Label + " (" + n.Process + ")"
		}
		fmt.Fprintf(&b, `<title>%s</title>`, html.EscapeString(full))
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="%s" stroke="%s" stroke-width="1.6"/>`, p.x, p.y, p.w, p.h, fill, stroke)
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" font-weight="700" fill="#1c2230">%s</text>`, p.x+8, p.y+16, html.EscapeString(truncate(n.Label, 22)))
		sub := n.Scope
		if sub == "" {
			sub = n.Zone
		}
		if sub == "" {
			sub = n.Process
		}
		if sub != "" {
			fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="10" fill="#586274">%s</text>`, p.x+8, p.y+30, html.EscapeString(truncate(sub, 24)))
		}
		if len(n.FindingIDs) > 0 {
			fmt.Fprintf(&b, `<a href="#%s"><text x="%d" y="%d" font-size="10" text-anchor="end" fill="#a5002a">%s</text></a>`, html.EscapeString(n.FindingIDs[0]), p.x+p.w-8, p.y+16, html.EscapeString(n.FindingIDs[0]))
		}
		b.WriteString(`</g>`)
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// ConnectionRows is the compact table used by the PDF report.
func ConnectionRows(r *model.Report) [][]string {
	if r == nil || r.Network == nil || r.Network.ConnectionMap == nil {
		return nil
	}
	cm := r.Network.ConnectionMap
	if !r.ShowIPv6 {
		if hidden, _ := cmWithoutIPv6(cm); hidden != nil {
			cm = hidden
		}
	}
	nodes := map[string]model.ConnNode{}
	for _, n := range cm.Nodes {
		nodes[n.ID] = n
	}
	var rows [][]string
	for _, e := range cm.Edges {
		if e.Kind == "established" && strings.HasPrefix(e.To, "zone:") {
			continue
		}
		from, to := nodes[e.From], nodes[e.To]
		rows = append(rows, []string{
			nodeTitle(from, e.From),
			nodeTitle(to, e.To),
			e.Label,
			exposureWords(e.Exposure),
			fmt.Sprintf("%d", e.Count),
		})
		if len(rows) >= 24 {
			break
		}
	}
	return rows
}

const connMapJS = `(function(){
var dataEl=document.getElementById("snuglai-connmap-data");
var svg=document.getElementById("connmap-svg");
var detail=document.getElementById("connmap-detail");
if(!dataEl||!svg)return;
var data;try{data=JSON.parse(dataEl.textContent);}catch(e){return;}
var hideLo=document.getElementById("conn-hide-loopback");
var aiOnly=document.getElementById("conn-ai-only");
var colors={localhost:{fill:"#e9f7ef",stroke:"#1e9e5a"},lan:{fill:"#fff6e0",stroke:"#c48a00"},internet:{fill:"#fde8e6",stroke:"#d03226"}};
function esc(s){return String(s||"").replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c];});}
function visible(n, hideLoop, ai){
  if(n.kind==="zone"){
    if(hideLoop && n.zone==="loopback") return false;
    return true;
  }
  if(hideLoop && (n.zone==="loopback" || n.scope==="loopback" || n.exposure==="localhost") && n.kind!=="process") return false;
  if(ai && n.kind!=="zone" && !n.ai) return false;
  return true;
}
function showDetail(html){if(detail) detail.innerHTML=html;}
function clip(s,n){s=String(s||"");return s.length>n?s.slice(0,n-1)+"…":s;}
function nodeHTML(n){
  var bits=["<b>"+esc(n.label)+"</b>","Kind: "+esc(n.kind)];
  if(n.product) bits.push("Product: "+esc(n.product));
  if(n.process) bits.push("Process: "+esc(n.process)+(n.pid?" (pid "+n.pid+")":""));
  if(n.port) bits.push("Port: "+n.port);
  if(n.bind) bits.push("Bound to: "+esc(n.bind)+(n.scope?" ("+esc(n.scope)+")":""));
  if(n.zone) bits.push("Zone: "+esc(n.zone));
  if(n.exposure) bits.push("Exposure: "+esc(n.exposure));
  if(n.finding_ids&&n.finding_ids.length){
    bits.push("Findings: "+n.finding_ids.map(function(id){return "<a href=\"#"+esc(id)+"\">"+esc(id)+"</a>";}).join(" "));
  }
  return bits.join("<br>");
}
function edgeHTML(e){
  return "<b>"+esc(e.label)+"</b><br>Kind: "+esc(e.kind)+"<br>Exposure: "+esc(e.exposure)+"<br>Count: "+e.count;
}
function layout(nodes){
  var cols={process:[],port:[],zone:[],peer:[]};
  nodes.forEach(function(n){(cols[n.kind]||cols.peer).push(n);});
  var pos={};
  function place(list,x){
    var h=46;
    list.forEach(function(n,i){pos[n.id]={x:x,y:28+i*h,w:168,h:38};});
  }
  place(cols.process,16);
  place(cols.port,230);
  place(cols.zone,500);
  place(cols.peer,730);
  var maxY=500;
  Object.keys(pos).forEach(function(id){if(pos[id].y+pos[id].h>maxY) maxY=pos[id].y+pos[id].h+16;});
  svg.setAttribute("viewBox","0 0 960 "+Math.max(520,maxY));
  return pos;
}
function draw(){
  var hideLoop=hideLo&&hideLo.checked;
  var ai=aiOnly&&aiOnly.checked;
  var nodes=(data.nodes||[]).filter(function(n){return visible(n,hideLoop,ai);});
  var ids={}; nodes.forEach(function(n){ids[n.id]=n;});
  var edges=(data.edges||[]).filter(function(e){
    if(!ids[e.from]||!ids[e.to]) return false;
    if(e.kind==="established" && String(e.to).indexOf("zone:")===0) return false;
    if(hideLoop && e.loopback) return false;
    if(ai){
      var a=ids[e.from], b=ids[e.to];
      if(a.kind!=="zone" && b.kind!=="zone" && !a.ai && !b.ai) return false;
    }
    return true;
  });
  var pos=layout(nodes);
  var out=[];
  out.push('<text x="16" y="18" font-size="11" font-weight="700" fill="#586274">PROGRAMS</text>');
  out.push('<text x="250" y="18" font-size="11" font-weight="700" fill="#586274">PORTS</text>');
  out.push('<text x="500" y="18" font-size="11" font-weight="700" fill="#586274">ZONES</text>');
  out.push('<text x="720" y="18" font-size="11" font-weight="700" fill="#586274">PEERS</text>');
  edges.forEach(function(e,i){
    var a=pos[e.from], b=pos[e.to]; if(!a||!b) return;
    var x1=a.x+a.w, y1=a.y+a.h/2, x2=b.x, y2=b.y+b.h/2;
    if(a.x>b.x){x1=a.x; x2=b.x+b.w;}
    var col=(colors[e.exposure]||colors.lan).stroke;
    out.push('<path d="M'+x1+' '+y1+' C '+(x1+40)+' '+y1+', '+(x2-40)+' '+y2+', '+x2+' '+y2+'" fill="none" stroke="'+col+'" stroke-width="'+(e.count>1?2.4:1.4)+'" data-edge="'+i+'" class="connedge"/>');
    var lx=(x1+x2)/2, ly=(y1+y2)/2-4;
    if(e.kind==="established"){
      var lab=e.label+(e.count>1?" ×"+e.count:"");
      out.push('<text x="'+lx+'" y="'+ly+'" font-size="9" text-anchor="middle" fill="#1c2230" data-edge="'+i+'" class="connedge">'+esc(lab)+'</text>');
    }
  });
  nodes.forEach(function(n){
    var p=pos[n.id]; if(!p) return;
    var c=colors[n.exposure]||{fill:"#f4f6fa",stroke:"#8a94a3"};
    var full=n.label||"";
    if(n.process && n.process!==n.label) full+=" ("+n.process+")";
    out.push('<g class="connnode" data-node="'+esc(n.id)+'" tabindex="0"><title>'+esc(full)+'</title>');
    out.push('<rect x="'+p.x+'" y="'+p.y+'" width="'+p.w+'" height="'+p.h+'" rx="8" fill="'+c.fill+'" stroke="'+c.stroke+'" stroke-width="1.6"/>');
    out.push('<text x="'+(p.x+8)+'" y="'+(p.y+16)+'" font-size="11" font-weight="700" fill="#1c2230">'+esc(clip(n.label,22))+'</text>');
    var sub=n.kind==="port"?(n.scope||""):(n.zone||n.process||"");
    if(sub) out.push('<text x="'+(p.x+8)+'" y="'+(p.y+30)+'" font-size="10" fill="#586274">'+esc(clip(sub,24))+'</text>');
    if(n.finding_ids&&n.finding_ids.length){
      out.push('<text x="'+(p.x+p.w-8)+'" y="'+(p.y+16)+'" font-size="10" text-anchor="end" fill="#a5002a">'+esc(n.finding_ids[0])+'</text>');
    }
    out.push("</g>");
  });
  svg.innerHTML=out.join("");
  svg.querySelectorAll("[data-node]").forEach(function(g){
    var id=g.getAttribute("data-node");
    var n=ids[id];
    g.addEventListener("mouseenter",function(){showDetail(nodeHTML(n));});
    g.addEventListener("click",function(){showDetail(nodeHTML(n));});
    g.addEventListener("keydown",function(ev){if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();showDetail(nodeHTML(n));}});
  });
  svg.querySelectorAll("[data-edge]").forEach(function(el){
    var e=edges[+el.getAttribute("data-edge")];
    el.addEventListener("mouseenter",function(){showDetail(edgeHTML(e));});
    el.addEventListener("click",function(){showDetail(edgeHTML(e));});
  });
}
if(hideLo) hideLo.addEventListener("change",draw);
if(aiOnly) aiOnly.addEventListener("change",draw);
draw();
})();`
