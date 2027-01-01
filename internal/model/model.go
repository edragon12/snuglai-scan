// Package model holds the data types shared by the scanner and the reporters.
package model

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Severity ranks a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"Info", "Low", "Medium", "High", "Critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(sevNames) {
		return "Unknown"
	}
	return sevNames[s]
}

// ParseSeverity parses a case-insensitive severity name.
func ParseSeverity(v string) (Severity, bool) {
	for i, n := range sevNames {
		if strings.EqualFold(n, v) {
			return Severity(i), true
		}
	}
	return Info, false
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(strings.ToLower(s.String())) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	p, ok := ParseSeverity(v)
	if !ok {
		return fmt.Errorf("unknown severity %q", v)
	}
	*s = p
	return nil
}

// Finding is one issue (or inventory item at Info level).
type Finding struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Path     string   `json:"path,omitempty"`
	Lines    []int    `json:"lines,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
	Impact   string   `json:"impact"`
	Fix      string   `json:"fix"`
	// Remediation is the ordered, step-by-step "how to fix" list (additive in v0.2.2).
	Remediation []string `json:"remediation,omitempty"`
	Refs        []string `json:"refs,omitempty"`
	// Explanation is an optional plain-English rewrite written by a local model
	// when --explain is passed. Omitted on a default scan (schema stays additive).
	Explanation string `json:"explanation,omitempty"`
	// ExplanationModel names the local Ollama model that wrote Explanation.
	ExplanationModel string `json:"explanation_model,omitempty"`
	// Key is used to drop duplicate findings produced by two checks. Not exported.
	Key string `json:"-"`
}

type App struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Version string   `json:"version,omitempty"`
	Paths   []string `json:"paths"`
}

type Listener struct {
	Port       int    `json:"port"`
	Addr       string `json:"addr"`
	Scope      string `json:"scope"` // loopback | all-interfaces | interface
	Process    string `json:"process,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Service    string `json:"service,omitempty"`
	Version    string `json:"version,omitempty"`
	Confidence string `json:"confidence,omitempty"` // confirmed | likely | possible
}

type MCPServer struct {
	Name      string   `json:"name"`
	Client    string   `json:"client"`
	Source    string   `json:"source"`
	Transport string   `json:"transport"`
	Command   string   `json:"command,omitempty"`
	Package   string   `json:"package,omitempty"`
	URL       string   `json:"url,omitempty"`
	Flags     []string `json:"flags,omitempty"`
}

type Extension struct {
	Browser string `json:"browser"`
	Profile string `json:"profile,omitempty"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Match   string `json:"match"`
	Broad   bool   `json:"broad_access"`
}

type Container struct {
	Name     string `json:"name,omitempty"`
	Image    string `json:"image"`
	Tag      string `json:"tag"`
	Product  string `json:"product"`
	Ports    []int  `json:"host_ports,omitempty"`
	Source   string `json:"source"` // docker ps | compose file path
	Floating bool   `json:"floating_tag"`
}

// NetIface is one network interface of this computer (only UP interfaces with an address).
type NetIface struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"` // ethernet | wifi | loopback | vpn | tailscale | docker | bridge | other
	Addrs []string `json:"addrs"`
	MAC   string   `json:"mac,omitempty"` // masked unless --show-macs
	Label string   `json:"label,omitempty"`
	// IPv6 is true when this interface has IPv6 addresses that were hidden (default; see --show-ipv6).
	IPv6 bool `json:"ipv6_enabled,omitempty"`
}

// Neighbor is an entry already present in this computer's ARP / neighbor cache.
type Neighbor struct {
	IP      string `json:"ip"`
	MAC     string `json:"mac"` // masked unless --show-macs
	Vendor  string `json:"vendor,omitempty"`
	Iface   string `json:"iface,omitempty"`
	State   string `json:"state,omitempty"`
	Gateway bool   `json:"is_gateway,omitempty"`
}

type DockerNet struct {
	Name       string   `json:"name"`
	Driver     string   `json:"driver,omitempty"`
	Subnets    []string `json:"subnets,omitempty"`
	Containers int      `json:"containers"`
	Source     string   `json:"source"` // docker network | interface
	IPv6       bool     `json:"ipv6_enabled,omitempty"`
}

// Network is the passive view of the local network: nothing here was learned by sending traffic.
type Network struct {
	Interfaces       []NetIface  `json:"interfaces"`
	Gateway          string      `json:"default_gateway,omitempty"`
	GatewayIface     string      `json:"default_gateway_iface,omitempty"`
	DNS              []string    `json:"dns_servers"`
	DNSNote          string      `json:"dns_note,omitempty"`
	Neighbors        []Neighbor  `json:"neighbors"`
	NeighborsTotal   int         `json:"neighbors_total"`
	NeighborsOmitted int         `json:"neighbors_omitted,omitempty"`
	DockerNetworks   []DockerNet `json:"docker_networks"`
	MACsMasked       bool        `json:"macs_masked"`
	// IPv6Hidden counts the IPv6 entries removed from this section (default; --show-ipv6 keeps them).
	IPv6Hidden *IPv6Hidden `json:"ipv6_hidden,omitempty"`
	Sources    []string    `json:"sources"`
	Caveat     string      `json:"caveat"`
	// ConnectionMap is the labeled local connection graph (additive). Built from
	// listening sockets and established TCP connections already known to this computer.
	ConnectionMap *ConnectionMap `json:"connection_map,omitempty"`
}

// ConnectionMap is a labeled graph of local programs, listening ports, and peers.
// It is additive on the network section; schema stays snuglai-scan/1.
type ConnectionMap struct {
	Nodes    []ConnNode   `json:"nodes"`
	Edges    []ConnEdge   `json:"edges"`
	Firewall FirewallInfo `json:"firewall"`
	Sources  []string     `json:"sources"`
	Caveat   string       `json:"caveat"`
	Omitted  int          `json:"omitted,omitempty"`
}

// ConnNode is one program, listening port, zone group, or peer on the connection map.
type ConnNode struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"` // process | port | zone | peer
	Label      string   `json:"label"`
	Product    string   `json:"product,omitempty"`
	Process    string   `json:"process,omitempty"`
	PID        int      `json:"pid,omitempty"`
	Port       int      `json:"port,omitempty"`
	Bind       string   `json:"bind,omitempty"`
	Scope      string   `json:"scope,omitempty"`    // loopback | interface | all-interfaces
	Zone       string   `json:"zone,omitempty"`     // loopback | lan | tailnet | internet
	Exposure   string   `json:"exposure,omitempty"` // localhost | lan | internet
	FindingIDs []string `json:"finding_ids,omitempty"`
	AI         bool     `json:"ai,omitempty"`
}

// ConnEdge is a listen bind or an aggregated established connection.
type ConnEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"` // listen | established
	Label    string `json:"label"`
	Count    int    `json:"count"`
	Exposure string `json:"exposure"` // localhost | lan | internet
	Loopback bool   `json:"loopback,omitempty"`
}

// FirewallInfo is host firewall context gathered without root. Status is
// "on", "off", or "unknown" when the state cannot be read without elevation.
type FirewallInfo struct {
	Status  string `json:"status"` // on | off | unknown
	Stealth string `json:"stealth,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Source  string `json:"source,omitempty"`
}

// IPv6Hidden records what the default IPv6 hiding removed from the network section.
type IPv6Hidden struct {
	Note           string `json:"note"`
	Total          int    `json:"total"`
	DNSServers     int    `json:"dns_servers,omitempty"`
	Gateway        int    `json:"gateway,omitempty"`
	InterfaceAddrs int    `json:"interface_addrs,omitempty"`
	DockerSubnets  int    `json:"docker_subnets,omitempty"`
	Neighbors      int    `json:"neighbors,omitempty"`
	ConnPeers      int    `json:"connection_peers,omitempty"`
}

// IPv6HiddenNote is the explanatory text stored with the counts.
const IPv6HiddenNote = "IPv6 addresses are hidden by default; run with --show-ipv6 to include them. Services reachable over a non-loopback IPv6 address are still reported."

// IsIPv6 reports whether s (an address, CIDR, or subnet) is an IPv6 literal.
func IsIPv6(s string) bool { return strings.Contains(s, ":") }

// WithoutIPv6 returns a copy of n with every IPv6 entry removed (DNS servers, gateway, interface
// addresses, Docker subnets, neighbors) and the removed counts recorded in IPv6Hidden. It is
// idempotent. The receiver is not modified.
func (n *Network) WithoutIPv6() *Network {
	if n == nil {
		return nil
	}
	c := *n
	h := IPv6Hidden{Note: IPv6HiddenNote}
	if n.IPv6Hidden != nil {
		h = *n.IPv6Hidden
	}
	c.DNS = nil
	for _, d := range n.DNS {
		if IsIPv6(d) {
			h.DNSServers++
			continue
		}
		c.DNS = append(c.DNS, d)
	}
	if c.DNS == nil {
		c.DNS = []string{}
	}
	if IsIPv6(c.Gateway) {
		h.Gateway++
		c.Gateway = ""
	}
	c.Interfaces = make([]NetIface, 0, len(n.Interfaces))
	for _, f := range n.Interfaces {
		var keep []string
		for _, a := range f.Addrs {
			if IsIPv6(a) {
				h.InterfaceAddrs++
				f.IPv6 = true
				continue
			}
			keep = append(keep, a)
		}
		if keep == nil {
			keep = []string{}
		}
		f.Addrs = keep
		c.Interfaces = append(c.Interfaces, f)
	}
	c.DockerNetworks = make([]DockerNet, 0, len(n.DockerNetworks))
	for _, k := range n.DockerNetworks {
		var keep []string
		for _, a := range k.Subnets {
			if IsIPv6(a) {
				h.DockerSubnets++
				k.IPv6 = true
				continue
			}
			keep = append(keep, a)
		}
		k.Subnets = keep
		c.DockerNetworks = append(c.DockerNetworks, k)
	}
	c.Neighbors = make([]Neighbor, 0, len(n.Neighbors))
	for _, nb := range n.Neighbors {
		if IsIPv6(nb.IP) {
			h.Neighbors++
			continue
		}
		c.Neighbors = append(c.Neighbors, nb)
	}
	if n.ConnectionMap != nil {
		cm, hiddenPeers := n.ConnectionMap.withoutIPv6()
		c.ConnectionMap = cm
		h.ConnPeers += hiddenPeers
	}
	h.Total = h.DNSServers + h.Gateway + h.InterfaceAddrs + h.DockerSubnets + h.Neighbors + h.ConnPeers
	if h.Total > 0 {
		c.IPv6Hidden = &h
	}
	return &c
}

// withoutIPv6 returns a copy of the connection map with IPv6 peer addresses replaced by
// zone words. Bind addresses of listeners that are a real exposure stay as-is when they
// are the unspecified address "::"; other IPv6 binds become "IPv6".
func (m *ConnectionMap) withoutIPv6() (*ConnectionMap, int) {
	if m == nil {
		return nil, 0
	}
	c := *m
	c.Nodes = make([]ConnNode, len(m.Nodes))
	hidden := 0
	for i, n := range m.Nodes {
		if n.Kind == "peer" && IsIPv6(n.Label) {
			hidden++
			n.Label = hiddenPeerLabel(n.Zone)
		} else if n.Kind == "peer" {
			n.Label = hideIPv6InText(n.Label, n.Zone)
			if n.Label != m.Nodes[i].Label {
				hidden++
			}
		}
		if n.Bind != "" && IsIPv6(n.Bind) && n.Bind != "::" {
			n.Bind = "IPv6"
		}
		c.Nodes[i] = n
	}
	c.Edges = append([]ConnEdge(nil), m.Edges...)
	c.Sources = append([]string(nil), m.Sources...)
	return &c, hidden
}

func hiddenPeerLabel(zone string) string {
	switch zone {
	case "loopback":
		return "IPv6 loopback"
	case "lan":
		return "IPv6 local-network peer (hidden)"
	case "tailnet":
		return "IPv6 tailnet peer (hidden)"
	default:
		return "IPv6 internet peer (hidden)"
	}
}

func hideIPv6InText(s, zone string) string {
	if !strings.Contains(s, ":") {
		return s
	}
	fields := strings.Fields(s)
	changed := false
	for i, f := range fields {
		trim := strings.Trim(f, "[](),")
		host := trim
		if h, _, ok := strings.Cut(trim, "%"); ok {
			host = h
		}
		if IsIPv6(host) && host != "::" {
			fields[i] = hiddenPeerLabel(zone)
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(fields, " ")
}

// Asset types in Inventory.AgentAssets (added in 0.2.6, additive).
const (
	AssetSkillFolder     = "skill-folder"     // a folder that holds agent skills (item_count = SKILL.md files in it)
	AssetMCPConfig       = "mcp-config"       // a file that configures MCP servers (item_count = servers in it)
	AssetInstructionFile = "instruction-file" // CLAUDE.md, AGENTS.md, .cursorrules and similar (item_count = 1)
	AssetManagedPolicy   = "managed-policy"   // an admin-managed policy file such as Claude Code managed-settings.json
)

// AgentAsset is one AI-agent configuration item found on the computer: a skills folder, an MCP
// server config file or an instruction file, whether or not any check flagged it. It never holds
// file contents, only names, counts and display paths.
type AgentAsset struct {
	Type     string   `json:"type"`
	Path     string   `json:"path"`            // display path (home shown as ~)
	Tool     string   `json:"tool"`            // owning tool or surface, e.g. "Claude Code"
	Scope    string   `json:"scope,omitempty"` // user | project | plugin | system | unknown
	Source   string   `json:"source,omitempty"`
	Items    int      `json:"item_count"`
	Findings int      `json:"finding_count"` // findings above Info located at this path or inside this folder
	Names    []string `json:"names,omitempty"`
	Size     int64    `json:"size_bytes,omitempty"`
	Note     string   `json:"note,omitempty"`
}

type Inventory struct {
	Apps              []App       `json:"apps"`
	Editors           []string    `json:"ai_editor_extensions,omitempty"`
	BrowserExtensions []Extension `json:"browser_extensions"`
	Listeners         []Listener  `json:"listeners"`
	MCPServers        []MCPServer `json:"mcp_servers"`
	Containers        []Container `json:"ai_containers"`
	// AgentAssets is the full inventory of skills folders, MCP configs and instruction files (0.2.6).
	AgentAssets []AgentAsset `json:"agent_assets"`
}

type Host struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	User     string `json:"user"`
}

type Coverage struct {
	ChecksRun       []string `json:"checks_run"`
	FilesScanned    int      `json:"files_scanned_for_secrets"`
	UnreadablePaths int      `json:"unreadable_paths"`
	WalkTruncated   bool     `json:"walk_truncated"`
	ProbesEnabled   bool     `json:"localhost_probes_enabled"`
	ExecVersions    bool     `json:"exec_versions_enabled"`
	Notes           []string `json:"notes,omitempty"`
	// Added in 0.2.3 (additive): how the scan coped with blocked or remote paths.
	TimedOutPaths int  `json:"timed_out_paths,omitempty"` // opens that did not return in time and were skipped
	SkippedMounts int  `json:"skipped_network_mounts,omitempty"`
	Partial       bool `json:"partial,omitempty"` // the overall --timeout fired: results are incomplete
}

type Report struct {
	Schema     string         `json:"schema"`
	Tool       string         `json:"tool"`
	Version    string         `json:"tool_version"`
	Client     string         `json:"client,omitempty"`
	PreparedBy string         `json:"prepared_by,omitempty"`
	Contact    string         `json:"contact_line,omitempty"`
	Host       Host           `json:"host"`
	StartedAt  string         `json:"started_at"`
	DurationMs int64          `json:"duration_ms"`
	Score      int            `json:"score"`
	Grade      string         `json:"grade"`
	Counts     map[string]int `json:"counts"`
	Findings   []Finding      `json:"findings"`
	Network    *Network       `json:"network,omitempty"`
	ShowIPv6   bool           `json:"-"` // display option: when false IPv6 entries are hidden from the HTML, diagram and JSON network section
	Inventory  Inventory      `json:"inventory"`
	Coverage   Coverage       `json:"coverage"`
	VulnTable  string         `json:"vuln_table_note,omitempty"`
	// BaselineDiff is set only when --baseline was given (v0.2.9, additive).
	BaselineDiff *BaselineDiff `json:"baseline_diff,omitempty"`
}

// Finalize sorts findings, removes duplicates, assigns IDs, and computes score and counts.
func (r *Report) Finalize() {
	seen := map[string]int{}
	var out []Finding
	for _, f := range r.Findings {
		if f.Key != "" {
			if i, ok := seen[f.Key]; ok {
				if f.Severity > out[i].Severity {
					out[i].Severity = f.Severity
				}
				continue
			}
			seen[f.Key] = len(out)
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].Check != out[j].Check {
			return out[i].Check < out[j].Check
		}
		if out[i].Title != out[j].Title {
			return out[i].Title < out[j].Title
		}
		return out[i].Path < out[j].Path
	})
	r.Counts = map[string]int{}
	for _, n := range sevNames {
		r.Counts[strings.ToLower(n)] = 0
	}
	for i := range out {
		out[i].ID = fmt.Sprintf("AIR-%03d", i+1)
		r.Counts[strings.ToLower(out[i].Severity.String())]++
	}
	r.Findings = out
	r.Score, r.Grade = Score(out)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Score returns 0-100 (100 = no findings above Info) and a letter grade.
// Deductions are capped per severity so one noisy class cannot zero the score alone.
func Score(fs []Finding) (int, string) {
	var c, h, m, l int
	for _, f := range fs {
		switch f.Severity {
		case Critical:
			c++
		case High:
			h++
		case Medium:
			m++
		case Low:
			l++
		}
	}
	ded := minInt(60, 25*c) + minInt(40, 12*h) + minInt(20, 5*m) + minInt(8, 2*l)
	s := 100 - ded
	if s < 0 {
		s = 0
	}
	g := "F"
	switch {
	case s >= 90:
		g = "A"
	case s >= 75:
		g = "B"
	case s >= 60:
		g = "C"
	case s >= 40:
		g = "D"
	}
	return s, g
}

// DiffItem is one finding in a baseline comparison (v0.2.9).
type DiffItem struct {
	ID       string `json:"id,omitempty"` // ID in the report where the finding appears (current, or baseline for fixed)
	Rule     string `json:"rule"`
	Check    string `json:"check"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Path     string `json:"path,omitempty"`
	// PreviousSeverity is set on an unchanged finding whose severity changed since the baseline.
	PreviousSeverity string `json:"previous_severity,omitempty"`
}

// BaselineDiff is the baseline_diff section of the JSON report (v0.2.9, only with --baseline).
type BaselineDiff struct {
	BaselineFile    string     `json:"baseline_file"`
	BaselineDate    string     `json:"baseline_date"`
	BaselineVersion string     `json:"baseline_version"`
	BaselineHost    string     `json:"baseline_host,omitempty"`
	PreviousScore   int        `json:"previous_score"`
	CurrentScore    int        `json:"current_score"`
	ScoreDelta      int        `json:"score_delta"`
	PreviousGrade   string     `json:"previous_grade,omitempty"`
	CurrentGrade    string     `json:"current_grade,omitempty"`
	NewCount        int        `json:"new_count"`
	FixedCount      int        `json:"fixed_count"`
	UnchangedCount  int        `json:"unchanged_count"`
	New             []DiffItem `json:"new"`
	Fixed           []DiffItem `json:"fixed"`
	Unchanged       []DiffItem `json:"unchanged"`
	Warnings        []string   `json:"warnings,omitempty"`
}
