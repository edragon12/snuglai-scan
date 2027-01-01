// Package report renders a scan result as terminal text, JSON, a self-contained HTML file, and an optional PDF.
package report

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"regexp"
	"strings"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
)

// JSON returns the machine-readable report (schema "snuglai-scan/1").
func JSON(r *model.Report) ([]byte, error) {
	out := r
	if !r.ShowIPv6 && r.Network != nil {
		// IPv6 entries are hidden in the network section (counts kept in network.ipv6_hidden).
		c := *r
		c.Network = r.Network.WithoutIPv6()
		out = &c
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return []byte(redact.Scrub(string(b))), nil
}

// ---- terminal -----------------------------------------------------------------------

var sevColor = map[model.Severity]string{
	model.Critical: "\x1b[1;97;41m", model.High: "\x1b[1;31m", model.Medium: "\x1b[1;33m", model.Low: "\x1b[36m", model.Info: "\x1b[90m",
}

// Text writes the terminal summary.
func Text(w io.Writer, r *model.Report, color bool, htmlPath, jsonPath string) {
	TextPDF(w, r, color, htmlPath, jsonPath, "")
}

// TextPDF writes the terminal summary and, when pdfPath is set, the PDF report path.
func TextPDF(w io.Writer, r *model.Report, color bool, htmlPath, jsonPath, pdfPath string) {
	c := func(sev model.Severity, s string) string {
		if !color {
			return s
		}
		return sevColor[sev] + s + "\x1b[0m"
	}
	bold := func(s string) string {
		if color {
			return "\x1b[1m" + s + "\x1b[0m"
		}
		return s
	}
	fmt.Fprintf(w, "\n%s  (snuglai-scan v%s)\n", bold("Snuglai AI Risk Audit"), r.Version)
	if r.Client != "" {
		fmt.Fprintf(w, "Client: %s\n", r.Client)
	}
	fmt.Fprintf(w, "Host: %s (%s/%s)  User: %s  Duration: %.1fs\n", r.Host.Hostname, r.Host.OS, r.Host.Arch, r.Host.User, float64(r.DurationMs)/1000)
	fmt.Fprintf(w, "\n%s %d/100 (grade %s)\n", bold("AI risk score:"), r.Score, r.Grade)
	fmt.Fprintf(w, "  %s  %s  %s  %s  %s\n\n",
		c(model.Critical, fmt.Sprintf(" Critical %d ", r.Counts["critical"])), c(model.High, fmt.Sprintf("High %d", r.Counts["high"])),
		c(model.Medium, fmt.Sprintf("Medium %d", r.Counts["medium"])), c(model.Low, fmt.Sprintf("Low %d", r.Counts["low"])), c(model.Info, fmt.Sprintf("Info %d", r.Counts["info"])))
	if d := r.BaselineDiff; d != nil {
		fmt.Fprintln(w, bold(SummaryLine(d)))
		for _, it := range d.New {
			if it.Severity != "info" {
				fmt.Fprintf(w, "  NEW    %s [%s] %s%s\n", it.ID, strings.ToUpper(it.Severity), it.Title, atPath(it.Path))
			}
		}
		for _, it := range d.Fixed {
			if it.Severity != "info" {
				fmt.Fprintf(w, "  FIXED  [%s] %s%s\n", strings.ToUpper(it.Severity), it.Title, atPath(it.Path))
			}
		}
		for _, wn := range d.Warnings {
			fmt.Fprintf(w, "  note: %s\n", wn)
		}
	}
	if r.Coverage.Partial {
		fmt.Fprintln(w, bold("PARTIAL REPORT:")+" the scan timeout was reached; some checks are incomplete (see Coverage in the report).")
	}
	shown := 0
	for _, f := range r.Findings {
		if f.Severity < model.Medium {
			continue
		}
		shown++
		loc := f.Path
		if len(f.Lines) > 0 {
			loc += fmt.Sprintf(":%d", f.Lines[0])
		}
		fmt.Fprintf(w, "%s %s %s\n", f.ID, c(f.Severity, fmt.Sprintf("[%s]", strings.ToUpper(f.Severity.String()))), f.Title)
		if loc != "" {
			fmt.Fprintf(w, "        at %s\n", loc)
		}
		if len(f.Evidence) > 0 {
			ev := f.Evidence[len(f.Evidence)-1]
			if f.Check == "secrets" || f.Rule == "mcp.plaintext-secret" {
				ev = f.Evidence[0]
				if f.Rule == "mcp.plaintext-secret" {
					ev = f.Evidence[len(f.Evidence)-1]
				}
			}
			fmt.Fprintf(w, "        evidence: %s\n", ev)
		}
		fmt.Fprintf(w, "        fix: %s\n", firstSentence(f.Fix))
	}
	if shown == 0 {
		fmt.Fprintln(w, "No Medium-or-higher findings in the checks snuglai-scan ran. (This is not a clean bill of health: see Coverage in the report.)")
	}
	inv := r.Inventory
	aiListeners := 0
	for _, l := range inv.Listeners {
		if l.Service != "macOS AirPlay Receiver" {
			aiListeners++
		}
	}
	fmt.Fprintf(w, "\nInventory: %d AI tool(s), %d AI service(s) listening, %d MCP server(s), %d AI browser extension(s)\n", len(inv.Apps), aiListeners, len(inv.MCPServers), len(inv.BrowserExtensions))
	fmt.Fprintf(w, "AI agent files: %s\n", assetSummary(inv.AgentAssets))
	fmt.Fprintf(w, "Scanned %d files for secrets; %d path(s) unreadable. Localhost probes: %v.\n", r.Coverage.FilesScanned, r.Coverage.UnreadablePaths, r.Coverage.ProbesEnabled)
	if htmlPath != "" {
		fmt.Fprintf(w, "\nHTML report: %s\n", htmlPath)
	}
	if jsonPath != "" {
		fmt.Fprintf(w, "JSON report: %s\n", jsonPath)
	}
	if pdfPath != "" {
		fmt.Fprintf(w, "PDF report: %s\n", pdfPath)
	}
	fmt.Fprintln(w, "Secret values are never printed or stored: only type, location and a hash fingerprint.")
	fmt.Fprintln(w, "Prepared by Snuglai · snuglai.com")
}

func atPath(p string) string {
	if p == "" {
		return ""
	}
	return " at " + p
}

func firstSentence(s string) string {
	for off := 0; ; {
		i := strings.Index(s[off:], ". ")
		if i < 0 {
			return s
		}
		i += off
		if i >= 3 && (s[i-3:i] == "e.g" || s[i-3:i] == "i.e") {
			off = i + 2
			continue
		}
		return s[:i+1]
	}
}

// ---- HTML ----------------------------------------------------------------------------------

//go:embed assets/snuglai-logo.png
var logoPNG []byte

const logoMarker = "@@SNUGLAI_LOGO@@"

type htmlData struct {
	R         *model.Report
	Exec      Exec
	Priority  []model.Finding
	Cards     []model.Finding
	Info      []model.Finding
	Gauge     int
	Contact   string
	Logo      string
	Date      string
	NetSVG    template.HTML
	ConnMap   template.HTML
	NetCaveat string
	Diff      *model.BaselineDiff
	NewIDs    map[string]bool
	Fixed     []model.DiffItem
}

var funcs = template.FuncMap{
	"lower": strings.ToLower,
	"join":  strings.Join,
	"lines": func(l []int) string {
		var p []string
		for _, n := range l {
			p = append(p, fmt.Sprint(n))
		}
		return strings.Join(p, ", ")
	},
	"sev":          func(s model.Severity) string { return strings.ToLower(s.String()) },
	"steps":        steps,
	"assetType":    assetType,
	"assetSummary": assetSummary,
}

// assetType is the plain-language label of an inventory asset type.
func assetType(t string) string {
	switch t {
	case model.AssetSkillFolder:
		return "Skills folder"
	case model.AssetMCPConfig:
		return "MCP server config"
	case model.AssetInstructionFile:
		return "Instruction file"
	case model.AssetManagedPolicy:
		return "Admin policy file"
	}
	return t
}

// assetSummary is the one-line count shown above the AI agent files table.
func assetSummary(as []model.AgentAsset) string {
	var folders, skills, cfgs, servers, instr, flagged int
	for _, a := range as {
		switch a.Type {
		case model.AssetSkillFolder:
			folders++
			skills += a.Items
		case model.AssetMCPConfig:
			cfgs++
			servers += a.Items
		case model.AssetInstructionFile:
			instr++
		}
		if a.Findings > 0 {
			flagged++
		}
	}
	return fmt.Sprintf("%d skills folder(s) holding %d skill(s), %d MCP config file(s) listing %d server(s), %d instruction file(s). %d item(s) have findings.", folders, skills, cfgs, servers, instr, flagged)
}

var codeSpanRe = regexp.MustCompile("`([^`]+)`")

// steps renders one remediation step: text is HTML-escaped, `backtick` spans become <code>.
func steps(s string) template.HTML {
	esc := template.HTMLEscapeString(s)
	return template.HTML(codeSpanRe.ReplaceAllString(esc, "<code>$1</code>"))
}

func contactLine(r *model.Report) string {
	switch {
	case r.Contact != "":
		return r.Contact
	case r.PreparedBy != "":
		return "Questions about this report? Contact " + r.PreparedBy + "."
	}
	return "Questions about this report? Visit snuglai.com."
}

// HTML renders the self-contained report: inline CSS, an embedded logo, and no
// external requests. The connection map uses a small inline script; the rest of
// the report, including the connection table, works without it. It prints cleanly to PDF.
func HTML(r *model.Report) ([]byte, error) {
	d := htmlData{R: r, Exec: Summarize(r), Gauge: r.Score * 360 / 100, Contact: contactLine(r), Logo: logoMarker}
	d.NetSVG = NetworkSVG(r)
	d.ConnMap = ConnectionMapHTML(r)
	if r.BaselineDiff != nil {
		d.Diff = r.BaselineDiff
		d.NewIDs = NewIDs(r.BaselineDiff)
		for _, it := range r.BaselineDiff.Fixed {
			d.Fixed = append(d.Fixed, it)
		}
	}
	d.NetCaveat = NetworkCaveat
	d.Date = r.StartedAt
	if len(d.Date) >= 10 {
		d.Date = d.Date[:10]
	}
	for _, f := range r.Findings {
		if f.Severity >= model.High {
			d.Priority = append(d.Priority, f)
		}
		if f.Severity >= model.Low {
			d.Cards = append(d.Cards, f)
		} else {
			d.Info = append(d.Info, f)
		}
	}
	t, err := template.New("r").Funcs(funcs).Parse(htmlTemplate)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, d); err != nil {
		return nil, err
	}
	// Scrub first, then insert the image, so the base64 can never be altered by the scrubber.
	out := redact.Scrub(buf.String())
	if !r.ShowIPv6 {
		out = hideV6Loopback(out)
		out = hideV6Literals(out, allowedV6(r))
	}
	uri := "data:image/png;base64," + base64.StdEncoding.EncodeToString(logoPNG)
	return []byte(strings.Replace(out, logoMarker, uri, -1)), nil
}

// NetworkCaveat is shown directly under the network map.
const NetworkCaveat = "Built from this computer's view only (no network scanning); devices that haven't talked to this computer recently won't appear."

// hideV6Loopback replaces the IPv6 loopback literal (::1, [::1]) in report text with words. Other
// IPv6 literals are only ever printed for services that are reachable over them (a real exposure),
// or in the network map, which has its own handling.
func hideV6Loopback(s string) string {
	isHex := func(c byte) bool {
		return c == ':' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "::1") && (i == 0 || !isHex(s[i-1])) && (i+3 >= len(s) || !isHex(s[i+3])) {
			// swallow surrounding brackets
			out := b.String()
			if strings.HasSuffix(out, "[") && i+3 < len(s) && s[i+3] == ']' {
				b.Reset()
				b.WriteString(out[:len(out)-1])
				i++
			}
			b.WriteString("IPv6 loopback")
			i += 3
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// v6Candidate finds runs that may be IPv6 literals (validated with net.ParseIP afterwards).
var v6Candidate = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[A-Za-z0-9._-]+)?(?:/[0-9]{1,3})?`)

// allowedV6 is the set of non-loopback IPv6 addresses an AI service is actually bound to. These
// are a real exposure and stay visible even when IPv6 hiding is on.
func allowedV6(r *model.Report) map[string]bool {
	ok := map[string]bool{}
	for _, l := range r.Inventory.Listeners {
		for _, a := range exposedV6(l) {
			ok[strings.ToLower(a)] = true
		}
	}
	return ok
}

// hideV6Literals is the final safety net for IPv6 hiding: any IPv6 address literal left in the
// rendered report (other than the unspecified address "::" and addresses of exposed AI services)
// is replaced with a placeholder.
func hideV6Literals(s string, allowed map[string]bool) string {
	isHex := func(c byte) bool {
		return c == ':' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	return replaceAllIndex(s, v6Candidate, func(m string, start, end int) string {
		if start > 0 && (isHex(s[start-1]) || s[start-1] == '.' || s[start-1] == '-') {
			return m
		}
		if end < len(s) && (isHex(s[end]) || s[end] == '.') {
			return m
		}
		addr := m
		if i := strings.IndexByte(addr, '/'); i >= 0 {
			addr = addr[:i]
		}
		if i := strings.IndexByte(addr, '%'); i >= 0 {
			addr = addr[:i]
		}
		ip := net.ParseIP(addr)
		if ip == nil || strings.Count(addr, ":") < 2 || addr == "::" {
			return m
		}
		if allowed[strings.ToLower(addr)] {
			return m
		}
		return "(IPv6 address hidden)"
	})
}

func replaceAllIndex(s string, re *regexp.Regexp, f func(m string, start, end int) string) string {
	var b strings.Builder
	last := 0
	for _, loc := range re.FindAllStringIndex(s, -1) {
		b.WriteString(s[last:loc[0]])
		b.WriteString(f(s[loc[0]:loc[1]], loc[0], loc[1]))
		last = loc[1]
	}
	b.WriteString(s[last:])
	return b.String()
}
