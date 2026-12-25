package report

import (
	"fmt"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

// Theme groups related findings into one plain-English risk for the executive summary.
type Theme struct {
	ID       string
	Title    string
	Why      string
	Action   string
	Severity model.Severity
	Count    int
	Places   int
}

type themeDef struct {
	id, title, why, action string
	match                  func(rule string) bool
}

func hasPrefix(p ...string) func(string) bool {
	return func(r string) bool {
		for _, x := range p {
			if strings.HasPrefix(r, x) {
				return true
			}
		}
		return false
	}
}

var themeDefs = []themeDef{
	{"keys", "AI passwords (API keys) are stored in plain text",
		"Anyone, or any program, that can read these files can use your AI accounts, run up your bill, or reach your data.",
		"Replace (rotate) every exposed AI key in the provider's website, then delete it from the file and store future keys in a password manager or the system keychain.",
		func(r string) bool { return strings.HasPrefix(r, "secret.") || r == "mcp.plaintext-secret" }},
	{"vulns", "AI software with known security holes",
		"Out-of-date AI tools can let an attacker take over the computer or steal data without needing a password.",
		"Update the listed AI tools to the fixed version, and keep them off the network until they are updated.",
		hasPrefix("vuln.")},
	{"exposed", "AI services are open to other computers on the network",
		"Many local AI tools have no login. If they listen on the network, anyone on the same Wi-Fi, VPN or office network can use them.",
		"Switch the listed services to \"this computer only\" (localhost) or block them with the firewall.",
		func(r string) bool {
			return strings.HasPrefix(r, "service.") || r == "hygiene.ollama-host" || r == "hygiene.ollama-origins"
		}},
	{"hijack", "Hidden instructions that could hijack an AI assistant",
		"Text hidden in tool descriptions or rules files can quietly tell an AI assistant to leak files or run commands without you noticing.",
		"Remove or reinstall the flagged tool or rules file from a trusted source and review what it says before using AI assistants in that folder.",
		hasPrefix("rules.", "mcp.tool-poisoning")},
	{"power", "AI assistants have too much power or use unsafe add-ons",
		"AI add-ons (MCP servers) that can run commands, read your whole home folder, or load unpinned code from the internet can be abused if the assistant is tricked.",
		"Remove add-ons you do not need, limit file access to specific project folders, and pin add-ons to a fixed version.",
		hasPrefix("mcp.shell", "mcp.filesystem", "mcp.container", "mcp.http", "mcp.unpinned", "mcp.world")},
	{"agents", "AI coding agents can act without anyone approving",
		"Agents set to skip their permission prompts, allowed to run any command, or running unattended on a schedule can read secrets, change code or send data out, and a hidden instruction can steer them to do it.",
		"Turn the agents' approval prompts back on, allow only specific commands, and stop scheduled agents that have no named owner.",
		hasPrefix("agent.", "git.")},
	{"cloudkeys", "Long-lived cloud keys are stored on this computer",
		"Cloud access keys and service-account key files never expire. Any program or AI agent that reads them can use your cloud account from anywhere until someone deletes the key.",
		"Delete the listed keys in the cloud console, remove the files, and switch to short-lived sign-in (AWS SSO, gcloud login).",
		hasPrefix("cred.")},
	{"browser", "AI browser extensions can read every page you visit",
		"AI extensions with access to all websites can see email, banking and customer data on screen and send it to a third party.",
		"Remove AI extensions the company has not approved and restrict the rest to specific sites.",
		hasPrefix("browser-ext.")},
	{"docker", "AI containers use floating \"latest\"-style versions",
		"Images tagged :latest or :main change whenever they are pulled, so you cannot tell which version (or which known vulnerabilities) you are running.",
		"Pin each AI container image to a specific version number and update it on purpose.",
		hasPrefix("docker.")},
	{"models", "AI model files and settings are not locked down, or a model file looks tampered with",
		"Open permissions on model folders let any user on the computer swap in a tampered model.",
		"Tighten permissions on the model folder and remove models from sources you do not trust.",
		hasPrefix("hygiene.", "gguf.")},
}

// Themes ranks risk themes (Low and above) by worst severity, then number of findings.
func Themes(r *model.Report) []Theme {
	byID := map[string]*Theme{}
	places := map[string]map[string]bool{}
	for _, f := range r.Findings {
		if f.Severity < model.Low {
			continue
		}
		for _, d := range themeDefs {
			if !d.match(f.Rule) {
				continue
			}
			t := byID[d.id]
			if t == nil {
				t = &Theme{ID: d.id, Title: d.title, Why: d.why, Action: d.action}
				byID[d.id] = t
				places[d.id] = map[string]bool{}
			}
			t.Count++
			if f.Severity > t.Severity {
				t.Severity = f.Severity
			}
			places[d.id][f.Path] = true
			break
		}
	}
	var out []Theme
	for id, t := range byID {
		t.Places = len(places[id])
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Exec is the plain-English summary shown at the top of the report.
type Exec struct {
	Verdict   string
	VerdictCl string // css class: good | fair | warn | bad
	Overview  string
	Top       []Theme
	Actions   []string
	NoIssues  bool
	Closing   string
}

// Summarize builds the small-business-owner summary. It uses only counts and
// fixed text, never evidence, so it cannot carry secret material.
func Summarize(r *model.Report) Exec {
	e := Exec{}
	switch {
	case r.Score >= 90:
		e.Verdict, e.VerdictCl = "Good: no significant AI-related risks were found.", "good"
	case r.Score >= 75:
		e.Verdict, e.VerdictCl = "Fair: a few things should be tightened up.", "fair"
	case r.Score >= 60:
		e.Verdict, e.VerdictCl = "Needs attention: several AI-related risks should be fixed soon.", "warn"
	case r.Score >= 40:
		e.Verdict, e.VerdictCl = "At risk: important AI-related problems need fixing.", "bad"
	default:
		e.Verdict, e.VerdictCl = "High risk: serious AI-related problems need fixing now.", "bad"
	}
	c, h, m, l := r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"]
	n := c + h + m + l
	inv := r.Inventory
	e.Overview = fmt.Sprintf("We checked this computer for AI tools, AI services that are open to the network, AI passwords (API keys) left in plain text, and risky AI-assistant settings. It scored %d out of 100 (grade %s). We found %d AI tool(s) installed and %d AI add-on(s) (MCP servers) configured.",
		r.Score, r.Grade, len(inv.Apps), len(inv.MCPServers))
	if n == 0 {
		e.NoIssues = true
		e.Closing = "Nothing urgent turned up. Keep AI tools up to date and re-run this audit after installing new AI tools or changing settings. A clean result is not a guarantee: this audit looks only at the items listed under \"What this audit covers\" at the end."
		return e
	}
	e.Overview += fmt.Sprintf(" %d issue(s) need action: %d critical, %d high, %d medium, %d low.", n, c, h, m, l)
	th := Themes(r)
	if len(th) > 3 {
		th = th[:3]
	}
	e.Top = th
	for _, t := range th {
		e.Actions = append(e.Actions, t.Action)
	}
	e.Closing = "Every issue is listed below with where it is, why it matters, and the exact fix. Work through them from top to bottom; the first few usually remove most of the risk."
	return e
}
