package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
)

// v0.2.4: AI coding agents with their safety approvals switched off, agents that run on a
// schedule or at login (and are easy to forget), and git identities that are not the company's.

// agentCLIs are well-known autonomous coding-agent commands (matched on the command's base name).
var agentCLIs = map[string]string{
	"claude": "Claude Code", "codex": "Codex CLI", "gemini": "Gemini CLI", "aider": "Aider",
	"cursor-agent": "Cursor CLI agent", "opencode": "opencode", "goose": "Goose",
}

// bypassFlags switch off an agent's per-action approvals entirely.
var bypassFlags = []struct{ cli, flag string }{
	{"claude", "--dangerously-skip-permissions"},
	{"codex", "--dangerously-bypass-approvals-and-sandbox"},
	{"gemini", "--yolo"},
	{"aider", "--yes-always"},
	{"cursor-agent", "--force"},
}

var cmdToken = regexp.MustCompile(`[^\s"'=;|&()<>]+`)

// agentsIn returns the agent CLIs invoked on a command line (by base name) and the bypass flags used.
func agentsIn(line string) (clis []string, bypass []string) {
	seen := map[string]bool{}
	for _, tok := range cmdToken.FindAllString(line, -1) {
		b := filepath.Base(tok)
		if _, ok := agentCLIs[b]; ok && !seen[b] {
			seen[b] = true
			clis = append(clis, b)
		}
	}
	for _, bf := range bypassFlags {
		if seen[bf.cli] && regexp.MustCompile(`(^|\s)`+regexp.QuoteMeta(bf.flag)+`(\s|$|["'])`).MatchString(line) {
			bypass = append(bypass, bf.cli+" "+bf.flag)
		}
	}
	return
}

func (s *Scanner) checkAgents() {
	s.checkClaudeSettings()
	s.checkManagedSettings()
	s.checkCodexConfig()
	s.checkShellAliases()
	s.checkScheduledAgents()
	s.checkGitIdentity()
	s.checkAgentAutoApprove() // v0.2.9
}

// ---- Claude Code permission settings ----------------------------------------------------------

type claudeSettings struct {
	Permissions struct {
		DefaultMode string   `json:"defaultMode"`
		Allow       []string `json:"allow"`
	} `json:"permissions"`
}

// unrestrictedShell reports whether an allow rule lets the agent run any shell command unprompted.
func unrestrictedShell(rule string) bool {
	r := strings.ReplaceAll(strings.TrimSpace(rule), " ", "")
	switch r {
	case "Bash", "Bash(*)", "Bash(*:*)", "Bash(:*)", "Bash(**)":
		return true
	}
	return false
}

func (s *Scanner) checkClaudeSettings() {
	files := []string{s.home(".claude/settings.json"), s.home(".claude/settings.local.json")}
	files = append(files, s.walk.agentSettings...)
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		st, err := os.Lstat(f)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
			continue
		}
		b, err := s.readFileGuarded(f)
		if !s.readable(err) {
			continue
		}
		var cs claudeSettings
		if json.Unmarshal(b, &cs) != nil {
			continue
		}
		disp := s.display(f)
		scope := "user-wide (every Claude Code session)"
		if !strings.HasPrefix(f, s.home(".claude")+string(filepath.Separator)) {
			scope = "project-level (applies to anyone who opens this folder in Claude Code)"
		}
		if strings.EqualFold(cs.Permissions.DefaultMode, "bypassPermissions") {
			s.add(model.Finding{
				Rule: "agent.permission-bypass", Check: "agents", Severity: model.High,
				Title: "Claude Code runs with every permission prompt bypassed",
				Path:  disp, Lines: nonZero(s.lineOf(string(b), "bypassPermissions")),
				Evidence: []string{`permissions.defaultMode = "bypassPermissions"`, "scope: " + scope},
				Impact:   "The agent edits files, runs shell commands and calls tools without asking. A prompt injection in any file, web page or tool output it reads can make it read secrets, push code or delete data, and nobody gets a chance to stop it.",
				Fix:      "Remove defaultMode \"bypassPermissions\" (use \"default\" or \"acceptEdits\"), allow only specific commands, and deny access to secrets folders.",
				Key:      "agent-bypass|" + disp,
			})
		}
		var broad []string
		for _, a := range cs.Permissions.Allow {
			if unrestrictedShell(a) {
				broad = append(broad, a)
			}
		}
		if len(broad) > 0 {
			s.add(model.Finding{
				Rule: "agent.broad-allow", Check: "agents", Severity: model.Medium,
				Title: "Claude Code may run any shell command without asking",
				Path:  disp, Lines: nonZero(s.lineOf(string(b), `"`+broad[0]+`"`)),
				Evidence: []string{"permissions.allow contains " + strings.Join(broad, ", "), "scope: " + scope},
				Impact:   "An unrestricted shell allow rule lets the agent run any command (curl, rm, git push, reading ~/.ssh or ~/.aws) without a prompt. This is the over-permissioned account problem, applied to an AI agent.",
				Fix:      "Replace the blanket Bash rule with specific commands (for example \"Bash(npm test:*)\", \"Bash(git status)\") and add deny rules for secrets.",
				Key:      "agent-broad|" + disp,
			})
		}
	}
}

// ---- Codex CLI ----------------------------------------------------------------------------------------

var (
	codexApprovalRe = regexp.MustCompile(`(?m)^\s*approval_policy\s*=\s*["']never["']`)
	codexSandboxRe  = regexp.MustCompile(`(?m)^\s*sandbox_mode\s*=\s*["']danger-full-access["']`)
)

func (s *Scanner) checkCodexConfig() {
	f := s.home(".codex/config.toml")
	st, err := os.Lstat(f)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return
	}
	b, err := s.readFileGuarded(f)
	if !s.readable(err) {
		return
	}
	txt := stripTomlComments(string(b))
	never, full := codexApprovalRe.FindString(txt), codexSandboxRe.FindString(txt)
	if never == "" && full == "" {
		return
	}
	var ev []string
	var lines []int
	if never != "" {
		ev = append(ev, `approval_policy = "never" (Codex never asks before acting)`)
		lines = append(lines, s.lineOf(string(b), strings.TrimSpace(never)))
	}
	if full != "" {
		ev = append(ev, `sandbox_mode = "danger-full-access" (no filesystem or network sandbox)`)
		lines = append(lines, s.lineOf(string(b), strings.TrimSpace(full)))
	}
	sev, title := model.Medium, "Codex CLI safety setting weakened"
	if never != "" && full != "" {
		sev, title = model.High, "Codex CLI runs without approvals and without a sandbox"
	}
	s.add(model.Finding{
		Rule: "agent.permission-bypass", Check: "agents", Severity: sev, Title: title,
		Path: s.display(f), Lines: nonZeros(lines...), Evidence: ev,
		Impact: "With approvals off and the sandbox disabled, the agent can run any command, read any file you can read (keys, SSH, cloud credentials) and reach the network, and a prompt injection can steer it to do so.",
		Fix:    "Set approval_policy = \"on-request\" and sandbox_mode = \"workspace-write\" (the defaults), and use a separate, throwaway environment for fully autonomous runs.",
		Key:    "agent-bypass|" + s.display(f),
	})
}

func stripTomlComments(t string) string {
	var out []string
	for _, ln := range strings.Split(t, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "#") {
			out = append(out, "")
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// ---- shell aliases / functions that disable approvals -------------------------------------------------

func (s *Scanner) checkShellAliases() {
	for _, f := range []string{s.home(".zshrc"), s.home(".zshenv"), s.home(".zprofile"), s.home(".bashrc"), s.home(".bash_profile"), s.home(".bash_aliases"), s.home(".profile"), s.home(".config/fish/config.fish")} {
		b, err := s.readFileGuarded(f)
		if err != nil {
			continue
		}
		for i, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "#") {
				continue
			}
			_, bypass := agentsIn(ln)
			if len(bypass) == 0 {
				continue
			}
			disp := s.display(f)
			s.add(model.Finding{
				Rule: "agent.permission-bypass", Check: "agents", Severity: model.High,
				Title: "Shell alias or function starts an AI agent with approvals disabled (" + strings.Join(bypass, ", ") + ")",
				Path:  disp, Lines: []int{i + 1},
				Evidence: []string{"line: " + truncate(redact.Scrub(strings.TrimSpace(ln)), 160)},
				Impact:   "Every session started this way skips the agent's permission prompts, so it can run commands, read secrets and change files without anyone approving, including when a prompt injection steers it.",
				Fix:      "Remove the bypass flag from the alias/function; keep fully autonomous runs for disposable containers or VMs without your credentials.",
				Key:      fmt.Sprintf("agent-alias|%s|%d", disp, i+1),
			})
		}
	}
}

// ---- scheduled / login agents ----------------------------------------------------------------------------

type jobSrc struct {
	where, schedule, command string
	line                     int
}

var (
	plistStrings  = regexp.MustCompile(`<string>([^<]*)</string>`)
	plistArgsBlk  = regexp.MustCompile(`(?s)<key>ProgramArguments</key>\s*<array>(.*?)</array>`)
	plistProgram  = regexp.MustCompile(`(?s)<key>Program</key>\s*<string>([^<]*)</string>`)
	plistSchedule = regexp.MustCompile(`<key>(StartInterval|StartCalendarInterval|RunAtLoad|KeepAlive|WatchPaths)</key>`)
	cronLine      = regexp.MustCompile(`^\s*((?:@\w+)|(?:\S+\s+\S+\s+\S+\s+\S+\s+\S+))\s+(.+)$`)
)

func (s *Scanner) scheduledJobs() []jobSrc {
	var jobs []jobSrc
	// macOS launch agents (per user)
	if m, err := filepath.Glob(s.home("Library/LaunchAgents/*.plist")); err == nil {
		for _, f := range m {
			b, err := s.readFileGuarded(f)
			if err != nil || len(b) > 1<<20 {
				continue
			}
			t := string(b)
			var parts []string
			if a := plistArgsBlk.FindStringSubmatch(t); a != nil {
				for _, x := range plistStrings.FindAllStringSubmatch(a[1], -1) {
					parts = append(parts, x[1])
				}
			} else if p := plistProgram.FindStringSubmatch(t); p != nil {
				parts = []string{p[1]}
			}
			var sched []string
			for _, x := range plistSchedule.FindAllStringSubmatch(t, -1) {
				sched = append(sched, x[1])
			}
			jobs = append(jobs, jobSrc{where: s.display(f), schedule: "launchd: " + strings.Join(dedupe(sched), ", "), command: strings.Join(parts, " ")})
		}
	}
	// systemd user units
	for _, pat := range []string{s.home(".config/systemd/user/*.service"), s.home(".config/systemd/user/*/*.service")} {
		m, _ := filepath.Glob(pat)
		for _, f := range m {
			b, err := s.readFileGuarded(f)
			if err != nil || len(b) > 1<<20 {
				continue
			}
			unit := strings.TrimSuffix(filepath.Base(f), ".service")
			sched := "systemd user service"
			if exists(filepath.Join(filepath.Dir(f), unit+".timer")) {
				sched = "systemd user timer (" + unit + ".timer)"
			}
			for i, ln := range strings.Split(string(b), "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "ExecStart=") {
					jobs = append(jobs, jobSrc{where: s.display(f), schedule: sched, command: strings.TrimPrefix(ln, "ExecStart="), line: i + 1})
				}
			}
		}
	}
	// the user's crontab
	if out, err := s.crontab(); err == nil {
		for i, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "#") {
				continue
			}
			if m := cronLine.FindStringSubmatch(ln); m != nil {
				jobs = append(jobs, jobSrc{where: "user crontab (crontab -l)", schedule: "cron: " + m[1], command: m[2], line: i + 1})
			}
		}
	}
	return jobs
}

// crontab returns `crontab -l` output (read-only). In fixture mode the canned output is read instead.
func (s *Scanner) crontab() (string, error) {
	if s.cfg.Crontab != nil {
		return s.cfg.Crontab()
	}
	if s.cfg.SysRoot != "/" {
		b, err := os.ReadFile(filepath.Join(s.cfg.SysRoot, "fixture-cmds", "crontab_l.txt"))
		return string(b), err
	}
	if s.cfg.OS == "windows" {
		return "", fmt.Errorf("no crontab on windows")
	}
	bin, ok := lookTool("crontab")
	if !ok {
		return "", fmt.Errorf("crontab not found")
	}
	return runCmd(bin, "-l")
}

func (s *Scanner) checkScheduledAgents() {
	jobs := s.scheduledJobs()
	sort.SliceStable(jobs, func(i, j int) bool { return jobs[i].where < jobs[j].where })
	for _, j := range jobs {
		clis, bypass := agentsIn(j.command)
		if len(clis) == 0 {
			continue
		}
		var names []string
		for _, c := range clis {
			names = append(names, agentCLIs[c])
		}
		sev := model.Low
		title := "AI agent runs unattended on a schedule or at login: " + strings.Join(names, ", ")
		ev := []string{"source: " + j.where, "trigger: " + j.schedule, "command: " + truncate(redact.Scrub(j.command), 160)}
		if len(bypass) > 0 {
			sev = model.High
			title += " (approvals disabled)"
			ev = append(ev, "approval bypass: "+strings.Join(bypass, ", "))
		}
		s.add(model.Finding{
			Rule: "agent.scheduled", Check: "agents", Severity: sev, Title: title,
			Path: j.where, Lines: nonZero(j.line), Evidence: ev,
			Impact: "Unattended agents keep running with your access long after anyone remembers them. They are a common blind spot: nobody watches their output, and in an incident it is hard to answer which agent it is, who owns it and what its token can reach.",
			Fix:    "Confirm the job is still needed and has a named owner; otherwise unload and delete it. Give the ones you keep a dedicated, least-privilege token and never an approvals-off flag.",
			Key:    fmt.Sprintf("agent-sched|%s|%d|%s", j.where, j.line, strings.Join(clis, ",")),
		})
	}
}

// ---- git identity (opt-in: --company-domain) ---------------------------------------------------------------

var gitEmailRe = regexp.MustCompile(`(?m)^\s*email\s*=\s*"?([^"\s]+)"?`)

func (s *Scanner) checkGitIdentity() {
	dom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s.cfg.CompanyDomain), "@"))
	if dom == "" {
		return
	}
	for _, f := range []string{s.home(".gitconfig"), s.home(".config/git/config")} {
		b, err := s.readFileGuarded(f)
		if err != nil {
			continue
		}
		sect := ""
		for i, ln := range strings.Split(string(b), "\n") {
			if m := iniSection.FindStringSubmatch(ln); m != nil {
				sect = strings.ToLower(m[1])
				continue
			}
			if sect != "user" {
				continue
			}
			m := gitEmailRe.FindStringSubmatch(ln)
			if m == nil {
				continue
			}
			email := strings.ToLower(m[1])
			at := strings.LastIndex(email, "@")
			if at < 0 {
				continue
			}
			d := email[at+1:]
			if d == dom || strings.HasSuffix(d, "."+dom) {
				continue
			}
			s.add(model.Finding{
				Rule: "git.personal-identity", Check: "agents", Severity: model.Low,
				Title: "Default git identity is not a company address (" + d + ")",
				Path:  s.display(f), Lines: []int{i + 1},
				Evidence: []string{"user.email domain: " + d + " (expected " + dom + ")"},
				Impact:   "Commits made on this computer, including those an AI agent makes for you, are attributed to a personal account. That is how company source code ends up pushed to personal repositories and outside company access controls.",
				Fix:      "Set the company identity for work repositories (git config --global user.email you@" + dom + ", or an includeIf block for your work folder) and use company-managed accounts for company remotes.",
				Key:      "git-id|" + s.display(f),
			})
		}
	}
}

func nonZeros(ns ...int) []int {
	var out []int
	for _, n := range ns {
		if n > 0 {
			out = append(out, n)
		}
	}
	return out
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
