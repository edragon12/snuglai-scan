// snuglai-scan: one-shot, read-only, local-only AI security scan for an endpoint.
// Subcommands schedule and check-update are opt-in; a default scan stays offline.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"snuglai-scan/internal/explain"
	"snuglai-scan/internal/model"
	"snuglai-scan/internal/notify"
	"snuglai-scan/internal/report"
	"snuglai-scan/internal/scan"
	"snuglai-scan/internal/schedule"
	"snuglai-scan/internal/updatecheck"
)

var version = scan.Version // overridden with -ldflags "-X main.version=..."

func main() { os.Exit(run()) }

func run() int {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "schedule":
			return runSchedule(os.Args[2:])
		case "check-update":
			return runCheckUpdate(os.Args[2:])
		}
	}
	return runScan(os.Args[1:], scanRunOpts{})
}

type scanRunOpts struct {
	forceBaseline string
	loadNotifyEnv bool
	checkUpdate   bool
	updateURL     string // optional override for tests
	afterJSON     func(jsonPath string)
}

type notifyCLI struct {
	slackSet, webhookSet bool
	slackURL, webhookURL string
	email                bool
	emailTo              string
	onChange             bool
}

type pdfCLI struct {
	set, beside, slackPDF bool
	path                  string
}

func runScan(args []string, extra scanRunOpts) int {
	args, ncli := extractNotifyArgs(args)
	args, pcli := extractPDFArgs(args)
	fs := flag.NewFlagSet("snuglai-scan", flag.ContinueOnError)
	out := fs.String("out", "snuglai-report", "directory to write the HTML and JSON reports to (created if missing)")
	jsonOnly := fs.Bool("json-only", false, "write only the JSON report (no HTML)")
	noProbe := fs.Bool("no-probe", false, "do not send any request to 127.0.0.1 (no version probing of local AI services)")
	home := fs.String("home", "", "home directory to scan (default: current user's home)")
	execVer := fs.Bool("exec-versions", false, "allow running `ollama --version` to read the installed version")
	depth := fs.Int("max-depth", 6, "maximum directory depth for the home-directory walk")
	failOn := fs.String("fail-on", "", "exit with status 2 if any finding is at or above this severity (info|low|medium|high|critical)")
	quiet := fs.Bool("quiet", false, "do not print the terminal summary")
	noColor := fs.Bool("no-color", false, "disable colored output")
	sysroot := fs.String("sysroot", "/", "advanced/testing: prefix for system paths such as /Applications, /usr/bin, /proc")
	client := fs.String("client", "", "client/company name shown on the report cover")
	preparedBy := fs.String("prepared-by", "", "who prepared the audit (name and/or email), shown on the report cover")
	contact := fs.String("contact", "", "contact line shown in the report footer (default: derived from --prepared-by, else snuglai.com)")
	noDocker := fs.Bool("no-docker", false, "do not run `docker ps` (compose files are still read)")
	debugProbe := fs.Bool("debug-probe", false, "print every localhost probe request and result to stderr (troubleshooting)")
	showMACs := fs.Bool("show-macs", false, "show full MAC addresses of neighbors in the network map (default: vendor prefix only, rest masked)")
	showIPv6 := fs.Bool("show-ipv6", false, "show full IPv6 addresses in the HTML report, network map and JSON network section (default: hidden everywhere, shown as an 'IPv6 enabled' tag / a count in network.ipv6_hidden)")
	inclProt := fs.Bool("include-protected-folders", false, "macOS: also scan Desktop, Documents and Downloads (default: skipped, because macOS can block waiting for a permission prompt; run from Terminal and allow the prompt)")
	companyDomain := fs.String("company-domain", "", "company email domain (e.g. acme.com); when set, a default git identity (user.email) outside it is reported")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall time limit for the scan; when it is reached a partial report is written (0 = no limit)")
	baseline := fs.String("baseline", "", "previous snuglai-scan JSON report to compare with: adds a baseline_diff section (new, fixed, still open findings and score change) to the reports")
	explainOn := fs.Bool("explain", false, "opt-in: rewrite critical and high findings in plain English using a model already installed in local Ollama (loopback only; never pulls a model)")
	explainModel := fs.String("explain-model", "", "Ollama model name for --explain (default: a sensible installed model)")
	explainHost := fs.String("explain-host", "", "Ollama host for --explain (loopback only; default: OLLAMA_HOST or 127.0.0.1:11434)")
	showVer := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `snuglai-scan %s - Snuglai AI Risk Audit scanner (one-shot, read-only, local-only, no telemetry)

A default scan is 100%% offline: it makes no outbound network calls except optional GET requests to 127.0.0.1.

Usage: snuglai-scan [flags]
       snuglai-scan schedule install|status|remove|run [flags]
       snuglai-scan check-update

Commands:
  schedule       install, inspect, or remove a native OS scheduled scan (launchd, systemd/cron, Task Scheduler)
  check-update   check GitHub Releases for a newer version (opt-in; never runs during a scan)

Flags:
`, version)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Opt-in notifications (a default scan never uses the network for these):
  --notify-slack [url]     post a summary to Slack (or SNUGLAI_SLACK_WEBHOOK)
  --notify-webhook [url]   post a JSON summary (or SNUGLAI_WEBHOOK_URL)
  --notify-email           send a summary email; requires --email-to and SMTP env vars
  --email-to ADDRESS       recipient for --notify-email
  --notify-on-change       with --baseline, skip notification when there are 0 new findings and the score did not decrease
  --pdf [path]             write a PDF report (same findings as the HTML report; secrets stay redacted)
  --slack-pdf              upload the PDF to Slack with SNUGLAI_SLACK_BOT_TOKEN and SNUGLAI_SLACK_CHANNEL

Exit codes: 0 ok, 1 error, 2 findings at/above --fail-on.

Source (free and open source): https://github.com/edragon12/snuglai-scan
Done-for-you AI Risk Audit for teams and businesses: https://snuglai.com/ai-risk-audit.html
`)
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if *showVer {
		fmt.Printf("snuglai-scan %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	}
	if extra.forceBaseline != "" && *baseline == "" {
		*baseline = extra.forceBaseline
	}
	if extra.loadNotifyEnv {
		if h, err := os.UserHomeDir(); err == nil {
			_ = schedule.LoadNotifyEnv(h)
		}
	}
	nopt, err := notify.Resolve(ncli.slackSet, ncli.webhookSet, ncli.email, ncli.slackURL, ncli.webhookURL, ncli.emailTo, os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: %v\n", err)
		return 1
	}
	nopt.OnChange = ncli.onChange
	pdfOpt, err := notify.ResolveSlackPDF(pcli.slackPDF, os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: %v\n", err)
		return 1
	}

	var baselineRep *model.Report
	if *baseline != "" {
		b, err := report.LoadBaseline(*baseline)
		if err != nil {
			fmt.Fprintf(os.Stderr, "snuglai-scan: --baseline: %v\n", err)
			return 1
		}
		baselineRep = b
	}
	var threshold model.Severity = -1
	if *failOn != "" {
		s, ok := model.ParseSeverity(*failOn)
		if !ok {
			fmt.Fprintf(os.Stderr, "snuglai-scan: invalid --fail-on %q\n", *failOn)
			return 1
		}
		threshold = s
	}
	if *timeout < 0 {
		fmt.Fprintln(os.Stderr, "snuglai-scan: --timeout must not be negative")
		return 1
	}
	if *home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, "snuglai-scan: cannot determine home directory; pass --home")
			return 1
		}
		*home = h
	}
	if st, err := os.Stat(*home); err != nil || !st.IsDir() {
		fmt.Fprintf(os.Stderr, "snuglai-scan: --home %q is not a readable directory\n", *home)
		return 1
	}
	abs, err := filepath.Abs(*home)
	if err == nil {
		*home = abs
	}

	var dbg func(string)
	if *debugProbe {
		dbg = func(l string) { fmt.Fprintln(os.Stderr, "probe:", l) }
	}
	rep := scan.Run(scan.Config{
		NoDocker: *noDocker, DebugProbe: dbg, ShowMACs: *showMACs, ShowIPv6: *showIPv6,
		IncludeProtected: *inclProt, Timeout: *timeout, CompanyDomain: *companyDomain,
		Home: *home, SysRoot: *sysroot, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Probe: !*noProbe, Client: *client, PreparedBy: *preparedBy, Contact: *contact, ExecVersions: *execVer, MaxDepth: *depth, Version: version,
	})

	if baselineRep != nil {
		rep.BaselineDiff = report.Compare(rep, baselineRep, *baseline)
	}
	if *explainOn {
		er := explain.Apply(rep, explain.Options{Host: *explainHost, Model: *explainModel})
		if er.Note != "" {
			fmt.Fprintln(os.Stderr, er.Note)
		}
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: cannot create output directory: %v\n", err)
		return 1
	}
	stamp := time.Now().Format("20060102-150405")
	base := filepath.Join(*out, "snuglai-ai-risk-"+safeName(rep.Host.Hostname)+"-"+stamp)
	jsonPath, htmlPath, pdfPath := base+".json", "", ""
	jb, err := report.JSON(rep)
	if err == nil {
		err = os.WriteFile(jsonPath, jb, 0o600)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: writing JSON report: %v\n", err)
		return 1
	}
	if !*jsonOnly {
		htmlPath = base + ".html"
		hb, err := report.HTML(rep)
		if err == nil {
			err = os.WriteFile(htmlPath, hb, 0o600)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "snuglai-scan: writing HTML report: %v\n", err)
			return 1
		}
	}
	if pcli.set || pcli.slackPDF {
		pdfPath = pcli.path
		if pdfPath == "" || pcli.beside {
			pdfPath = base + ".pdf"
		}
		pb, err := report.PDF(rep)
		if err == nil {
			if dir := filepath.Dir(pdfPath); dir != "" && dir != "." {
				err = os.MkdirAll(dir, 0o700)
			}
		}
		if err == nil {
			err = os.WriteFile(pdfPath, pb, 0o600)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "snuglai-scan: writing PDF report: %v\n", err)
			return 1
		}
	}
	if extra.afterJSON != nil {
		extra.afterJSON(jsonPath)
	}
	if !*quiet {
		fi, _ := os.Stdout.Stat()
		tty := fi != nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && !*noColor
		report.TextPDF(os.Stdout, rep, tty, htmlPath, jsonPath, pdfPath)
	}
	if extra.checkUpdate {
		notice := scheduledUpdateNotice(version, extra.updateURL)
		if notice != "" {
			fmt.Println(notice)
			nopt.UpdateNotice = notice
		}
	}
	if nopt.Enabled() {
		if err := notify.Send(rep, nopt, htmlPath); err != nil {
			if notify.Skipped(err) {
				if !*quiet {
					fmt.Fprintln(os.Stderr, "snuglai-scan: "+err.Error())
				}
			} else {
				fmt.Fprintf(os.Stderr, "snuglai-scan: notification: %v\n", err)
				return 1
			}
		}
	}
	if pdfOpt.Enabled {
		if err := notify.SendSlackPDF(rep, pdfOpt, pdfPath, nopt.UpdateNotice, ncli.onChange); err != nil {
			if notify.Skipped(err) {
				if !*quiet {
					fmt.Fprintln(os.Stderr, "snuglai-scan: PDF upload skipped: no new findings and score did not decrease")
				}
			} else {
				fmt.Fprintf(os.Stderr, "snuglai-scan: %v\n", err)
				return 1
			}
		}
	}
	if threshold >= 0 {
		for _, f := range rep.Findings {
			if f.Severity >= threshold {
				return 2
			}
		}
	}
	return 0
}

func runSchedule(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintf(os.Stderr, `snuglai-scan schedule - native user-level scheduled scans

Usage:
  snuglai-scan schedule install --every daily|weekly [--at HH:MM] --out DIR [notify flags] [--check-update]
  snuglai-scan schedule status
  snuglai-scan schedule remove
  snuglai-scan schedule run --out DIR [notify flags] [--check-update]

install uses the OS scheduler (macOS launchd, Linux systemd user timer or crontab, Windows Task Scheduler).
Scheduled runs pass --baseline pointing at the previous JSON report in --out.
--check-update is opt-in: a scheduled run then asks GitHub Releases whether a newer version exists.
A failed update check never fails the scan. --notify-on-change still keys off findings and score only.
remove unloads the job and leaves past reports in place.
`)
		if len(args) == 0 {
			return 1
		}
		return 0
	}
	switch args[0] {
	case "install":
		return scheduleInstall(args[1:])
	case "status":
		return scheduleStatus()
	case "remove":
		return scheduleRemove()
	case "run":
		return scheduleRun(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "snuglai-scan schedule: unknown action %q\n", args[0])
		return 1
	}
}

func scheduleInstall(args []string) int {
	args, ncli := extractNotifyArgs(args)
	args, pcli := extractPDFArgs(args)
	fs := flag.NewFlagSet("snuglai-scan schedule install", flag.ContinueOnError)
	every := fs.String("every", "daily", "daily or weekly")
	at := fs.String("at", "09:00", "local time HH:MM (24-hour)")
	out := fs.String("out", "", "directory for scheduled reports (required)")
	emailTo := fs.String("email-to", ncli.emailTo, "recipient when --notify-email is set")
	checkUpdate := fs.Bool("check-update", false, "opt-in: scheduled runs check GitHub Releases for a newer version (default off; scans stay offline)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if ncli.emailTo == "" {
		ncli.emailTo = *emailTo
	}
	host, err := schedule.DefaultHost()
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: %v\n", err)
		return 1
	}
	absOut, err := filepath.Abs(*out)
	if err != nil {
		absOut = *out
	}
	spec := schedule.Spec{
		Every: *every, At: *at, Out: absOut, Exe: host.Exe,
		NotifySlack: ncli.slackSet, NotifyWebhook: ncli.webhookSet,
		NotifyEmail: ncli.email, EmailTo: ncli.emailTo, NotifyOnChange: ncli.onChange,
		CheckUpdate: *checkUpdate, WritePDF: pcli.set, SlackPDF: pcli.slackPDF,
	}
	if ncli.slackSet && ncli.slackURL != "" {
		_ = os.Setenv("SNUGLAI_SLACK_WEBHOOK", ncli.slackURL)
	}
	if ncli.webhookSet && ncli.webhookURL != "" {
		_ = os.Setenv("SNUGLAI_WEBHOOK_URL", ncli.webhookURL)
	}
	if err := schedule.Install(host, spec); err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: schedule install: %v\n", err)
		return 1
	}
	fmt.Printf("Scheduled %s scan at %s; reports -> %s\n", spec.Every, spec.At, absOut)
	return 0
}

func scheduleStatus() int {
	host, err := schedule.DefaultHost()
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: %v\n", err)
		return 1
	}
	st := schedule.Query(host)
	if !st.Installed {
		fmt.Println("No snuglai-scan schedule is installed.")
		return 0
	}
	fmt.Printf("Schedule installed (%s)\n", st.Backend)
	if st.Every != "" {
		fmt.Printf("Cadence: %s at %s\n", st.Every, st.At)
	}
	if st.Command != "" {
		fmt.Printf("Command: %s\n", st.Command)
	}
	if st.Out != "" {
		fmt.Printf("Output: %s\n", st.Out)
	}
	if st.Detail != "" {
		fmt.Printf("Detail: %s\n", st.Detail)
	}
	return 0
}

func scheduleRemove() int {
	host, err := schedule.DefaultHost()
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: %v\n", err)
		return 1
	}
	if err := schedule.Remove(host); err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: schedule remove: %v\n", err)
		return 1
	}
	fmt.Println("Removed the snuglai-scan schedule. Past reports were left in place.")
	return 0
}

func scheduleRun(args []string) int {
	args, ncli := extractNotifyArgs(args)
	args, pcli := extractPDFArgs(args)
	out := ""
	checkUpdate := false
	var forwarded []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--out" || a == "-out":
			if i+1 < len(args) {
				out = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--out="):
			out = strings.TrimPrefix(a, "--out=")
		case a == "--check-update" || a == "-check-update":
			checkUpdate = true
		case a == "-h" || a == "--help":
			fmt.Fprintln(os.Stderr, "Usage: snuglai-scan schedule run --out DIR [scan flags] [notify flags] [--check-update]")
			return 0
		default:
			forwarded = append(forwarded, a)
		}
	}
	if strings.TrimSpace(out) == "" {
		fmt.Fprintln(os.Stderr, "snuglai-scan: schedule run requires --out")
		return 1
	}
	absOut, err := filepath.Abs(out)
	if err != nil {
		absOut = out
	}
	base := schedule.ResolveBaseline(absOut)
	scanArgs := []string{"--out", absOut}
	if base != "" {
		scanArgs = append(scanArgs, "--baseline", base)
	}
	scanArgs = append(scanArgs, forwarded...)
	scanArgs = append(scanArgs, rebuildNotifyArgs(ncli)...)
	scanArgs = append(scanArgs, rebuildPDFArgs(pcli)...)
	return runScan(scanArgs, scanRunOpts{
		forceBaseline: base,
		loadNotifyEnv: true,
		checkUpdate:   checkUpdate,
		updateURL:     os.Getenv("SNUGLAI_UPDATE_TEST_URL"),
		afterJSON: func(jsonPath string) {
			if err := schedule.PromoteBaseline(absOut, jsonPath); err != nil {
				fmt.Fprintf(os.Stderr, "snuglai-scan: updating baseline copy: %v\n", err)
			}
		},
	})
}

// scheduledUpdateNotice runs the existing release check and never fails the scan.
func scheduledUpdateNotice(current, url string) string {
	res, err := updatecheck.Check(current, url, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: check-update skipped: %v\n", err)
		return ""
	}
	return updatecheck.Notice(res)
}

func runCheckUpdate(args []string) int {
	fs := flag.NewFlagSet("snuglai-scan check-update", flag.ContinueOnError)
	url := fs.String("url", updatecheck.DefaultURL, "release API URL (override for testing)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	res, err := updatecheck.Check(version, *url, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: check-update: %v\n", err)
		return 1
	}
	fmt.Print(updatecheck.Format(res))
	return 0
}

// extractNotifyArgs pulls optional-value notify flags out of args so
// --notify-slack and --notify-slack URL both work.
func extractNotifyArgs(args []string) ([]string, notifyCLI) {
	var n notifyCLI
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--notify-slack" || a == "-notify-slack":
			n.slackSet = true
			if i+1 < len(args) && looksLikeURL(args[i+1]) {
				n.slackURL = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--notify-slack="):
			n.slackSet = true
			n.slackURL = strings.TrimPrefix(a, "--notify-slack=")
		case a == "--notify-webhook" || a == "-notify-webhook":
			n.webhookSet = true
			if i+1 < len(args) && looksLikeURL(args[i+1]) {
				n.webhookURL = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--notify-webhook="):
			n.webhookSet = true
			n.webhookURL = strings.TrimPrefix(a, "--notify-webhook=")
		case a == "--notify-email" || a == "-notify-email":
			n.email = true
		case a == "--notify-on-change" || a == "-notify-on-change":
			n.onChange = true
		case a == "--email-to" || a == "-email-to":
			if i+1 < len(args) {
				n.emailTo = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--email-to="):
			n.emailTo = strings.TrimPrefix(a, "--email-to=")
		default:
			rest = append(rest, a)
		}
	}
	return rest, n
}

// extractPDFArgs pulls --pdf (optional path) and --slack-pdf out of args so
// --pdf, --pdf PATH, and --pdf=PATH all work, including on schedule run.
func extractPDFArgs(args []string) ([]string, pdfCLI) {
	var p pdfCLI
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--pdf" || a == "-pdf":
			p.set = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				p.path = args[i+1]
				i++
			} else {
				p.beside = true
			}
		case strings.HasPrefix(a, "--pdf="):
			p.set = true
			p.path = strings.TrimPrefix(a, "--pdf=")
			if strings.TrimSpace(p.path) == "" {
				p.beside = true
			}
		case a == "--slack-pdf" || a == "-slack-pdf":
			p.slackPDF = true
		default:
			rest = append(rest, a)
		}
	}
	return rest, p
}

func rebuildPDFArgs(p pdfCLI) []string {
	var args []string
	if p.set {
		args = append(args, "--pdf")
		if p.path != "" && !p.beside {
			args = append(args, p.path)
		}
	}
	if p.slackPDF {
		args = append(args, "--slack-pdf")
	}
	return args
}

func rebuildNotifyArgs(n notifyCLI) []string {
	var args []string
	if n.slackSet {
		args = append(args, "--notify-slack")
		if n.slackURL != "" {
			args = append(args, n.slackURL)
		}
	}
	if n.webhookSet {
		args = append(args, "--notify-webhook")
		if n.webhookURL != "" {
			args = append(args, n.webhookURL)
		}
	}
	if n.email {
		args = append(args, "--notify-email")
	}
	if n.emailTo != "" {
		args = append(args, "--email-to", n.emailTo)
	}
	if n.onChange {
		args = append(args, "--notify-on-change")
	}
	return args
}

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safeName(s string) string {
	s = unsafeName.ReplaceAllString(s, "_")
	if s == "" {
		return "host"
	}
	return s
}
