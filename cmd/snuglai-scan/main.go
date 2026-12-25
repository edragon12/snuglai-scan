// snuglai-scan: one-shot, read-only, local-only AI security scan for an endpoint.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
	"snuglai-scan/internal/scan"
)

var version = scan.Version // overridden with -ldflags "-X main.version=..."

func main() { os.Exit(run()) }

func run() int {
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
	showVer := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `snuglai-scan %s - Snuglai AI Risk Audit scanner (one-shot, read-only, local-only, no telemetry)

Usage: snuglai-scan [flags]

Flags:
`, version)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExit codes: 0 ok, 1 error, 2 findings at/above --fail-on.\n"+
			"\nSource (free and open source): https://github.com/edragon12/snuglai-scan\n"+
			"Done-for-you AI Risk Audit for teams and businesses: https://snuglai.com/ai-risk-audit.html\n")
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if *showVer {
		fmt.Printf("snuglai-scan %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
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
	if err := os.MkdirAll(*out, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "snuglai-scan: cannot create output directory: %v\n", err)
		return 1
	}
	stamp := time.Now().Format("20060102-150405")
	base := filepath.Join(*out, "snuglai-ai-risk-"+safeName(rep.Host.Hostname)+"-"+stamp)
	jsonPath, htmlPath := base+".json", ""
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
	if !*quiet {
		fi, _ := os.Stdout.Stat()
		tty := fi != nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && !*noColor
		report.Text(os.Stdout, rep, tty, htmlPath, jsonPath)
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

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safeName(s string) string {
	s = unsafeName.ReplaceAllString(s, "_")
	if s == "" {
		return "host"
	}
	return s
}
