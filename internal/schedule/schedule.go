// Package schedule installs, inspects, and removes native user-level scheduled
// scans. Template and command generation is pure so unit tests can cover
// macOS, Linux, and Windows without launchctl, systemctl, or schtasks.
package schedule

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Label          = "com.snuglai.scan"
	TaskName       = "SnuglaiScan"
	UnitName       = "snuglai-scan"
	CronBegin      = "# BEGIN snuglai-scan"
	CronEnd        = "# END snuglai-scan"
	BaselineName   = "snuglai-baseline.json"
	DefaultAt      = "09:00"
	DefaultEvery   = "daily"
	metaFileName   = "schedule.json"
	notifyEnvName  = "notify.env"
	reportJSONGlob = "snuglai-ai-risk-*.json"
)

// Spec is the user-facing schedule configuration.
type Spec struct {
	Every          string // daily | weekly
	At             string // HH:MM
	Out            string // report directory
	Exe            string // absolute path to this binary
	NotifySlack    bool
	NotifyWebhook  bool
	NotifyEmail    bool
	EmailTo        string
	NotifyOnChange bool
	CheckUpdate    bool // opt-in GitHub Releases check on scheduled runs
	WritePDF       bool // write a PDF next to the HTML and JSON reports
	SlackPDF       bool // upload that PDF with a bot token (not the incoming webhook)
	Hour           int
	Minute         int
}

// Meta is persisted so status can report cadence, command, and output path.
type Meta struct {
	Every       string `json:"every"`
	At          string `json:"at"`
	Out         string `json:"out"`
	Command     string `json:"command"`
	Backend     string `json:"backend"`
	Installed   string `json:"installed_at"`
	CheckUpdate bool   `json:"check_update,omitempty"`
}

var atRE = regexp.MustCompile(`^([01]?\d|2[0-3]):([0-5]\d)$`)

// ParseAt validates HH:MM and returns hour and minute.
func ParseAt(at string) (hour, minute int, err error) {
	if at == "" {
		at = DefaultAt
	}
	m := atRE.FindStringSubmatch(at)
	if m == nil {
		return 0, 0, fmt.Errorf("invalid --at %q (want HH:MM, 24-hour)", at)
	}
	hour, _ = strconv.Atoi(m[1])
	minute, _ = strconv.Atoi(m[2])
	return hour, minute, nil
}

// Normalize fills defaults and validates a Spec.
func Normalize(s Spec) (Spec, error) {
	if s.Every == "" {
		s.Every = DefaultEvery
	}
	s.Every = strings.ToLower(strings.TrimSpace(s.Every))
	if s.Every != "daily" && s.Every != "weekly" {
		return s, fmt.Errorf("invalid --every %q (want daily or weekly)", s.Every)
	}
	if s.At == "" {
		s.At = DefaultAt
	}
	h, m, err := ParseAt(s.At)
	if err != nil {
		return s, err
	}
	s.Hour, s.Minute = h, m
	s.At = fmt.Sprintf("%02d:%02d", h, m)
	if strings.TrimSpace(s.Out) == "" {
		return s, fmt.Errorf("--out is required for a scheduled scan")
	}
	if strings.TrimSpace(s.Exe) == "" {
		return s, fmt.Errorf("cannot determine the snuglai-scan executable path")
	}
	if s.NotifyEmail && strings.TrimSpace(s.EmailTo) == "" {
		return s, fmt.Errorf("--notify-email requires --email-to")
	}
	return s, nil
}

// Command is the argv the OS scheduler should invoke. Notification URLs and
// SMTP secrets are never placed on the command line.
func Command(s Spec) []string {
	args := []string{s.Exe, "schedule", "run", "--out", s.Out}
	if s.NotifySlack {
		args = append(args, "--notify-slack")
	}
	if s.NotifyWebhook {
		args = append(args, "--notify-webhook")
	}
	if s.NotifyEmail {
		args = append(args, "--notify-email", "--email-to", s.EmailTo)
	}
	if s.NotifyOnChange {
		args = append(args, "--notify-on-change")
	}
	if s.CheckUpdate {
		args = append(args, "--check-update")
	}
	if s.WritePDF || s.SlackPDF {
		args = append(args, "--pdf")
	}
	if s.SlackPDF {
		args = append(args, "--slack-pdf")
	}
	return args
}

// CommandLine joins Command with quoting suitable for the target OS.
func CommandLine(s Spec, goos string) string {
	parts := Command(s)
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = quoteArg(p, goos)
	}
	return strings.Join(quoted, " ")
}

func quoteArg(s, goos string) string {
	if s == "" {
		return `""`
	}
	if goos == "windows" {
		if strings.ContainsAny(s, " \t\"") {
			return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
		}
		return s
	}
	if strings.ContainsAny(s, " \t'\"\\$`!") {
		return `'` + strings.ReplaceAll(s, `'`, `'"'"'`) + `'`
	}
	return s
}

// ConfigDir is the per-user snuglai-scan config directory.
func ConfigDir(home string) string {
	return filepath.Join(home, ".config", "snuglai-scan")
}

func MetaPath(home string) string {
	return filepath.Join(ConfigDir(home), metaFileName)
}

func NotifyEnvPath(home string) string {
	return filepath.Join(ConfigDir(home), notifyEnvName)
}

func BaselinePath(outDir string) string {
	return filepath.Join(outDir, BaselineName)
}

// LatestJSON returns the newest timestamped JSON report in outDir, ignoring
// the stable baseline copy.
func LatestJSON(outDir string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(outDir, reportJSONGlob))
	if err != nil {
		return "", err
	}
	var best string
	var bestMod time.Time
	for _, p := range matches {
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if best == "" || st.ModTime().After(bestMod) || (st.ModTime().Equal(bestMod) && p > best) {
			best, bestMod = p, st.ModTime()
		}
	}
	if best == "" {
		return "", os.ErrNotExist
	}
	return best, nil
}

// ResolveBaseline returns the stable baseline copy if present, otherwise the
// newest previous JSON report. Empty string means this is the first run.
func ResolveBaseline(outDir string) string {
	stable := BaselinePath(outDir)
	if st, err := os.Stat(stable); err == nil && st.Mode().IsRegular() {
		return stable
	}
	p, err := LatestJSON(outDir)
	if err != nil {
		return ""
	}
	return p
}

// PromoteBaseline copies the just-written JSON report to the stable baseline
// path so the next scheduled run can diff against it.
func PromoteBaseline(outDir, jsonPath string) error {
	if jsonPath == "" {
		return fmt.Errorf("no JSON report to promote")
	}
	b, err := os.ReadFile(jsonPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	tmp := BaselinePath(outDir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, BaselinePath(outDir))
}

func WriteMeta(home string, m Meta) error {
	if err := os.MkdirAll(ConfigDir(home), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(MetaPath(home), append(b, '\n'), 0o600)
}

func ReadMeta(home string) (Meta, error) {
	var m Meta
	b, err := os.ReadFile(MetaPath(home))
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func RemoveMeta(home string) error {
	err := os.Remove(MetaPath(home))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// LoadNotifyEnv reads KEY=VALUE lines from notify.env into the process
// environment when the variable is not already set. Used by scheduled runs
// because launchd, systemd, and cron do not inherit the user's shell.
func LoadNotifyEnv(home string) error {
	b, err := os.ReadFile(NotifyEnvPath(home))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
	return nil
}

// notifyEnvKeys are the only variables written to notify.env.
var notifyEnvKeys = []string{
	"SNUGLAI_SLACK_WEBHOOK",
	"SNUGLAI_SLACK_BOT_TOKEN",
	"SNUGLAI_SLACK_CHANNEL",
	"SNUGLAI_WEBHOOK_URL",
	"SNUGLAI_SMTP_HOST",
	"SNUGLAI_SMTP_PORT",
	"SNUGLAI_SMTP_USER",
	"SNUGLAI_SMTP_PASS",
	"SNUGLAI_SMTP_FROM",
}

// WriteNotifyEnv snapshots currently-set notification env vars to a 0600 file
// so scheduled jobs can send opt-in notifications. Values are never logged.
func WriteNotifyEnv(home string, getenv func(string) string) error {
	if getenv == nil {
		getenv = os.Getenv
	}
	var b strings.Builder
	b.WriteString("# snuglai-scan scheduled notification environment (mode 0600)\n")
	wrote := false
	for _, k := range notifyEnvKeys {
		v := getenv(k)
		if v == "" {
			continue
		}
		if strings.ContainsAny(v, "\n\r") {
			return fmt.Errorf("%s contains a newline", k)
		}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
		wrote = true
	}
	if !wrote {
		return nil
	}
	if err := os.MkdirAll(ConfigDir(home), 0o700); err != nil {
		return err
	}
	return os.WriteFile(NotifyEnvPath(home), []byte(b.String()), 0o600)
}

func RemoveNotifyEnv(home string) error {
	err := os.Remove(NotifyEnvPath(home))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
