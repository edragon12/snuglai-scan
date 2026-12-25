package schedule

import (
	"fmt"
	"strings"
)

const (
	darwinPlistRel  = "Library/LaunchAgents/com.snuglai.scan.plist"
	linuxServiceRel = ".config/systemd/user/snuglai-scan.service"
	linuxTimerRel   = ".config/systemd/user/snuglai-scan.timer"
)

// DarwinPlistPath is the user LaunchAgent path.
func DarwinPlistPath(home string) string {
	return home + "/Library/LaunchAgents/com.snuglai.scan.plist"
}

func LinuxServicePath(home string) string {
	return home + "/.config/systemd/user/snuglai-scan.service"
}

func LinuxTimerPath(home string) string {
	return home + "/.config/systemd/user/snuglai-scan.timer"
}

// RenderDarwinPlist builds a user LaunchAgent. Paths are XML-escaped.
func RenderDarwinPlist(s Spec) string {
	args := Command(s)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + xmlEscape(Label) + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range args {
		b.WriteString("\t\t<string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>StartCalendarInterval</key>
	<dict>
		<key>Hour</key>
		<integer>` + fmt.Sprintf("%d", s.Hour) + `</integer>
		<key>Minute</key>
		<integer>` + fmt.Sprintf("%d", s.Minute) + `</integer>
`)
	if s.Every == "weekly" {
		// launchd: 0 = Sunday, 1 = Monday
		b.WriteString("\t\t<key>Weekday</key>\n\t\t<integer>1</integer>\n")
	}
	b.WriteString(`	</dict>
	<key>RunAtLoad</key>
	<false/>
	<key>StandardOutPath</key>
	<string>` + xmlEscape(s.Out+"/snuglai-scan-schedule.log") + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlEscape(s.Out+"/snuglai-scan-schedule.log") + `</string>
</dict>
</plist>
`)
	return b.String()
}

// RenderLinuxService is the systemd user oneshot service.
func RenderLinuxService(s Spec) string {
	return fmt.Sprintf(`[Unit]
Description=Snuglai AI Risk Audit scheduled scan
Documentation=https://github.com/edragon12/snuglai-scan

[Service]
Type=oneshot
ExecStart=%s
`, systemdEscape(CommandLine(s, "linux")))
}

// RenderLinuxTimer is the matching systemd user timer.
func RenderLinuxTimer(s Spec) string {
	cal := fmt.Sprintf("*-*-* %02d:%02d:00", s.Hour, s.Minute)
	if s.Every == "weekly" {
		cal = fmt.Sprintf("Mon *-*-* %02d:%02d:00", s.Hour, s.Minute)
	}
	return fmt.Sprintf(`[Unit]
Description=Snuglai AI Risk Audit scheduled scan timer

[Timer]
OnCalendar=%s
Persistent=true
Unit=%s.service

[Install]
WantedBy=timers.target
`, cal, UnitName)
}

// RenderCrontabBlock is the marked user-crontab snippet used when systemd --user is unavailable.
func RenderCrontabBlock(s Spec) string {
	dow := "*"
	if s.Every == "weekly" {
		dow = "1" // Monday
	}
	line := fmt.Sprintf("%d %d * * %s %s", s.Minute, s.Hour, dow, CommandLine(s, "linux"))
	return CronBegin + "\n" + line + "\n" + CronEnd + "\n"
}

// MergeCrontab replaces any existing snuglai-scan block and keeps other jobs.
func MergeCrontab(existing, block string) string {
	cleaned := StripCrontab(existing)
	cleaned = strings.TrimRight(cleaned, "\n")
	if cleaned == "" {
		return block
	}
	return cleaned + "\n" + block
}

// StripCrontab removes the snuglai-scan block and leaves every other line.
func StripCrontab(existing string) string {
	lines := strings.Split(existing, "\n")
	var out []string
	skip := false
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == CronBegin {
			skip = true
			continue
		}
		if trim == CronEnd {
			skip = false
			continue
		}
		if skip {
			continue
		}
		out = append(out, ln)
	}
	s := strings.Join(out, "\n")
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return ""
	}
	return s + "\n"
}

// WindowsCreateArgs is the schtasks /Create invocation.
func WindowsCreateArgs(s Spec) []string {
	sc := "DAILY"
	args := []string{"/Create", "/TN", TaskName, "/SC", sc, "/ST", s.At, "/TR", CommandLine(s, "windows"), "/F"}
	if s.Every == "weekly" {
		args = []string{"/Create", "/TN", TaskName, "/SC", "WEEKLY", "/D", "MON", "/ST", s.At, "/TR", CommandLine(s, "windows"), "/F"}
	}
	return args
}

func WindowsDeleteArgs() []string {
	return []string{"/Delete", "/TN", TaskName, "/F"}
}

func WindowsQueryArgs() []string {
	return []string{"/Query", "/TN", TaskName, "/V", "/FO", "LIST"}
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		`&`, "&amp;",
		`<`, "&lt;",
		`>`, "&gt;",
		`"`, "&quot;",
		`'`, "&apos;",
	)
	return r.Replace(s)
}

func systemdEscape(s string) string {
	// systemd ExecStart is not a shell; quote args that contain spaces.
	return s
}
