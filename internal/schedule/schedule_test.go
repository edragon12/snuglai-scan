package schedule

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sampleSpec(t *testing.T) Spec {
	t.Helper()
	s, err := Normalize(Spec{
		Every: "daily", At: "09:00", Out: "/tmp/snuglai-out",
		Exe: "/usr/local/bin/snuglai-scan",
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseAtAndNormalize(t *testing.T) {
	h, m, err := ParseAt("09:00")
	if err != nil || h != 9 || m != 0 {
		t.Fatalf("ParseAt 09:00: %d %d %v", h, m, err)
	}
	if _, _, err := ParseAt("25:00"); err == nil {
		t.Fatal("expected invalid hour")
	}
	if _, _, err := ParseAt("9:0"); err == nil {
		t.Fatal("expected invalid minute width")
	}
	s, err := Normalize(Spec{Out: "/out", Exe: "/bin/scan"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Every != "daily" || s.At != "09:00" {
		t.Fatalf("defaults: %+v", s)
	}
	if _, err := Normalize(Spec{Every: "hourly", Out: "/out", Exe: "/bin/scan"}); err == nil {
		t.Fatal("hourly should be rejected")
	}
	if _, err := Normalize(Spec{Out: "/out", Exe: "/bin/scan", NotifyEmail: true}); err == nil {
		t.Fatal("email without --email-to should fail")
	}
}

func TestCommandOmitsSecrets(t *testing.T) {
	s, err := Normalize(Spec{
		Every: "weekly", At: "18:30", Out: "/reports", Exe: "/opt/snuglai-scan",
		NotifySlack: true, NotifyWebhook: true, NotifyEmail: true, EmailTo: "ops@example.com", NotifyOnChange: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := strings.Join(Command(s), " ")
	for _, want := range []string{"schedule", "run", "--out", "/reports", "--notify-slack", "--notify-webhook", "--notify-email", "--email-to", "ops@example.com", "--notify-on-change"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command missing %q: %s", want, cmd)
		}
	}
	for _, leak := range []string{"SNUGLAI_SMTP_PASS", "hooks.slack.com", "password", "secret"} {
		if strings.Contains(strings.ToLower(cmd), strings.ToLower(leak)) {
			t.Errorf("command leaked %q: %s", leak, cmd)
		}
	}
	if strings.Contains(cmd, "--check-update") {
		t.Errorf("default command must stay offline: %s", cmd)
	}
	if strings.Contains(cmd, "--pdf") || strings.Contains(cmd, "--slack-pdf") {
		t.Errorf("default command must not write or upload a PDF: %s", cmd)
	}
}

func TestCommandPDFAndSlackPDFOptIn(t *testing.T) {
	s, err := Normalize(Spec{
		Every: "daily", At: "09:00", Out: "/reports", Exe: "/opt/snuglai-scan",
		WritePDF: true, SlackPDF: true, NotifyOnChange: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := strings.Join(Command(s), " ")
	for _, want := range []string{"--pdf", "--slack-pdf", "--notify-on-change"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command missing %q: %s", want, cmd)
		}
	}
	for _, leak := range []string{"SNUGLAI_SLACK_BOT_TOKEN", "xoxb-", "C0123"} {
		if strings.Contains(cmd, leak) {
			t.Errorf("command leaked %q: %s", leak, cmd)
		}
	}
}

func TestCommandCheckUpdateOptIn(t *testing.T) {
	s, err := Normalize(Spec{
		Every: "daily", At: "09:00", Out: "/reports", Exe: "/opt/snuglai-scan",
		CheckUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := strings.Join(Command(s), " ")
	if !strings.Contains(cmd, "--check-update") {
		t.Fatalf("opt-in command missing --check-update: %s", cmd)
	}
}

func TestMetaCheckUpdateRoundTrip(t *testing.T) {
	home := t.TempDir()
	in := Meta{Every: "daily", At: "09:00", Out: filepath.Join(home, "out"), Command: "snuglai-scan schedule run --out out --check-update", Backend: "systemd", CheckUpdate: true}
	if err := WriteMeta(home, in); err != nil {
		t.Fatal(err)
	}
	got, err := ReadMeta(home)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CheckUpdate || got.Command != in.Command {
		t.Fatalf("meta round-trip: %+v", got)
	}
	off := Meta{Every: "daily", At: "09:00", Out: in.Out, Command: "snuglai-scan schedule run --out out", Backend: "systemd"}
	if err := WriteMeta(home, off); err != nil {
		t.Fatal(err)
	}
	got, err = ReadMeta(home)
	if err != nil {
		t.Fatal(err)
	}
	if got.CheckUpdate {
		t.Fatal("default meta must leave check_update false")
	}
}

func TestDarwinPlistDailyAndWeekly(t *testing.T) {
	s := sampleSpec(t)
	p := RenderDarwinPlist(s)
	for _, want := range []string{
		"<string>com.snuglai.scan</string>",
		"<string>/usr/local/bin/snuglai-scan</string>",
		"<string>schedule</string>",
		"<string>run</string>",
		"<integer>9</integer>",
		"<integer>0</integer>",
		"<key>StartCalendarInterval</key>",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("daily plist missing %q\n%s", want, p)
		}
	}
	if strings.Contains(p, "<key>Weekday</key>") {
		t.Error("daily plist should not set Weekday")
	}
	s.Every = "weekly"
	p = RenderDarwinPlist(s)
	if !strings.Contains(p, "<key>Weekday</key>") || !strings.Contains(p, "<integer>1</integer>") {
		t.Errorf("weekly plist missing Monday weekday\n%s", p)
	}
}

func TestLinuxSystemdAndCrontab(t *testing.T) {
	s := sampleSpec(t)
	svc := RenderLinuxService(s)
	timer := RenderLinuxTimer(s)
	if !strings.Contains(svc, "ExecStart=/usr/local/bin/snuglai-scan schedule run --out /tmp/snuglai-out") {
		t.Errorf("service ExecStart: %s", svc)
	}
	if strings.Contains(svc, "--check-update") {
		t.Errorf("default service must not check for updates: %s", svc)
	}
	s.CheckUpdate = true
	if !strings.Contains(RenderLinuxService(s), "--check-update") {
		t.Errorf("opt-in service missing --check-update: %s", RenderLinuxService(s))
	}
	s.CheckUpdate = false
	if !strings.Contains(timer, "OnCalendar=*-*-* 09:00:00") {
		t.Errorf("daily timer: %s", timer)
	}
	s.Every = "weekly"
	s.Hour, s.Minute = 7, 5
	timer = RenderLinuxTimer(s)
	if !strings.Contains(timer, "OnCalendar=Mon *-*-* 07:05:00") {
		t.Errorf("weekly timer: %s", timer)
	}
	cron := RenderCrontabBlock(sampleSpec(t))
	if !strings.Contains(cron, CronBegin) || !strings.Contains(cron, "0 9 * * *") {
		t.Errorf("daily crontab: %s", cron)
	}
	weekly, _ := Normalize(Spec{Every: "weekly", At: "09:00", Out: "/tmp/snuglai-out", Exe: "/usr/local/bin/snuglai-scan"})
	cron = RenderCrontabBlock(weekly)
	if !strings.Contains(cron, "0 9 * * 1") {
		t.Errorf("weekly crontab: %s", cron)
	}
}

func TestMergeAndStripCrontab(t *testing.T) {
	existing := "MAILTO=me\n15 2 * * * /usr/bin/backup\n"
	block := RenderCrontabBlock(sampleSpec(t))
	merged := MergeCrontab(existing, block)
	if !strings.Contains(merged, "/usr/bin/backup") || !strings.Contains(merged, CronBegin) {
		t.Fatalf("merge lost jobs:\n%s", merged)
	}
	again := MergeCrontab(merged, block)
	if strings.Count(again, CronBegin) != 1 {
		t.Fatalf("reinstall duplicated block:\n%s", again)
	}
	stripped := StripCrontab(again)
	if strings.Contains(stripped, "snuglai-scan") || !strings.Contains(stripped, "/usr/bin/backup") {
		t.Fatalf("strip: %s", stripped)
	}
}

func TestWindowsSchtasks(t *testing.T) {
	s := sampleSpec(t)
	args := strings.Join(WindowsCreateArgs(s), " ")
	for _, want := range []string{"/Create", "/TN", TaskName, "/SC", "DAILY", "/ST", "09:00", "/F"} {
		if !strings.Contains(args, want) {
			t.Errorf("daily schtasks missing %q: %s", want, args)
		}
	}
	s.Every = "weekly"
	args = strings.Join(WindowsCreateArgs(s), " ")
	if !strings.Contains(args, "WEEKLY") || !strings.Contains(args, "MON") {
		t.Errorf("weekly schtasks: %s", args)
	}
	if strings.Join(WindowsDeleteArgs(), " ") != "/Delete /TN "+TaskName+" /F" {
		t.Errorf("delete args: %v", WindowsDeleteArgs())
	}
}

func TestBaselineResolveAndPromote(t *testing.T) {
	dir := t.TempDir()
	if got := ResolveBaseline(dir); got != "" {
		t.Fatalf("empty dir baseline = %q", got)
	}
	old := filepath.Join(dir, "snuglai-ai-risk-host-20260101-090000.json")
	newer := filepath.Join(dir, "snuglai-ai-risk-host-20260102-090000.json")
	if err := os.WriteFile(old, []byte(`{"tool":"snuglai-scan","schema":"snuglai-scan/1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte(`{"tool":"snuglai-scan","schema":"snuglai-scan/1","score":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := ResolveBaseline(dir)
	if got != newer && got != old {
		t.Fatalf("expected a previous JSON, got %q", got)
	}
	if err := PromoteBaseline(dir, newer); err != nil {
		t.Fatal(err)
	}
	if ResolveBaseline(dir) != BaselinePath(dir) {
		t.Fatalf("stable baseline not preferred: %s", ResolveBaseline(dir))
	}
	b, _ := os.ReadFile(BaselinePath(dir))
	if !strings.Contains(string(b), `"score":1`) {
		t.Fatalf("promoted content: %s", b)
	}
}

func TestInstallStatusRemoveWithFakeHost(t *testing.T) {
	home := t.TempDir()
	out := filepath.Join(home, "reports")
	var ran []string
	h := Host{
		GOOS: "linux", Home: home, Exe: "/usr/local/bin/snuglai-scan",
		Getenv: func(string) string { return "" },
		LookPath: func(name string) (string, error) {
			if name == "systemctl" {
				return "/bin/systemctl", nil
			}
			return "", os.ErrNotExist
		},
		Run: func(name string, args ...string) (string, error) {
			ran = append(ran, name+" "+strings.Join(args, " "))
			if name == "systemctl" && len(args) > 0 && args[len(args)-1] == "show-environment" {
				return "ok", nil
			}
			return "", nil
		},
	}
	spec := Spec{Every: "daily", At: "09:00", Out: out, CheckUpdate: true}
	if err := Install(h, spec); err != nil {
		t.Fatal(err)
	}
	meta, err := ReadMeta(home)
	if err != nil || !meta.CheckUpdate || !strings.Contains(meta.Command, "--check-update") {
		t.Fatalf("installed meta should persist --check-update: %+v %v", meta, err)
	}
	svc, err := os.ReadFile(LinuxServicePath(home))
	if err != nil || !strings.Contains(string(svc), "--check-update") {
		t.Fatalf("systemd unit missing --check-update: %s %v", svc, err)
	}
	if _, err := os.Stat(LinuxTimerPath(home)); err != nil {
		t.Fatal("timer not written")
	}
	st := Query(h)
	if !st.Installed || st.Backend != "systemd" || st.Out != out || st.Every != "daily" {
		t.Fatalf("status: %+v", st)
	}
	if !strings.Contains(st.Command, "schedule run") {
		t.Fatalf("command: %s", st.Command)
	}
	// past reports must survive remove
	if err := os.WriteFile(filepath.Join(out, "snuglai-ai-risk-host-1.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Remove(h); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(LinuxTimerPath(home)); !os.IsNotExist(err) {
		t.Fatal("timer still present after remove")
	}
	if _, err := os.Stat(filepath.Join(out, "snuglai-ai-risk-host-1.json")); err != nil {
		t.Fatal("remove deleted a past report")
	}
	if Query(h).Installed {
		t.Fatal("status still installed after remove")
	}
}

func TestInstallDarwinAndWindowsFake(t *testing.T) {
	home := t.TempDir()
	out := filepath.Join(home, "out")
	h := Host{
		GOOS: "darwin", Home: home, Exe: "/Applications/snuglai-scan",
		Getenv: func(k string) string {
			if k == "UID" {
				return "501"
			}
			return ""
		},
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
		Run:      func(string, ...string) (string, error) { return "", nil },
	}
	if err := Install(h, Spec{Out: out, Every: "weekly", At: "08:15"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(DarwinPlistPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "<key>Weekday</key>") {
		t.Fatalf("plist: %s", b)
	}
	if !Query(h).Installed {
		t.Fatal("darwin status")
	}

	h.GOOS = "windows"
	h.Run = func(name string, args ...string) (string, error) {
		if name == "schtasks" && len(args) > 0 && args[0] == "/Query" {
			return "TaskName: SnuglaiScan\nTask To Run: snuglai-scan schedule run --out " + out + "\n", nil
		}
		return "", nil
	}
	if err := Install(h, Spec{Out: out}); err != nil {
		t.Fatal(err)
	}
	st := Query(h)
	if !st.Installed || st.Backend != "schtasks" {
		t.Fatalf("windows status: %+v", st)
	}
}

func TestCrontabFallback(t *testing.T) {
	home := t.TempDir()
	out := filepath.Join(home, "out")
	tab := "0 1 * * * /bin/true\n"
	h := Host{
		GOOS: "linux", Home: home, Exe: "/bin/snuglai-scan",
		Getenv: func(string) string { return "" },
		LookPath: func(name string) (string, error) {
			if name == "crontab" {
				return "/usr/bin/crontab", nil
			}
			return "", os.ErrNotExist
		},
		Run: func(name string, args ...string) (string, error) {
			if name == "crontab" && len(args) == 1 && args[0] == "-l" {
				return tab, nil
			}
			if name == "crontab" && len(args) == 1 {
				b, err := os.ReadFile(args[0])
				if err != nil {
					return "", err
				}
				tab = string(b)
				return "", nil
			}
			return "", nil
		},
	}
	if err := Install(h, Spec{Out: out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tab, CronBegin) || !strings.Contains(tab, "/bin/true") {
		t.Fatalf("crontab: %s", tab)
	}
	st := Query(h)
	if !st.Installed || st.Backend != "crontab" {
		t.Fatalf("status: %+v", st)
	}
	if err := Remove(h); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tab, CronBegin) || !strings.Contains(tab, "/bin/true") {
		t.Fatalf("crontab after remove: %s", tab)
	}
}

func TestNotifyEnvRoundTrip(t *testing.T) {
	home := t.TempDir()
	env := map[string]string{
		"SNUGLAI_SLACK_WEBHOOK":   "https://hooks.slack.com/services/T/B/XXX",
		"SNUGLAI_SLACK_BOT_TOKEN": "xoxb-test-token-not-real",
		"SNUGLAI_SLACK_CHANNEL":   "C123TEST",
		"SNUGLAI_SMTP_PASS":       "super-secret-smtp",
	}
	if err := WriteNotifyEnv(home, func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(NotifyEnvPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("notify.env mode %o, want 0600", st.Mode().Perm())
		}
	}
	t.Setenv("SNUGLAI_SMTP_PASS", "")
	t.Setenv("SNUGLAI_SLACK_WEBHOOK", "")
	t.Setenv("SNUGLAI_SLACK_BOT_TOKEN", "")
	t.Setenv("SNUGLAI_SLACK_CHANNEL", "")
	if err := LoadNotifyEnv(home); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SNUGLAI_SMTP_PASS") != "super-secret-smtp" {
		t.Fatal("notify.env was not loaded")
	}
	if os.Getenv("SNUGLAI_SLACK_BOT_TOKEN") != "xoxb-test-token-not-real" || os.Getenv("SNUGLAI_SLACK_CHANNEL") != "C123TEST" {
		t.Fatal("Slack PDF credentials were not loaded from notify.env")
	}
}
