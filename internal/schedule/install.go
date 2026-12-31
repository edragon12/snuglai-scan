package schedule

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Host abstracts the machine so install/status/remove can be tested without
// launchctl, systemctl, or schtasks.
type Host struct {
	GOOS     string
	Home     string
	Exe      string
	Getenv   func(string) string
	LookPath func(string) (string, error)
	Run      func(name string, args ...string) (string, error)
}

func DefaultHost() (Host, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Host{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return Host{}, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return Host{
		GOOS:     runtime.GOOS,
		Home:     home,
		Exe:      exe,
		Getenv:   os.Getenv,
		LookPath: exec.LookPath,
		Run:      runCmd,
	}, nil
}

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h Host) look(name string) bool {
	if h.LookPath == nil {
		_, err := exec.LookPath(name)
		return err == nil
	}
	_, err := h.LookPath(name)
	return err == nil
}

func (h Host) run(name string, args ...string) (string, error) {
	if h.Run == nil {
		return runCmd(name, args...)
	}
	return h.Run(name, args...)
}

func (h Host) getenv(k string) string {
	if h.Getenv == nil {
		return os.Getenv(k)
	}
	return h.Getenv(k)
}

// Status describes an installed schedule.
type Status struct {
	Installed bool
	Backend   string
	Every     string
	At        string
	Out       string
	Command   string
	Detail    string
}

// Install writes the native user-level job and loads it.
func Install(h Host, spec Spec) error {
	spec.Exe = h.Exe
	spec, err := Normalize(spec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(spec.Out, 0o700); err != nil {
		return fmt.Errorf("cannot create output directory: %w", err)
	}
	if spec.NotifySlack || spec.NotifyWebhook || spec.NotifyEmail || spec.SlackPDF {
		if err := WriteNotifyEnv(h.Home, h.getenv); err != nil {
			return err
		}
	}
	backend, err := h.installNative(spec)
	if err != nil {
		return err
	}
	return WriteMeta(h.Home, Meta{
		Every:       spec.Every,
		At:          spec.At,
		Out:         spec.Out,
		Command:     CommandLine(spec, h.GOOS),
		Backend:     backend,
		Installed:   time.Now().Format(time.RFC3339),
		CheckUpdate: spec.CheckUpdate,
	})
}

func (h Host) installNative(spec Spec) (string, error) {
	switch h.GOOS {
	case "darwin":
		return "launchd", h.installDarwin(spec)
	case "windows":
		return "schtasks", h.installWindows(spec)
	default:
		if h.systemdUserOK() {
			return "systemd", h.installSystemd(spec)
		}
		return "crontab", h.installCrontab(spec)
	}
}

func (h Host) systemdUserOK() bool {
	if !h.look("systemctl") {
		return false
	}
	_, err := h.run("systemctl", "--user", "show-environment")
	return err == nil
}

func (h Host) installDarwin(spec Spec) error {
	path := DarwinPlistPath(h.Home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(RenderDarwinPlist(spec)), 0o644); err != nil {
		return err
	}
	// Prefer modern bootstrap; fall back to load for older macOS.
	uid := h.getenv("UID")
	if uid == "" {
		uid = fmt.Sprintf("%d", os.Getuid())
	}
	if _, err := h.run("launchctl", "bootstrap", "gui/"+uid, path); err != nil {
		if _, err2 := h.run("launchctl", "load", "-w", path); err2 != nil {
			return fmt.Errorf("launchctl: %v", err2)
		}
	}
	return nil
}

func (h Host) installSystemd(spec Spec) error {
	svc, timer := LinuxServicePath(h.Home), LinuxTimerPath(h.Home)
	if err := os.MkdirAll(filepath.Dir(svc), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(svc, []byte(RenderLinuxService(spec)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(timer, []byte(RenderLinuxTimer(spec)), 0o644); err != nil {
		return err
	}
	if _, err := h.run("systemctl", "--user", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	if _, err := h.run("systemctl", "--user", "enable", "--now", UnitName+".timer"); err != nil {
		return fmt.Errorf("systemctl enable: %w", err)
	}
	return nil
}

func (h Host) installCrontab(spec Spec) error {
	if !h.look("crontab") {
		return fmt.Errorf("neither systemctl --user nor crontab is available")
	}
	existing, err := h.run("crontab", "-l")
	if err != nil {
		// empty crontab often exits 1
		existing = ""
	}
	merged := MergeCrontab(existing, RenderCrontabBlock(spec))
	return h.writeCrontab(merged)
}

func (h Host) writeCrontab(content string) error {
	tmp, err := os.CreateTemp("", "snuglai-crontab-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := h.run("crontab", name); err != nil {
		return fmt.Errorf("crontab: %w", err)
	}
	return nil
}

func (h Host) installWindows(spec Spec) error {
	if _, err := h.run("schtasks", WindowsCreateArgs(spec)...); err != nil {
		return fmt.Errorf("schtasks: %w", err)
	}
	return nil
}

// Query reports whether a schedule is installed.
func Query(h Host) Status {
	st := Status{}
	if m, err := ReadMeta(h.Home); err == nil {
		st.Every, st.At, st.Out, st.Command, st.Backend = m.Every, m.At, m.Out, m.Command, m.Backend
	}
	switch h.GOOS {
	case "darwin":
		path := DarwinPlistPath(h.Home)
		if b, err := os.ReadFile(path); err == nil {
			st.Installed = true
			st.Backend = "launchd"
			if st.Command == "" {
				st.Command = extractPlistCommand(string(b))
			}
			st.Detail = path
		}
	case "windows":
		if out, err := h.run("schtasks", WindowsQueryArgs()...); err == nil && strings.Contains(out, TaskName) {
			st.Installed = true
			st.Backend = "schtasks"
			st.Detail = TaskName
			if st.Command == "" {
				st.Command = extractSchtasksCommand(out)
			}
		}
	default:
		svc, timer := LinuxServicePath(h.Home), LinuxTimerPath(h.Home)
		if _, err := os.Stat(timer); err == nil {
			st.Installed = true
			st.Backend = "systemd"
			st.Detail = timer
			if b, err := os.ReadFile(svc); err == nil && st.Command == "" {
				st.Command = extractSystemdCommand(string(b))
			}
		} else if h.look("crontab") {
			if out, err := h.run("crontab", "-l"); err == nil && strings.Contains(out, CronBegin) {
				st.Installed = true
				st.Backend = "crontab"
				st.Detail = "user crontab"
				if st.Command == "" {
					st.Command = extractCronCommand(out)
				}
			}
		}
	}
	return st
}

// Remove unloads and deletes the scheduled job. Past reports are left alone.
func Remove(h Host) error {
	var first error
	keep := func(err error) {
		if err != nil && first == nil && !os.IsNotExist(err) {
			first = err
		}
	}
	switch h.GOOS {
	case "darwin":
		path := DarwinPlistPath(h.Home)
		uid := h.getenv("UID")
		if uid == "" {
			uid = fmt.Sprintf("%d", os.Getuid())
		}
		_, _ = h.run("launchctl", "bootout", "gui/"+uid+"/"+Label)
		_, _ = h.run("launchctl", "unload", path)
		keep(os.Remove(path))
	case "windows":
		_, err := h.run("schtasks", WindowsDeleteArgs()...)
		keep(err)
	default:
		if _, err := os.Stat(LinuxTimerPath(h.Home)); err == nil || h.systemdUserOK() {
			_, _ = h.run("systemctl", "--user", "disable", "--now", UnitName+".timer")
			keep(os.Remove(LinuxTimerPath(h.Home)))
			keep(os.Remove(LinuxServicePath(h.Home)))
			_, _ = h.run("systemctl", "--user", "daemon-reload")
		}
		if h.look("crontab") {
			if existing, err := h.run("crontab", "-l"); err == nil && strings.Contains(existing, CronBegin) {
				keep(h.writeCrontab(StripCrontab(existing)))
			}
		}
	}
	keep(RemoveMeta(h.Home))
	keep(RemoveNotifyEnv(h.Home))
	return first
}

func extractPlistCommand(plist string) string {
	const start, end = "<key>ProgramArguments</key>", "</array>"
	i := strings.Index(plist, start)
	if i < 0 {
		return ""
	}
	rest := plist[i:]
	j := strings.Index(rest, end)
	if j < 0 {
		return ""
	}
	block := rest[:j]
	var parts []string
	for {
		a := strings.Index(block, "<string>")
		if a < 0 {
			break
		}
		block = block[a+len("<string>"):]
		b := strings.Index(block, "</string>")
		if b < 0 {
			break
		}
		parts = append(parts, block[:b])
		block = block[b+len("</string>"):]
	}
	return strings.Join(parts, " ")
}

func extractSystemdCommand(unit string) string {
	for _, ln := range strings.Split(unit, "\n") {
		if strings.HasPrefix(ln, "ExecStart=") {
			return strings.TrimPrefix(ln, "ExecStart=")
		}
	}
	return ""
}

func extractCronCommand(tab string) string {
	in := false
	for _, ln := range strings.Split(tab, "\n") {
		if strings.TrimSpace(ln) == CronBegin {
			in = true
			continue
		}
		if strings.TrimSpace(ln) == CronEnd {
			break
		}
		if in && strings.TrimSpace(ln) != "" && !strings.HasPrefix(strings.TrimSpace(ln), "#") {
			fields := strings.Fields(ln)
			if len(fields) > 5 {
				return strings.Join(fields[5:], " ")
			}
		}
	}
	return ""
}

func extractSchtasksCommand(out string) string {
	for _, ln := range strings.Split(out, "\n") {
		l := strings.TrimSpace(ln)
		if strings.HasPrefix(strings.ToLower(l), "task to run:") {
			return strings.TrimSpace(l[len("Task To Run:"):])
		}
	}
	return ""
}
