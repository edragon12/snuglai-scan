package scan

import (
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/report"
)

const airPlayLsof = `COMMAND          PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ControlCenter    502 demo    8u  IPv4 0x2      0t0  TCP *:5000 (LISTEN)
ControlCenter    502 demo    9u  IPv4 0x3      0t0  TCP *:7000 (LISTEN)
Grok Bot         610 demo   10u  IPv4 0x4      0t0  TCP 127.0.0.1:5173 (LISTEN)
identityservicesd 611 demo  11u  IPv4 0x5      0t0  TCP 127.0.0.1:54925 (LISTEN)
python3.12       612 demo   12u  IPv4 0x6      0t0  TCP 127.0.0.1:5174 (LISTEN)
`

const truncatedAirPlayLsof = `COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ControlCe 502 demo    8u  IPv4 0x2      0t0  TCP *:5000 (LISTEN)
ControlCe 502 demo    9u  IPv4 0x3      0t0  TCP *:7000 (LISTEN)
Grok B    610 demo   10u  IPv4 0x4      0t0  TCP 127.0.0.1:5173 (LISTEN)
identitys 611 demo   11u  IPv4 0x5      0t0  TCP 127.0.0.1:54925 (LISTEN)
python3.1 612 demo   12u  IPv4 0x6      0t0  TCP 127.0.0.1:5174 (LISTEN)
`

func TestParseLsofFullAndSpacedProcessNames(t *testing.T) {
	ls := parseLsof(airPlayLsof)
	got := map[int]string{}
	for _, l := range ls {
		got[l.Port] = l.Process
	}
	want := map[int]string{
		5000:  "ControlCenter",
		7000:  "ControlCenter",
		5173:  "Grok Bot",
		54925: "identityservicesd",
		5174:  "python3.12",
	}
	for port, name := range want {
		if got[port] != name {
			t.Errorf("port %d process=%q want %q (parsed=%+v)", port, got[port], name, ls)
		}
	}
}

func TestAirPlayReceiverIsNotGuaardvark(t *testing.T) {
	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "darwin", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return parseLsof(airPlayLsof), nil },
		NoDocker:  true, Probe: false})

	if n := len(find(r, "service.guaardvark")); n != 0 {
		t.Fatalf("AirPlay Receiver flagged as Guaardvark: %v", rulesOf(r))
	}
	for _, f := range r.Findings {
		if f.Rule == "service.guaardvark" || strings.Contains(strings.ToLower(f.Title), "guaardvark") {
			t.Errorf("Guaardvark finding from AirPlay Receiver: %s %s", f.Rule, f.Title)
		}
		if f.Severity > model.Info && strings.Contains(f.Path, "tcp/5000") {
			t.Errorf("port 5000 produced a scored finding: %+v", f)
		}
	}
	has(t, r, "service.airplay-receiver", "macOS AirPlay Receiver", model.Info)
	for _, f := range find(r, "service.airplay-receiver") {
		if f.Severity != model.Info {
			t.Errorf("AirPlay note severity=%s want Info", f.Severity)
		}
	}
	if r.Score != 100 {
		t.Errorf("AirPlay Receiver must stay off the score, got %d findings=%v", r.Score, rulesOf(r))
	}

	got := map[int]model.Listener{}
	for _, li := range r.Inventory.Listeners {
		got[li.Port] = li
	}
	for _, port := range []int{5000, 7000} {
		li, ok := got[port]
		if !ok || li.Service != "macOS AirPlay Receiver" || li.Process != "ControlCenter" {
			t.Errorf("inventory port %d: %+v", port, li)
		}
	}

	if r.Network == nil || r.Network.ConnectionMap == nil {
		t.Fatal("connection map missing")
	}
	labels := map[string]bool{}
	for _, n := range r.Network.ConnectionMap.Nodes {
		labels[n.Label] = true
		if strings.Contains(n.Label, "Guaardvark") || n.Product == "Guaardvark" {
			t.Errorf("map labeled AirPlay as Guaardvark: %+v", n)
		}
	}
	for _, want := range []string{"macOS AirPlay Receiver", "macOS AirPlay Receiver :5000", "macOS AirPlay Receiver :7000", "Grok Bot", "identityservicesd", "python3.12"} {
		if !labels[want] {
			t.Errorf("missing map label %q in %v", want, labels)
		}
	}

	html, err := report.HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(html)
	if strings.Contains(s, "may be Guaardvark") || strings.Contains(s, "Guaardvark :5000") {
		t.Error("HTML still attributes port 5000 to Guaardvark")
	}
	if !strings.Contains(s, "macOS AirPlay Receiver") {
		t.Error("HTML missing AirPlay Receiver label")
	}
	if !strings.Contains(s, "identityservicesd") {
		t.Error("HTML missing full process name identityservicesd")
	}
}

func TestTruncatedControlCenterStillRecognizedAsAirPlay(t *testing.T) {
	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "darwin", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return parseLsof(truncatedAirPlayLsof), nil },
		NoDocker:  true, Probe: false})
	if n := len(find(r, "service.guaardvark")); n != 0 {
		t.Fatalf("truncated ControlCe flagged as Guaardvark: %v", rulesOf(r))
	}
	has(t, r, "service.airplay-receiver", "AirPlay Receiver", model.Info)
	if r.Score != 100 {
		t.Errorf("truncated AirPlay score=%d", r.Score)
	}
}

func TestGuaardvarkPythonProcessAndProbe(t *testing.T) {
	home := t.TempDir()
	python := Run(Config{Home: home, SysRoot: home, OS: "darwin", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{
				Addr: "0.0.0.0", Port: 5000, PID: 700, Process: "python3.12",
				Cmdline: "/usr/bin/python3.12 /Users/demo/guaardvark/backend/app.py",
			}}, nil
		},
		NoDocker: true, Probe: false})
	has(t, python, "service.guaardvark", "Guaardvark", model.Medium)
	if python.Network == nil || python.Network.ConnectionMap == nil {
		t.Fatal("connection map missing")
	}
	found := false
	for _, n := range python.Network.ConnectionMap.Nodes {
		if n.Label == "Guaardvark" || n.Label == "Guaardvark :5000" {
			found = true
		}
		if strings.Contains(n.Label, "AirPlay") {
			t.Errorf("real Guaardvark labeled as AirPlay: %+v", n)
		}
	}
	if !found {
		t.Errorf("Guaardvark python listener missing from map: %v", nodeLabels(python.Network.ConnectionMap))
	}

	generic := Run(Config{Home: home, SysRoot: home, OS: "darwin", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "0.0.0.0", Port: 5000, PID: 701, Process: "python3.12", Cmdline: "python3.12 app.py"}}, nil
		},
		NoDocker: true, Probe: false})
	if n := len(find(generic, "service.guaardvark")); n != 0 {
		t.Errorf("generic python on 5000 guessed as Guaardvark: %v", rulesOf(generic))
	}

	probed := Run(Config{Home: home, SysRoot: home, OS: "darwin", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "127.0.0.1", Port: 5000, PID: 702, Process: "python3.12", Cmdline: "python3.12 app.py"}}, nil
		},
		NoDocker: true, Probe: true,
		Prober: func(p int, ids []string) ProbeResult {
			if p != 5000 {
				return ProbeResult{}
			}
			return ProbeResult{Service: "guaardvark", Version: "3.5.2", Reached: true}
		}})
	has(t, probed, "service.guaardvark", "Guaardvark", model.Info)
}

func TestGenericOwnerStillAllowsAmbiguousPortGuess(t *testing.T) {
	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{{Addr: "0.0.0.0", Port: 3000, PID: 90, Process: "node", Cmdline: "node server.js"}}, nil
		},
		NoDocker: true, Probe: false})
	has(t, r, "service.open-webui", "may be Open WebUI", model.Low)
}

func TestKnownOwnerBlocksPortOnlyGuess(t *testing.T) {
	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) {
			return []RawListener{
				{Addr: "0.0.0.0", Port: 3000, PID: 80, Process: "nginx", Cmdline: "nginx: master process"},
				{Addr: "0.0.0.0", Port: 5000, PID: 81, Process: "ControlCenter"},
			}, nil
		},
		NoDocker: true, Probe: true,
		Prober: func(int, []string) ProbeResult {
			t.Fatal("probe ran for a known unrelated owner")
			return ProbeResult{}
		}})
	if n := len(find(r, "service.open-webui")); n != 0 {
		t.Errorf("nginx on 3000 guessed as Open WebUI: %v", rulesOf(r))
	}
	if n := len(find(r, "service.guaardvark")); n != 0 {
		t.Errorf("ControlCenter on 5000 guessed as Guaardvark: %v", rulesOf(r))
	}
	for _, li := range r.Inventory.Listeners {
		if li.Port == 3000 {
			t.Errorf("nginx listener inventoried as AI service: %+v", li)
		}
	}
}

func TestProductNameAirPlayAndFullProcess(t *testing.T) {
	if name, ai := ProductName("ControlCenter", "", 5000, nil); name != "macOS AirPlay Receiver" || ai {
		t.Errorf("ControlCenter :5000 = %q ai=%v", name, ai)
	}
	if name, ai := ProductName("ControlCe", "", 7000, nil); name != "macOS AirPlay Receiver" || ai {
		t.Errorf("truncated ControlCe :7000 = %q ai=%v", name, ai)
	}
	if name, ai := ProductName("python3.12", "python3.12 /opt/guaardvark/backend/app.py", 5000, nil); name != "Guaardvark" || !ai {
		t.Errorf("guaardvark python = %q ai=%v", name, ai)
	}
	if name, _ := ProductName("python3.12", "python3.12 app.py", 5000, nil); name == "Guaardvark" {
		t.Errorf("generic python on 5000 labeled Guaardvark")
	}
	if name, ai := ProductName("nginx", "", 3000, nil); name != "nginx" || ai {
		t.Errorf("nginx :3000 = %q ai=%v", name, ai)
	}
	if name, _ := ProductName("identityservicesd", "", 54925, nil); name != "identityservicesd" {
		t.Errorf("full process name lost: %q", name)
	}
}

func TestPreferFullProcessName(t *testing.T) {
	if got := preferFullProcessName("ControlCe", "ControlCenter"); got != "ControlCenter" {
		t.Errorf("expand truncated: %q", got)
	}
	if got := preferFullProcessName("python3.1", "python3.12"); got != "python3.12" {
		t.Errorf("expand python: %q", got)
	}
	if got := preferFullProcessName("Grok B", "Grok Bot"); got != "Grok Bot" {
		t.Errorf("expand spaced name: %q", got)
	}
	if got := preferFullProcessName("nginx", "ControlCenter"); got != "nginx" {
		t.Errorf("unrelated lookup must not override: %q", got)
	}
}

func TestLinuxPIDNameUsesCmdlineWhenCommIsShort(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "4242")
	writeFile(t, filepath.Join(dir, "comm"), "python3.1\n")
	writeFile(t, filepath.Join(dir, "cmdline"), "/usr/bin/python3.12\x00-m\x00guaardvark\x00")
	if got := linuxPIDName(root, 4242); got != "python3.12" {
		t.Errorf("linuxPIDName=%q want python3.12", got)
	}
}
