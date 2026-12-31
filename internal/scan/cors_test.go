package scan

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"snuglai-scan/internal/model"
)

func corsServer(acao string, delay time.Duration) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			time.Sleep(delay)
		}
		if r.Header.Get("Origin") == "null" && acao != "" {
			w.Header().Set("Access-Control-Allow-Origin", acao)
		}
		if r.URL.Path == "/health" {
			w.Header().Set("content-type", "application/json")
			_, _ = w.Write([]byte(`{"service":"magnitude-acn","version":"0.1.3"}`))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
}

func TestOriginNullCORSReflection(t *testing.T) {
	client := newCORSClient()

	hit := corsServer("null", 0)
	defer hit.Close()
	got := probeOriginNullCORS(client, portOf(t, hit))
	if !got.Reached || !got.Reflected || !strings.EqualFold(got.ACAO, "null") {
		t.Errorf("null reflection: %+v", got)
	}

	star := corsServer("*", 0)
	defer star.Close()
	got = probeOriginNullCORS(client, portOf(t, star))
	if !got.Reached || got.Reflected || got.ACAO != "*" {
		t.Errorf("wildcard must not count as null reflection: %+v", got)
	}

	none := corsServer("", 0)
	defer none.Close()
	got = probeOriginNullCORS(client, portOf(t, none))
	if !got.Reached || got.Reflected || got.ACAO != "" {
		t.Errorf("no ACAO: %+v", got)
	}

	closed := httptest.NewServer(http.NotFoundHandler())
	p := portOf(t, closed)
	closed.Close()
	start := time.Now()
	got = probeOriginNullCORS(client, p)
	if got.Reached || got.Reflected || time.Since(start) > 3*time.Second {
		t.Errorf("closed port: %+v in %s", got, time.Since(start))
	}

	slow := corsServer("null", 3*time.Second)
	defer slow.Close()
	start = time.Now()
	got = probeOriginNullCORS(client, portOf(t, slow))
	if got.Reflected || time.Since(start) > 3*time.Second {
		t.Errorf("timeout should fail cleanly: %+v in %s", got, time.Since(start))
	}
}

func TestOriginNullCORSOnlyLoopback(t *testing.T) {
	var host, origin, method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, origin, method = r.Host, r.Header.Get("Origin"), r.Method
		w.Header().Set("Access-Control-Allow-Origin", "null")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	got := probeOriginNullCORS(newCORSClient(), portOf(t, srv))
	if !got.Reflected {
		t.Fatalf("expected reflection: %+v", got)
	}
	if method != http.MethodGet {
		t.Errorf("method = %s, want GET", method)
	}
	if origin != "null" {
		t.Errorf("Origin = %q", origin)
	}
	if !strings.HasPrefix(host, "127.0.0.1:") {
		t.Errorf("probe host = %q", host)
	}
}

func TestOriginNullCORSFindingAndNoProbe(t *testing.T) {
	home := t.TempDir()
	lsof := `COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
magnitude   601 demo    3u  IPv4 0x1      0t0  TCP 127.0.0.1:10100 (LISTEN)
`
	cfg := Config{Home: home, SysRoot: home, OS: "linux", Probe: true, Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return parseLsof(lsof), nil },
		Prober: func(int, []string) ProbeResult {
			return ProbeResult{Service: "magnitude", Version: "0.1.3", Reached: true}
		},
		CORSProbe: func(port int) CORSNullResult {
			if port != 10100 {
				t.Errorf("CORS probe port %d", port)
			}
			return CORSNullResult{Reached: true, Reflected: true, ACAO: "null", Path: "/health"}
		},
		NoDocker: true}
	r := Run(cfg)
	fs := find(r, "service.origin-null-cors")
	if len(fs) != 1 || fs[0].Severity != model.High || !strings.Contains(fs[0].Title, "Origin: null") {
		t.Errorf("cors finding: %+v", fs)
	}
	if n := len(find(r, "vuln.MAGNITUDE-001")); n != 1 {
		t.Errorf("magnitude vuln findings = %d", n)
	}
	if !strings.Contains(fs[0].Impact, "runBash") || !strings.Contains(fs[0].Impact, "0.1.4") {
		t.Errorf("Magnitude origin-null impact should keep Magnitude wording: %s", fs[0].Impact)
	}
	if !strings.Contains(strings.Join(fs[0].Remediation, "\n"), "0.1.4") {
		t.Errorf("Magnitude origin-null remediation should mention 0.1.4: %v", fs[0].Remediation)
	}

	cfg.Probe = false
	cfg.CORSProbe = func(int) CORSNullResult {
		t.Fatal("CORS probe ran with Probe=false")
		return CORSNullResult{}
	}
	r2 := Run(cfg)
	if len(find(r2, "service.origin-null-cors")) != 0 {
		t.Errorf("CORS finding with probes disabled: %v", rulesOf(r2))
	}
}

func TestOriginNullCORSTextOpenWebUIVersusMagnitude(t *testing.T) {
	home := t.TempDir()
	openWebUI := `COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
open-webui  701 demo    3u  IPv4 0x1      0t0  TCP 127.0.0.1:3000 (LISTEN)
`
	cfg := Config{Home: home, SysRoot: home, OS: "linux", Probe: true, Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return parseLsof(openWebUI), nil },
		Prober: func(int, []string) ProbeResult {
			return ProbeResult{Service: "open-webui", Version: "0.6.0", Reached: true}
		},
		CORSProbe: func(port int) CORSNullResult {
			if port != 3000 {
				t.Errorf("CORS probe port %d", port)
			}
			return CORSNullResult{Reached: true, Reflected: true, ACAO: "null", Path: "/"}
		},
		NoDocker: true}
	r := Run(cfg)
	fs := find(r, "service.origin-null-cors")
	if len(fs) != 1 {
		t.Fatalf("open webui cors finding: %+v", fs)
	}
	blob := fs[0].Impact + "\n" + fs[0].Fix + "\n" + strings.Join(fs[0].Remediation, "\n")
	if !strings.Contains(fs[0].Title, "Open WebUI") {
		t.Errorf("title: %s", fs[0].Title)
	}
	for _, banned := range []string{"Magnitude", "runBash", "0.1.4", "/rpc"} {
		if strings.Contains(blob, banned) {
			t.Errorf("Open WebUI origin-null text must not mention %q:\n%s", banned, blob)
		}
	}
	for _, want := range []string{"read responses from the local service", "rejects Origin: null", "127.0.0.1", "untrusted"} {
		if !strings.Contains(blob, want) {
			t.Errorf("Open WebUI origin-null text missing %q:\n%s", want, blob)
		}
	}

	magnitude := `COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
magnitude   601 demo    3u  IPv4 0x1      0t0  TCP 127.0.0.1:10100 (LISTEN)
`
	cfg.Listeners = func() ([]RawListener, error) { return parseLsof(magnitude), nil }
	cfg.Prober = func(int, []string) ProbeResult {
		return ProbeResult{Service: "magnitude", Version: "0.1.3", Reached: true}
	}
	cfg.CORSProbe = func(port int) CORSNullResult {
		return CORSNullResult{Reached: true, Reflected: true, ACAO: "null", Path: "/health"}
	}
	r2 := Run(cfg)
	ms := find(r2, "service.origin-null-cors")
	if len(ms) != 1 {
		t.Fatalf("magnitude cors finding: %+v", ms)
	}
	mblob := ms[0].Impact + "\n" + ms[0].Fix + "\n" + strings.Join(ms[0].Remediation, "\n")
	for _, want := range []string{"Magnitude CLI", "runBash", "0.1.4"} {
		if !strings.Contains(mblob, want) {
			t.Errorf("Magnitude origin-null text missing %q:\n%s", want, mblob)
		}
	}
}

func TestACAOReflectsNull(t *testing.T) {
	for acao, want := range map[string]bool{"null": true, "NULL": true, " null ": true, "*": false, "https://evil.example": false, "": false, "null.example": false} {
		if got := acaoReflectsNull(acao); got != want {
			t.Errorf("acaoReflectsNull(%q)=%v want %v", acao, got, want)
		}
	}
}
