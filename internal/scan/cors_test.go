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

func TestACAOReflectsNull(t *testing.T) {
	for acao, want := range map[string]bool{"null": true, "NULL": true, " null ": true, "*": false, "https://evil.example": false, "": false, "null.example": false} {
		if got := acaoReflectsNull(acao); got != want {
			t.Errorf("acaoReflectsNull(%q)=%v want %v", acao, got, want)
		}
	}
}
