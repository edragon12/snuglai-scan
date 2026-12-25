package scan

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"snuglai-scan/internal/model"
)

func portOf(t *testing.T, s *httptest.Server) int {
	t.Helper()
	u, _ := url.Parse(s.URL)
	p, _ := strconv.Atoi(u.Port())
	return p
}

// Handlers copy the real responses reported from a macOS machine.
func ollamaServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, "Ollama is running")
		case "/api/version":
			fmt.Fprint(w, `{"version":"0.40.16"}`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func openWebUIServer(slowConfig time.Duration, configStatus int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			w.Header().Set("content-type", "application/json")
			fmt.Fprint(w, `{"version":"0.13.3","deployment_id":""}`)
		case "/api/config":
			time.Sleep(slowConfig)
			w.WriteHeader(configStatus)
			fmt.Fprint(w, `{"detail":"Not authenticated"}`)
		default:
			w.Header().Set("content-type", "text/html")
			fmt.Fprint(w, "<html><title>Open WebUI</title></html>")
		}
	}))
}

func litellmServer(readinessStatus int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health/readiness":
			w.WriteHeader(readinessStatus)
			if readinessStatus == 200 {
				fmt.Fprint(w, `{"status":"healthy","db":"connected","cache":null,"litellm_version":"1.108.9","success_callbacks":[]}`)
			} else {
				fmt.Fprint(w, `{"error":"auth"}`)
			}
		case "/openapi.json":
			fmt.Fprint(w, `{"openapi":"3.1.0","info":{"title":"LiteLLM API - Getting Started","version":"1.108.9"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestProbeRealWorldResponses(t *testing.T) {
	probe := defaultProber(newProbeClient())

	o := ollamaServer()
	defer o.Close()
	if r := probe(portOf(t, o), []string{"ollama"}); r.Service != "ollama" || r.Version != "0.40.16" {
		t.Errorf("ollama: %+v", r)
	}

	// Open WebUI whose /api/config is slow (1.3s: would have blown the old 900 ms timeout) and unauthenticated-denied.
	w := openWebUIServer(1300*time.Millisecond, 401)
	defer w.Close()
	start := time.Now()
	if r := probe(portOf(t, w), []string{"open-webui"}); r.Service != "open-webui" || r.Version != "0.13.3" {
		t.Errorf("open-webui: %+v", r)
	}
	if time.Since(start) > 1*time.Second {
		t.Errorf("open-webui identification should not depend on the slow /api/config (took %s)", time.Since(start))
	}

	for _, st := range []int{200, 401} {
		l := litellmServer(st)
		if r := probe(portOf(t, l), []string{"litellm"}); r.Service != "litellm" || r.Version != "1.108.9" {
			t.Errorf("litellm (readiness %d): %+v", st, r)
		}
		l.Close()
	}
}

func TestProbeSlowFirstRequestStillWorks(t *testing.T) {
	// Ollama behind Docker Desktop can take >1 s on the first request.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		if r.URL.Path == "/api/version" {
			fmt.Fprint(w, `{"version":"0.40.16"}`)
			return
		}
		fmt.Fprint(w, "Ollama is running")
	}))
	defer srv.Close()
	r := defaultProber(newProbeClient())(portOf(t, srv), []string{"ollama"})
	if r.Service != "ollama" || r.Version != "0.40.16" {
		t.Errorf("slow ollama: %+v trace=%v", r, r.Trace)
	}
}

func TestProbeOllamaFallbackAndNegatives(t *testing.T) {
	// root message changed, but /api/tags still identifies Ollama
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			fmt.Fprint(w, `{"models":[]}`)
		case "/api/version":
			fmt.Fprint(w, `{"version":"0.5.1"}`)
		default:
			fmt.Fprint(w, "hello")
		}
	}))
	defer srv.Close()
	if r := defaultProber(newProbeClient())(portOf(t, srv), []string{"ollama"}); r.Service != "ollama" || r.Version != "0.5.1" {
		t.Errorf("tags fallback: %+v", r)
	}
	// root and /api/tags both unrecognisable, but /api/version answers with the bare Ollama document
	bare := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/version" {
			fmt.Fprint(w, `{"version":"0.40.16"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer bare.Close()
	if r := defaultProber(newProbeClient())(portOf(t, bare), []string{"ollama"}); r.Service != "ollama" || r.Version != "0.40.16" {
		t.Errorf("bare version fallback: %+v", r)
	}
	// An Ollama must not be mistaken for Open WebUI (no deployment_id)
	o := ollamaServer()
	defer o.Close()
	if r := defaultProber(newProbeClient())(portOf(t, o), []string{"open-webui"}); r.Service != "" || !r.Reached || len(r.Trace) == 0 {
		t.Errorf("ollama misidentified as open webui or no trace: %+v", r)
	}
	// unrelated web server on a candidate port
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>my blog</html>") }))
	defer plain.Close()
	if r := defaultProber(newProbeClient())(portOf(t, plain), []string{"open-webui", "litellm"}); r.Service != "" {
		t.Errorf("false identification: %+v", r)
	}
	// closed port returns quickly and unreached
	closed := httptest.NewServer(http.NotFoundHandler())
	p := portOf(t, closed)
	closed.Close()
	start := time.Now()
	if r := defaultProber(newProbeClient())(p, []string{"ollama"}); r.Reached || r.Service != "" || time.Since(start) > 2*time.Second {
		t.Errorf("closed port: %+v in %s", r, time.Since(start))
	}
}

func TestProbeOnlyTouchesLoopback(t *testing.T) {
	var seenHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seenHost = r.Host; fmt.Fprint(w, "x") }))
	defer srv.Close()
	defaultProber(newProbeClient())(portOf(t, srv), []string{"ollama"})
	if !strings.HasPrefix(seenHost, "127.0.0.1:") {
		t.Errorf("probe host = %q", seenHost)
	}
}

// End to end through Run(): Mac-style lsof output (Docker owns 3000/4000), real prober against fake services.
func TestMacScenario(t *testing.T) {
	o, w, l := ollamaServer(), openWebUIServer(50*time.Millisecond, 401), litellmServer(200)
	defer o.Close()
	defer w.Close()
	defer l.Close()
	real := defaultProber(newProbeClient())
	remap := map[int]int{11434: portOf(t, o), 3000: portOf(t, w), 4000: portOf(t, l)}
	lsof := `COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ollama      501 demo    3u  IPv4 0x1      0t0  TCP 127.0.0.1:11434 (LISTEN)
com.docke   777 demo   88u  IPv6 0x2      0t0  TCP *:3000 (LISTEN)
com.docke   777 demo   89u  IPv6 0x3      0t0  TCP *:4000 (LISTEN)
`
	ps := "ghcr.io/open-webui/open-webui:main|open-webui|0.0.0.0:3000->8080/tcp, [::]:3000->8080/tcp\n" +
		"ghcr.io/berriai/litellm-database:v1.108.9|litellm|0.0.0.0:4000->4000/tcp\n" +
		"postgres:16|db|5432/tcp\n"
	home := t.TempDir()
	var traces []string
	cfg := Config{Home: home, SysRoot: home, OS: "darwin", Probe: true, Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return parseLsof(lsof), nil },
		Docker:    func() (string, error) { return ps, nil },
		Prober: func(port int, c []string) ProbeResult {
			return real(remap[port], c)
		},
		DebugProbe: func(s string) { traces = append(traces, s) }}
	r := Run(cfg)

	got := map[int]model.Listener{}
	for _, li := range r.Inventory.Listeners {
		got[li.Port] = li
	}
	if li := got[11434]; li.Version != "0.40.16" || li.Confidence != "confirmed" || li.Scope != "loopback" {
		t.Errorf("ollama listener: %+v", li)
	}
	if li := got[3000]; li.Version != "0.13.3" || li.Confidence != "confirmed" || li.Service != "Open WebUI" {
		t.Errorf("open webui listener: %+v", li)
	}
	if li := got[4000]; li.Version != "1.108.9" || li.Confidence != "confirmed" || li.Service != "LiteLLM proxy" {
		t.Errorf("litellm listener: %+v", li)
	}
	if len(traces) == 0 {
		t.Errorf("debug probe trace is empty")
	}
	// floating tag finding only for :main, not for the pinned litellm tag; postgres ignored
	fl := find(r, "docker.floating-tag")
	if len(fl) != 1 || !strings.Contains(fl[0].Title, "open-webui:main") || fl[0].Severity != model.Low {
		t.Errorf("floating tag findings: %+v", fl)
	}
	if len(find(r, "docker.ai-image")) != 1 || len(r.Inventory.Containers) != 2 {
		t.Errorf("containers: %+v", r.Inventory.Containers)
	}
	// LiteLLM 1.108.9 is affected by LITELLM-002 (CVE-2026-145675, 1.108.x before 1.108.13); nothing else is vulnerable per the table
	var vuln []string
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Rule, "vuln.") {
			vuln = append(vuln, f.Rule)
		}
	}
	if strings.Join(vuln, ",") != "vuln.LITELLM-002" {
		t.Errorf("vuln findings: %v", vuln)
	}
	// Open WebUI on 0.0.0.0 (Docker default) is reported as exposed, Medium
	has(t, r, "service.open-webui", "exposed beyond localhost", model.Medium)

	// Same scenario with probes off: containers still give a 'likely' identification
	cfg.Probe = false
	r2 := Run(cfg)
	has(t, r2, "service.open-webui", "exposed beyond localhost", model.Medium)
	for _, li := range r2.Inventory.Listeners {
		if li.Port == 3000 && li.Confidence != "likely" {
			t.Errorf("container-based identification: %+v", li)
		}
	}
}

func TestFloatingTags(t *testing.T) {
	for ref, want := range map[string]bool{
		"ghcr.io/open-webui/open-webui:main": true, "ollama/ollama": true, "ollama/ollama:latest": true, "x/y:nightly": true,
		"x/y:main-slim": true, "x/y:cuda": true, "x/y:stable": true,
		"ghcr.io/berriai/litellm-database:v1.108.9": false, "ollama/ollama:0.5.1": false, "x/y:0.5.1-cuda": false,
		"registry:5000/x/y:v2": false, "x/y@sha256:" + strings.Repeat("a", 64): false, "x/y:main@sha256:" + strings.Repeat("a", 64): false,
	} {
		repo, tag, dig := splitImage(ref)
		if got := IsFloatingTag(tag, dig); got != want {
			t.Errorf("%s (repo=%s tag=%q digest=%q) floating=%v want %v", ref, repo, tag, dig, got, want)
		}
	}
	if repo, tag, _ := splitImage("registry:5000/x/y"); repo != "registry:5000/x/y" || tag != "" {
		t.Errorf("registry port parsed as tag: %s %s", repo, tag)
	}
}

func TestComposeFileFloating(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, "stack"), 0o755)
	os.WriteFile(filepath.Join(home, "stack", "compose.yaml"), []byte("services:\n  llm:\n    image: ollama/ollama:latest\n    ports: [\"11434:11434\"]\n  ui:\n    image: \"ghcr.io/open-webui/open-webui:v0.13.3\"\n  db:\n    image: postgres:16\n  x:\n    image: ${CUSTOM_IMAGE}\n"), 0o644)
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" }, NoDocker: true,
		Listeners: func() ([]RawListener, error) { return nil, nil }})
	fl := find(r, "docker.floating-tag")
	if len(fl) != 1 || !strings.Contains(fl[0].Title, "ollama/ollama:latest") || !strings.Contains(strings.Join(fl[0].Evidence, " "), "stack/compose.yaml") {
		t.Errorf("compose floating: %+v", fl)
	}
	if len(r.Inventory.Containers) != 2 {
		t.Errorf("containers: %+v", r.Inventory.Containers)
	}
	// version from pinned compose tag feeds the vuln table (open-webui 0.13.3 is fine)
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Rule, "vuln.") {
			t.Errorf("unexpected vuln %s", f.Title)
		}
	}
}

func TestContainerTagVersionFeedsVulnCheck(t *testing.T) {
	home := t.TempDir()
	r := Run(Config{Home: home, SysRoot: home, OS: "linux", Env: func(string) string { return "" },
		Listeners: func() ([]RawListener, error) { return nil, nil },
		Docker:    func() (string, error) { return "langflowai/langflow:1.2.0|lf|0.0.0.0:7860->7860/tcp\n", nil }})
	if len(find(r, "vuln.LANGFLOW-001")) != 1 {
		t.Errorf("container tag version not checked: %v", rulesOf(r))
	}
}
