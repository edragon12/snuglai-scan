package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"snuglai-scan/internal/model"
)

const corsRequestTimeout = 2 * time.Second

// CORSNullResult is what a loopback Origin: null probe learned about one port.
type CORSNullResult struct {
	Reached   bool   // something answered HTTP
	Reflected bool   // Access-Control-Allow-Origin is exactly null
	ACAO      string // raw Access-Control-Allow-Origin value, if any
	Path      string
	Trace     string
}

func newCORSClient() *http.Client {
	c := newProbeClient()
	c.Timeout = corsRequestTimeout
	return c
}

// probeOriginNullCORS sends a read-only GET to 127.0.0.1:<port> with Origin: null.
// It flags only an explicit Access-Control-Allow-Origin: null. A wildcard (*) is
// not treated as null reflection. Connection errors and timeouts are non-fatal.
func probeOriginNullCORS(client *http.Client, port int) CORSNullResult {
	if client == nil {
		client = newCORSClient()
	}
	ctx, cancel := context.WithTimeout(context.Background(), corsRequestTimeout)
	defer cancel()
	for _, path := range []string{"/health", "/"} {
		res := corsGET(ctx, client, port, path)
		if res.Trace != "" && !res.Reached && res.ACAO == "" && !res.Reflected {
			// connection error / timeout: do not try further paths
			return res
		}
		if res.Reflected || res.ACAO != "" {
			return res
		}
		if res.Reached && path == "/" {
			return res
		}
	}
	return CORSNullResult{}
}

func corsGET(ctx context.Context, client *http.Client, port int, path string) CORSNullResult {
	start := time.Now()
	url := "http://127.0.0.1:" + strconv.Itoa(port) + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return CORSNullResult{Trace: fmt.Sprintf("GET :%d%s Origin:null -> error: %s", port, path, err.Error())}
	}
	req.Header.Set("User-Agent", "snuglai-scan/"+Version+" (local audit probe)")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Origin", "null")
	resp, err := client.Do(req)
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg) > 60 {
			msg = msg[i+2:]
		}
		return CORSNullResult{Trace: fmt.Sprintf("GET :%d%s Origin:null -> error: %s (%d ms)", port, path, msg, time.Since(start).Milliseconds())}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	res := CORSNullResult{
		Reached:   true,
		ACAO:      acao,
		Reflected: acaoReflectsNull(acao),
		Path:      path,
		Trace:     fmt.Sprintf("GET :%d%s Origin:null -> HTTP %d ACAO=%q (%d ms)", port, path, resp.StatusCode, acao, time.Since(start).Milliseconds()),
	}
	return res
}

// acaoReflectsNull reports whether the ACAO header is the opaque origin "null".
// "*" is intentionally excluded: it is a different CORS policy and is already
// covered by the OLLAMA_ORIGINS=* hygiene check when that variable is set.
func acaoReflectsNull(acao string) bool {
	return strings.EqualFold(strings.TrimSpace(acao), "null")
}

func defaultCORSProbe(port int) CORSNullResult {
	return probeOriginNullCORS(newCORSClient(), port)
}

func (s *Scanner) checkOriginNullCORS(port int, def svcDef, li model.Listener) {
	probe := s.cfg.CORSProbe
	if probe == nil {
		// Tests that inject a fake Prober must not open real localhost sockets.
		if s.cfg.Prober != nil {
			return
		}
		probe = defaultCORSProbe
	}
	res := probe(port)
	if s.cfg.DebugProbe != nil && res.Trace != "" {
		s.cfg.DebugProbe(res.Trace)
	}
	if !res.Reached || !res.Reflected {
		return
	}
	name := def.Name
	if li.Confidence == "possible" {
		name = "possible " + name
	}
	impact, fix := originNullCORSText(def)
	s.add(model.Finding{
		Rule:     "service.origin-null-cors",
		Check:    "services",
		Severity: model.High,
		Title:    fmt.Sprintf("%s reflects Origin: null (CORS) on port %d", name, port),
		Path:     fmt.Sprintf("tcp/%d", port),
		Evidence: []string{
			fmt.Sprintf("GET http://127.0.0.1:%d%s with Origin: null", port, res.Path),
			"Access-Control-Allow-Origin: " + res.ACAO,
			"identification: " + li.Confidence,
			"the probe stayed on loopback and did not invoke any write or RPC method",
		},
		Impact: impact,
		Fix:    fix,
		Key:    fmt.Sprintf("cors-null|%d", port),
	})
}

func originNullIsMagnitude(def svcDef) bool {
	return def.ID == "magnitude" || strings.Contains(strings.ToLower(def.Name), "magnitude")
}

func originNullFindingIsMagnitude(f *model.Finding) bool {
	blob := strings.ToLower(f.Title + " " + strings.Join(f.Evidence, " "))
	return strings.Contains(blob, "magnitude")
}

func originNullCORSText(def svcDef) (impact, fix string) {
	if originNullIsMagnitude(def) {
		return "A web page can send Origin: null from a sandboxed iframe. If the local AI service reflects that origin, the page can read responses from the service. On Magnitude CLI before 0.1.4 this is enough to read /health and then call runBash via /rpc as the local user.",
			"Upgrade Magnitude CLI to 0.1.4 or later so it rejects Origin: null and file://, keep it bound to 127.0.0.1, and do not browse untrusted sites while the local service is running."
	}
	return "A web page can send Origin: null from a sandboxed iframe. If the local AI service reflects that origin, the page could read responses from the local service.",
		"Upgrade the service to a release that rejects Origin: null, keep it bound to 127.0.0.1, and avoid untrusted sites while the local service is running."
}

func originNullCORSRemediation(f *model.Finding) []string {
	confirm := "Confirm the finding with a loopback-only check: `curl -s -D - -o /dev/null -H \"Origin: null\" http://127.0.0.1:<port>/health` and look for `Access-Control-Allow-Origin: null`."
	keep := "Keep the service bound to 127.0.0.1 and stop it when you are not using it."
	if originNullFindingIsMagnitude(f) {
		return []string{
			confirm,
			"Upgrade Magnitude CLI to 0.1.4 or later so the local service rejects Origin: null and file://.",
			keep,
			"Until it is upgraded, avoid untrusted websites: a sandboxed iframe can send Origin: null, read /health, and call runBash via /rpc.",
		}
	}
	return []string{
		confirm,
		"Upgrade the local AI service to a release that rejects Origin: null.",
		keep,
		"Until it is upgraded, avoid untrusted websites: a page could read responses from the local service.",
	}
}
