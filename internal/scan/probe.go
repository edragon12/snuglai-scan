package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ProbeResult is what a localhost probe learned about a listening port.
type ProbeResult struct {
	Service string   // service id confirmed ("" = not identified)
	Version string   // version string reported by the service, if any
	Reached bool     // something answered HTTP
	Trace   []string // one line per request, for troubleshooting
	Config  []byte   // optional identification document; callers must not print secrets from it
}

const (
	probeDialTimeout    = 1 * time.Second
	probeRequestTimeout = 3 * time.Second // Dockerised Python apps can take >1s on first request
	probePortBudget     = 8 * time.Second // hard cap per port across all requests
)

func newProbeClient() *http.Client {
	return &http.Client{
		Timeout: probeRequestTimeout,
		Transport: &http.Transport{
			Proxy:             nil, // never go through a proxy
			DialContext:       (&net.Dialer{Timeout: probeDialTimeout}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type prober struct {
	client *http.Client
	port   int
	ctx    context.Context
	trace  []string
	hit    bool
}

// get issues GET http://127.0.0.1:<port><path> (the host is hard-coded: probes never leave this machine).
func (p *prober) get(path string) (int, []byte) {
	start := time.Now()
	req, err := http.NewRequestWithContext(p.ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(p.port)+path, nil)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("User-Agent", "snuglai-scan/"+Version+" (local audit probe)")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := p.client.Do(req)
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg) > 60 {
			msg = msg[i+2:]
		}
		p.trace = append(p.trace, fmt.Sprintf("GET :%d%s -> error: %s (%d ms)", p.port, path, msg, time.Since(start).Milliseconds()))
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	p.hit = true
	p.trace = append(p.trace, fmt.Sprintf("GET :%d%s -> HTTP %d, %d bytes (%d ms)", p.port, path, resp.StatusCode, len(b), time.Since(start).Milliseconds()))
	return resp.StatusCode, b
}

func jsonObj(b []byte) map[string]any {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

// field walks nested objects and returns a string value ("" if absent or not a string).
func field(m map[string]any, path ...string) string {
	var v any = m
	for _, k := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = mm[k]
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func low(b []byte) string { return strings.ToLower(string(b)) }

// probeOne tries to identify service id on the port.
func (p *prober) probeOne(id string) (ProbeResult, bool) {
	ok := func(version string) (ProbeResult, bool) {
		return ProbeResult{Service: id, Version: version, Reached: true}, true
	}
	switch id {
	case "ollama":
		code, b := p.get("/")
		identified := code == 200 && strings.Contains(low(b), "ollama")
		if !identified {
			// Fallback: /api/tags is an Ollama-specific JSON listing.
			if c, tb := p.get("/api/tags"); c == 200 && hasKey(jsonObj(tb), "models") {
				identified = true
			}
		}
		_, vb := p.get("/api/version")
		vm := jsonObj(vb)
		if !identified && field(vm, "version") != "" && !hasKey(vm, "deployment_id") {
			// Last resort: on Ollama's own port, a bare {"version": ...} document is Ollama.
			identified = true
		}
		if identified {
			return ok(field(vm, "version"))
		}
	case "open-webui":
		// /api/version is cheap and unauthenticated. Open WebUI adds "deployment_id"; Ollama does not.
		_, vb := p.get("/api/version")
		vm := jsonObj(vb)
		if vm != nil && hasKey(vm, "deployment_id") && field(vm, "version") != "" {
			return ok(field(vm, "version"))
		}
		if c, b := p.get("/api/config"); c > 0 {
			m := jsonObj(b)
			if strings.Contains(strings.ToLower(field(m, "name")), "open webui") || (hasKey(m, "features") && hasKey(m, "onboarding")) {
				return ok(field(vm, "version"))
			}
		}
		if c, b := p.get("/manifest.json"); c == 200 && strings.Contains(strings.ToLower(field(jsonObj(b), "name")), "open webui") {
			return ok(field(vm, "version"))
		}
		if c, b := p.get("/"); c == 200 && strings.Contains(low(b), "open webui") {
			return ok(field(vm, "version"))
		}
	case "langflow":
		if c, b := p.get("/api/v1/version"); c > 0 {
			m := jsonObj(b)
			if strings.Contains(strings.ToLower(field(m, "package")), "langflow") || (field(m, "version") != "" && strings.Contains(low(b), "langflow")) {
				return ok(field(m, "version"))
			}
		}
		if c, b := p.get("/health_check"); c == 200 && strings.Contains(low(b), "chat") {
			return ok("")
		}
	case "comfyui":
		if c, b := p.get("/system_stats"); c > 0 && (strings.Contains(low(b), "comfyui") || strings.Contains(low(b), "comfy")) {
			m := jsonObj(b)
			return ok(field(m, "system", "comfyui_version"))
		}
	case "litellm":
		// /health/readiness is unauthenticated and reports litellm_version.
		if c, b := p.get("/health/readiness"); c > 0 {
			if m := jsonObj(b); hasKey(m, "litellm_version") {
				return ok(field(m, "litellm_version"))
			}
		}
		if c, b := p.get("/openapi.json"); c > 0 {
			if m := jsonObj(b); strings.Contains(strings.ToLower(field(m, "info", "title")), "litellm") {
				return ok(field(m, "info", "version"))
			}
		}
		if c, b := p.get("/health/liveliness"); c == 200 && strings.Contains(low(b), "alive") {
			return ok("")
		}
	case "lm-studio", "jan", "gpt4all", "vllm":
		if c, b := p.get("/v1/models"); c > 0 && strings.Contains(string(b), `"data"`) {
			v := ""
			if id == "vllm" {
				_, vb := p.get("/version")
				v = field(jsonObj(vb), "version")
			}
			return ok(v)
		}
	case "gradio":
		if c, b := p.get("/config"); c > 0 && strings.Contains(string(b), `"version"`) && strings.Contains(string(b), "components") {
			return ok(field(jsonObj(b), "version"))
		}
	case "magnitude":
		if c, b := p.get("/health"); c > 0 {
			m := jsonObj(b)
			if strings.Contains(strings.ToLower(field(m, "service")), "magnitude") || strings.Contains(low(b), "magnitude-acn") {
				return ok(field(m, "version"))
			}
		}
	case "dots-ocr-batch":
		if c, b := p.get("/config"); c > 0 && dotsOCRBatchBody(b) {
			return ok(field(jsonObj(b), "version"))
		}
		if c, b := p.get("/"); c == 200 && dotsOCRBatchBody(b) {
			return ok("")
		}
	case "llm-d-router":
		// pd-sidecar answers GET /health; require a process/container hint before
		// treating a generic health document as llm-d-router (see checkServices).
		if c, b := p.get("/health"); c == 200 && (strings.Contains(low(b), "llm-d") || strings.Contains(low(b), "pd-sidecar")) {
			return ok("")
		}
	case "vibe-kanban":
		if c, b := p.get("/api/info"); c > 0 && vibeKanbanBody(b) {
			return ok(vibeKanbanVersion(b))
		}
	case "ui-tars-mcp":
		// Identification only: GET, never POST, never a tools/call.
		if c, b := p.get("/"); c > 0 && uiTARSMCPBody(b) {
			return ok("")
		}
		if c, b := p.get("/mcp"); c > 0 && uiTARSMCPBody(b) {
			return ok("")
		}
		if c, b := p.get("/sse"); c > 0 && uiTARSMCPBody(b) {
			return ok("")
		}
	case "pulumi-mcp":
		// Identification only: GET, never POST, never a tools/call.
		if c, b := p.get("/"); c > 0 && pulumiMCPBody(b) {
			return ok("")
		}
		if c, b := p.get("/mcp"); c > 0 && pulumiMCPBody(b) {
			return ok("")
		}
		if c, b := p.get("/sse"); c > 0 && pulumiMCPBody(b) {
			return ok("")
		}
	case "librechat":
		// Identification only: unauthenticated GET. Never login or auth bypass.
		// Version is taken only when /api/config exposes a parseable version.
		if c, b := p.get("/api/config"); c > 0 && libreChatConfigBody(b) {
			r, found := ok(libreChatVersionFromConfig(b))
			if found {
				r.Config = b
			}
			return r, found
		}
		if c, b := p.get("/"); c == 200 && strings.Contains(low(b), "librechat") {
			return ok("")
		}
	case "kilo-cli":
		// Identification only: unauthenticated GET. Never send kilo:kilo or any
		// other credential, and never attempt a login.
		if c, b := p.get("/global/health"); c == 200 && kiloCLIBody(b) {
			return ok(kiloCLIVersionFromHealth(b))
		}
	case "guaardvark":
		// Identification only: unauthenticated GET of the public health/version
		// endpoints. Never send an API key and never call swarm or plugin routes.
		if c, b := p.get("/api/health"); c == 200 && guaardvarkHealthBody(b) {
			return ok(guaardvarkVersionFromHealth(b))
		}
		if c, b := p.get("/api/version"); c == 200 && guaardvarkHealthBody(b) {
			return ok(guaardvarkVersionFromHealth(b))
		}
		if c, b := p.get("/health"); c == 200 && guaardvarkHealthBody(b) {
			return ok(guaardvarkVersionFromHealth(b))
		}
	}
	return ProbeResult{}, false
}

func defaultProber(client *http.Client) func(port int, candidates []string) ProbeResult {
	return func(port int, candidates []string) ProbeResult {
		ctx, cancel := context.WithTimeout(context.Background(), probePortBudget)
		defer cancel()
		p := &prober{client: client, port: port, ctx: ctx}
		for _, id := range candidates {
			if r, found := p.probeOne(id); found {
				r.Trace = p.trace
				return r
			}
		}
		return ProbeResult{Reached: p.hit, Trace: p.trace}
	}
}
