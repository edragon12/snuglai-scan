package explain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	tagsPath   = "/api/tags"
	chatPath   = "/api/chat"
	maxBody    = 1 << 20
	numPredict = 300
)

type ollamaClient struct {
	base   string
	client *http.Client
}

type tagsResponse struct {
	Models []struct {
		Name  string `json:"name"`
		Model string `json:"model"`
	} `json:"models"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Stream   bool          `json:"stream"`
	Think    *bool         `json:"think,omitempty"`
	Messages []chatMessage `json:"messages"`
	Options  chatOptions   `json:"options"`
}

type chatMessage struct {
	Role     string `json:"role"`
	Content  string `json:"content"`
	Thinking string `json:"thinking,omitempty"`
}

type chatOptions struct {
	Temperature float64 `json:"temperature"`
	NumPredict  int     `json:"num_predict"`
}

type chatResponse struct {
	Message    chatMessage `json:"message"`
	DoneReason string      `json:"done_reason"`
	Error      string      `json:"error"`
}

// dropError is a short, finding-free reason suitable for the single stderr note.
type dropError struct {
	reason string
}

func (e dropError) Error() string { return e.reason }

func dropReason(err error) string {
	if err == nil {
		return ""
	}
	var d dropError
	if errors.As(err, &d) && d.reason != "" {
		return d.reason
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "timed out"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") {
		return "timed out"
	}
	return "Ollama request failed"
}

func newOllamaClient(base string, timeout time.Duration) *ollamaClient {
	dialer := &net.Dialer{Timeout: timeout}
	return &ollamaClient{
		base: strings.TrimRight(base, "/"),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					host, port, err := net.SplitHostPort(addr)
					if err != nil {
						return nil, err
					}
					if ip := net.ParseIP(host); ip != nil {
						if !ip.IsLoopback() {
							return nil, fmt.Errorf("refusing non-loopback address %s", ip)
						}
						return dialer.DialContext(ctx, network, addr)
					}
					ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
					if err != nil {
						return nil, err
					}
					if len(ips) == 0 {
						return nil, fmt.Errorf("no addresses for %s", host)
					}
					for _, ip := range ips {
						if !ip.IP.IsLoopback() {
							return nil, fmt.Errorf("refusing non-loopback address %s for %s", ip.IP, host)
						}
					}
					return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
				},
				DisableKeepAlives: true,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return fmt.Errorf("refusing redirect from Ollama")
			},
		},
	}
}

func (c *ollamaClient) listModels(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+tagsPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Ollama /api/tags returned HTTP %d", resp.StatusCode)
	}
	var tags tagsResponse
	if err := json.Unmarshal(body, &tags); err != nil {
		return nil, fmt.Errorf("Ollama /api/tags: %v", err)
	}
	var names []string
	for _, m := range tags.Models {
		n := strings.TrimSpace(m.Name)
		if n == "" {
			n = strings.TrimSpace(m.Model)
		}
		if n != "" {
			names = append(names, n)
		}
	}
	return names, nil
}

func (c *ollamaClient) chat(ctx context.Context, model string, p Prompt) (string, error) {
	text, err := c.chatOnce(ctx, model, p, true)
	if err != nil && thinkRejected(err) {
		return c.chatOnce(ctx, model, p, false)
	}
	return text, err
}

type thinkRejectedError struct {
	err error
}

func (e thinkRejectedError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return "Ollama rejected think"
}

func thinkRejected(err error) bool {
	var t thinkRejectedError
	return errors.As(err, &t)
}

func mentionsThink(s string) bool {
	return strings.Contains(strings.ToLower(s), "think")
}

func (c *ollamaClient) chatOnce(ctx context.Context, model string, p Prompt, sendThink bool) (string, error) {
	reqBody := chatRequest{
		Model:  model,
		Stream: false,
		Messages: []chatMessage{
			{Role: "system", Content: p.System},
			{Role: "user", Content: p.User},
		},
		Options: chatOptions{Temperature: 0.2, NumPredict: numPredict},
	}
	if sendThink {
		off := false
		reqBody.Think = &off
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+chatPath, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		httpErr := fmt.Errorf("Ollama /api/chat returned HTTP %d", resp.StatusCode)
		if sendThink && mentionsThink(string(body)) {
			return "", thinkRejectedError{err: httpErr}
		}
		return "", httpErr
	}
	var out chatResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("Ollama /api/chat: %v", err)
	}
	if out.Error != "" {
		apiErr := fmt.Errorf("Ollama: %s", out.Error)
		if sendThink && mentionsThink(out.Error) {
			return "", thinkRejectedError{err: apiErr}
		}
		return "", apiErr
	}
	content := strings.TrimSpace(out.Message.Content)
	if content == "" {
		if strings.TrimSpace(out.Message.Thinking) != "" || strings.EqualFold(out.DoneReason, "length") {
			return "", dropError{reason: "model reply was empty (thinking used the token limit)"}
		}
		return "", dropError{reason: "model reply was empty"}
	}
	return out.Message.Content, nil
}

// preferredModels is the order used when --explain-model is omitted.
var preferredModels = []string{
	"llama3.2:3b",
	"llama3.2:1b",
	"qwen2.5:3b",
	"qwen2.5:1.5b",
	"qwen2.5:7b",
	"phi3:mini",
	"gemma2:2b",
	"gemma3:1b",
	"mistral:7b",
	"llama3.1:8b",
	"llama3.2",
	"qwen2.5",
}

func pickModel(installed []string, want string) (string, error) {
	if len(installed) == 0 {
		return "", fmt.Errorf("Ollama has no installed models")
	}
	if want != "" {
		for _, n := range installed {
			if strings.EqualFold(n, want) {
				return n, nil
			}
		}
		// Allow "llama3.2" to match "llama3.2:3b" only when the user asked for that tag-less name
		// and exactly one installed model has that prefix.
		var hits []string
		prefix := strings.ToLower(want)
		for _, n := range installed {
			ln := strings.ToLower(n)
			if ln == prefix || strings.HasPrefix(ln, prefix+":") {
				hits = append(hits, n)
			}
		}
		if len(hits) == 1 {
			return hits[0], nil
		}
		return "", fmt.Errorf("model %q is not installed in local Ollama", want)
	}
	lower := map[string]string{}
	for _, n := range installed {
		lower[strings.ToLower(n)] = n
	}
	for _, pref := range preferredModels {
		if n, ok := lower[pref]; ok {
			return n, nil
		}
		for _, n := range installed {
			ln := strings.ToLower(n)
			if ln == pref || strings.HasPrefix(ln, pref+":") {
				return n, nil
			}
		}
	}
	return installed[0], nil
}
