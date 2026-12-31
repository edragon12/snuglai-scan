package explain

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

const defaultHost = "127.0.0.1:11434"

// ResolveBaseURL turns an explain host flag or OLLAMA_HOST value into an
// http://loopback:port base URL. Empty input uses 127.0.0.1:11434.
// Non-loopback hosts are refused.
func ResolveBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultHost
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid Ollama host %q", raw)
	}
	if u.Scheme != "http" {
		return "", fmt.Errorf("Ollama host must use http on loopback, got %q", u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("Ollama host must not include credentials")
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("Ollama host %q is missing a hostname (refusing a bind-all address)", raw)
	}
	if !isLoopbackHost(host) {
		return "", fmt.Errorf("Ollama host %q is not loopback; --explain only talks to 127.0.0.1 or localhost", host)
	}
	port := u.Port()
	if port == "" {
		port = "11434"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
