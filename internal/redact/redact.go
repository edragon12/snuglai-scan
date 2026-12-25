// Package redact finds AI/API secrets in text and describes them WITHOUT ever
// returning the secret value. Callers only get a type, a vendor prefix, a length
// and a short SHA-256 fingerprint.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

type pattern struct {
	Name     string // human readable, e.g. "OpenAI API key"
	Provider string // short id, e.g. "openai"
	Re       *regexp.Regexp
	Group    int            // capture group holding the secret (0 = whole match)
	Prefix   *regexp.Regexp // applied to the secret to extract the safe vendor prefix
	MinEnt   float64        // minimum Shannon entropy (bits/char); 0 disables
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// Order matters: specific patterns first; context patterns last so that
// overlapping spans are attributed to the most specific provider.
var patterns = []pattern{
	{"Anthropic API key", "anthropic", rx(`\bsk-ant-[A-Za-z0-9_\-]{24,}`), 0, rx(`^sk-ant-(?:api\d+-|admin\d+-)?`), 3.0},
	{"OpenRouter API key", "openrouter", rx(`\bsk-or-v1-[a-f0-9]{48,}`), 0, rx(`^sk-or-v1-`), 3.0},
	{"OpenAI API key", "openai", rx(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,}`), 0, rx(`^sk-(?:proj|svcacct|admin)-`), 3.0},
	{"OpenAI API key", "openai", rx(`\bsk-[A-Za-z0-9]{32,}\b`), 0, rx(`^sk-`), 3.0},
	{"Hugging Face token", "huggingface", rx(`\bhf_[A-Za-z0-9]{30,}\b`), 0, rx(`^hf_`), 3.0},
	{"Google AI (Gemini/AI Studio) API key", "google-ai", rx(`\bAIza[0-9A-Za-z_\-]{35}`), 0, rx(`^AIza`), 3.0},
	{"Groq API key", "groq", rx(`\bgsk_[A-Za-z0-9]{40,}`), 0, rx(`^gsk_`), 3.0},
	{"Replicate API token", "replicate", rx(`\br8_[A-Za-z0-9]{30,}`), 0, rx(`^r8_`), 3.0},
	{"xAI API key", "xai", rx(`\bxai-[A-Za-z0-9]{40,}`), 0, rx(`^xai-`), 3.0},
	{"Perplexity API key", "perplexity", rx(`\bpplx-[A-Za-z0-9]{32,}`), 0, rx(`^pplx-`), 3.0},
	// v0.2.4: long-lived developer tokens that AI agents with file access can pick up.
	{"GitHub token", "github", rx(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), 0, rx(`^gh[pousr]_`), 3.0},
	{"GitHub fine-grained token", "github", rx(`\bgithub_pat_[A-Za-z0-9_]{50,}`), 0, rx(`^github_pat_`), 3.0},
	{"AWS secret access key", "aws", rx(`(?i)\baws_secret_access_key["']?\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)`), 1, nil, 3.0},
	// Context patterns: the provider has no distinctive prefix, so we require the variable name.
	{"Mistral API key", "mistral", rx(`(?i)\bMISTRAL[A-Z_]*(?:KEY|TOKEN)["']?\s*[=:]\s*["']?([A-Za-z0-9]{32})\b`), 1, nil, 3.0},
	{"Cohere API key", "cohere", rx(`(?i)\bCO(?:HERE)?_?API_?KEY["']?\s*[=:]\s*["']?([A-Za-z0-9]{40})\b`), 1, nil, 3.0},
	{"AI API key (matched by variable name)", "generic-ai", rx(`(?i)\b(?:AZURE_OPENAI_API_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GROQ_API_KEY|XAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|HF_TOKEN|HUGGING_?FACE_[A-Z_]*TOKEN|TOGETHER_API_KEY|DEEPSEEK_API_KEY|FIREWORKS_API_KEY|OPENROUTER_API_KEY|PERPLEXITY_API_KEY)["']?\s*[=:]\s*["']?([A-Za-z0-9_\-]{20,})`), 1, nil, 3.0},
}

// Match describes one detected secret. It deliberately has no field for the value.
type Match struct {
	Name        string
	Provider    string
	Start, End  int    // byte span of the secret value within the scanned line
	Prefix      string // safe vendor prefix such as "sk-ant-"
	Length      int
	Fingerprint string // "sk-ant-…(108 chars, sha256:1a2b3c4d)"
	ID          string // short sha256 prefix only, for de-duplication
}

var placeholderWords = []string{
	"your", "xxxx", "example", "placeholder", "changeme", "change_me", "replace", "insert", "dummy",
	"fake", "sample", "redacted", "<", ">", "...", "****", "todo", "abcdef", "123456", "secret_here", "key_here", "token_here",
}

// Entropy returns Shannon entropy in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	cnt := map[rune]int{}
	n := 0
	for _, r := range s {
		cnt[r]++
		n++
	}
	var e float64
	for _, c := range cnt {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

// IsPlaceholder reports whether a value is clearly a documentation placeholder.
func IsPlaceholder(v string) bool {
	l := strings.ToLower(v)
	for _, w := range placeholderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func sum(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])[:8]
}

// Fingerprint describes a value without revealing it.
func Fingerprint(value, prefix string) string {
	if prefix != "" {
		return fmt.Sprintf("%s…(%d chars, sha256:%s)", prefix, len(value), sum(value))
	}
	return fmt.Sprintf("[redacted %d chars, sha256:%s]", len(value), sum(value))
}

// Find returns all secrets found in line. The secret values are never returned.
func Find(line string) []Match {
	if len(line) < 12 || len(line) > 1<<20 {
		return nil
	}
	var out []Match
	for _, p := range patterns {
		for _, loc := range p.Re.FindAllStringSubmatchIndex(line, -1) {
			s, e := loc[0], loc[1]
			if p.Group > 0 {
				s, e = loc[2*p.Group], loc[2*p.Group+1]
				if s < 0 {
					continue
				}
			}
			overlap := false
			for _, m := range out {
				if s < m.End && e > m.Start {
					overlap = true
					break
				}
			}
			if overlap {
				continue
			}
			val := line[s:e]
			if IsPlaceholder(val) || (p.MinEnt > 0 && Entropy(val) < p.MinEnt) {
				continue
			}
			prefix := ""
			if p.Prefix != nil {
				prefix = p.Prefix.FindString(val)
			}
			out = append(out, Match{
				Name: p.Name, Provider: p.Provider, Start: s, End: e, Prefix: prefix,
				Length: len(val), Fingerprint: Fingerprint(val, prefix), ID: sum(val),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

var (
	urlCreds = rx(`(?i)([a-z][a-z0-9+.\-]*://[^\s:/@"']+):([^\s@/"']{3,})@`)
	bearer   = rx(`(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/\-]{20,}=*)`)
	hexish   = rx(`\b[A-Fa-f0-9]{40,}\b`)
)

// Scrub removes anything that looks like a secret from s. It is applied to every
// string that reaches a report as a last line of defence.
func Scrub(s string) string {
	if s == "" {
		return s
	}
	for _, m := range reverse(Find(s)) {
		s = s[:m.Start] + "[REDACTED:" + m.Provider + "]" + s[m.End:]
	}
	s = urlCreds.ReplaceAllString(s, "$1:[REDACTED]@")
	s = bearer.ReplaceAllString(s, "$1 [REDACTED]")
	s = hexish.ReplaceAllString(s, "[REDACTED:hex]")
	return s
}

func reverse(m []Match) []Match {
	r := make([]Match, len(m))
	for i := range m {
		r[len(m)-1-i] = m[i]
	}
	return r
}

var (
	secretName = rx(`(?i)(api[_\-]?key|apikey|token|secret|passw(or)?d|passwd|auth|bearer|credential|private[_\-]?key|access[_\-]?key|client[_\-]?secret|pat\b)`)
	envRef     = rx(`^\s*(\$\{?[A-Za-z_]|%[A-Za-z_]+%|\{\{|\$\(|\$\{(env|input|secret):|op://|keychain:)`)
)

// LooksLikeSecretAssignment decides whether key=value in a config (for example an
// MCP "env" block) is a plaintext secret rather than an env reference or placeholder.
func LooksLikeSecretAssignment(name, value string) bool {
	v := strings.TrimSpace(value)
	if len(v) < 8 || !secretName.MatchString(name) {
		return false
	}
	if envRef.MatchString(v) || IsPlaceholder(v) {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "none", "null", "undefined", "required":
		return false
	}
	// Plain words (e.g. "basic", "oauth") are not secrets.
	if len(v) < 12 && Entropy(v) < 2.5 {
		return false
	}
	return true
}

// ShortID returns the 8-hex-char SHA-256 prefix used in fingerprints.
func ShortID(value string) string { return sum(value) }

// HasURLCreds reports whether s contains scheme://user:password@host.
func HasURLCreds(s string) bool {
	m := urlCreds.FindStringSubmatch(s)
	return m != nil && !envRef.MatchString(m[2]) && !IsPlaceholder(m[2])
}
