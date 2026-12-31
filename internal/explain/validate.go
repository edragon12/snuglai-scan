package explain

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxExplainChars = 900
	maxExplainWords = 120
	minExplainChars = 40
)

var (
	urlRe     = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'` + "`" + `]+`)
	versionRe = regexp.MustCompile(`\b\d+\.\d+(?:\.\d+){0,3}\b`)
	pkgRe     = regexp.MustCompile(`@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+`)
	tickRe    = regexp.MustCompile("`([^`]+)`")
	cmdRe     = regexp.MustCompile(`(?i)\b(?:sudo|npm|npx|pnpm|yarn|pip3?|uvx?|brew|curl|wget|ollama|docker|systemctl|launchctl|chmod|chown|git|apt-get|apt|dnf|yum|powershell|pwsh)\b(?:\s+[^\s.]{1,40}){1,8}`)
)

// ValidateExplanation returns a cleaned explanation, or false if it must be discarded.
// Invented commands, version numbers, URLs, or package names that are not present
// in the finding's own fix or remediation text cause a discard. Length is capped.
func ValidateExplanation(text, allowed string) (string, bool) {
	clean, reason := ValidateExplanationReason(text, allowed)
	return clean, reason == ""
}

// ValidateExplanationReason is ValidateExplanation plus a short drop reason.
// The reason never includes model text or finding data.
func ValidateExplanationReason(text, allowed string) (string, string) {
	text = cleanModelText(text)
	if text == "" {
		return "", "model reply was empty"
	}
	if utf8.RuneCountInString(text) < minExplainChars {
		return "", "too short"
	}
	if utf8.RuneCountInString(text) > maxExplainChars || wordCount(text) > maxExplainWords {
		return "", "too long"
	}
	corpus := strings.ToLower(allowed)
	for _, tok := range extractedTokens(text) {
		if tok == "" {
			continue
		}
		if !strings.Contains(corpus, strings.ToLower(tok)) {
			return "", "mentioned something not in the fix text"
		}
	}
	return text, ""
}

func cleanModelText(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "explanation:") {
		s = strings.TrimSpace(s[len("explanation:"):])
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.Join(strings.Fields(s), " ")
	return s
}

func wordCount(s string) int {
	n := 0
	in := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			in = false
			continue
		}
		if !in {
			n++
			in = true
		}
	}
	return n
}

func extractedTokens(text string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		s = strings.TrimRight(s, ".,;:)")
		if s == "" || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	for _, m := range urlRe.FindAllString(text, -1) {
		add(m)
	}
	for _, m := range versionRe.FindAllString(text, -1) {
		add(m)
	}
	for _, m := range pkgRe.FindAllString(text, -1) {
		add(m)
	}
	for _, m := range tickRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range cmdRe.FindAllString(text, -1) {
		add(strings.TrimSpace(m))
	}
	return out
}
