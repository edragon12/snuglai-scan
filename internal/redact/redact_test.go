package redact

import (
	"math/rand"
	"strings"
	"testing"
)

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func rnd(r *rand.Rand, n int, set string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[r.Intn(len(set))]
	}
	return string(b)
}

func keys(r *rand.Rand) map[string]string {
	return map[string]string{
		"openai-proj": "sk-proj-" + rnd(r, 120, alnum+"_-"),
		"openai":      "sk-" + rnd(r, 48, alnum),
		"anthropic":   "sk-ant-api03-" + rnd(r, 93, alnum+"_-"),
		"huggingface": "hf_" + rnd(r, 37, alnum),
		"google-ai":   "AIza" + rnd(r, 35, alnum+"_-"),
		"groq":        "gsk_" + rnd(r, 52, alnum),
		"replicate":   "r8_" + rnd(r, 37, alnum),
		"xai":         "xai-" + rnd(r, 80, alnum),
		"perplexity":  "pplx-" + rnd(r, 48, alnum),
		"openrouter":  "sk-or-v1-" + rnd(r, 64, "0123456789abcdef"),
	}
}

func TestFindProviders(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for prov, k := range keys(r) {
		line := "export SOMETHING=" + k + " # trailing"
		ms := Find(line)
		if len(ms) != 1 {
			t.Fatalf("%s: want 1 match got %d", prov, len(ms))
		}
		if ms[0].Provider != strings.TrimSuffix(prov, "-proj") {
			t.Errorf("%s: provider = %s", prov, ms[0].Provider)
		}
		if strings.Contains(ms[0].Fingerprint, k) || len(ms[0].Fingerprint) > 60 {
			t.Errorf("%s: fingerprint leaks: %s", prov, ms[0].Fingerprint)
		}
		if !strings.HasPrefix(line[ms[0].Start:ms[0].End], ms[0].Prefix) {
			t.Errorf("%s: bad prefix", prov)
		}
	}
}

func TestContextPatterns(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	m := rnd(r, 32, alnum)
	c := rnd(r, 40, alnum)
	g := rnd(r, 30, alnum)
	if ms := Find("MISTRAL_API_KEY=" + m); len(ms) != 1 || ms[0].Provider != "mistral" {
		t.Errorf("mistral: %+v", ms)
	}
	if ms := Find(`CO_API_KEY: "` + c + `"`); len(ms) != 1 || ms[0].Provider != "cohere" {
		t.Errorf("cohere: %+v", ms)
	}
	if ms := Find("TOGETHER_API_KEY=" + g); len(ms) != 1 || ms[0].Provider != "generic-ai" {
		t.Errorf("generic: %+v", ms)
	}
	// specific pattern wins over the variable-name pattern (no double report)
	k := "sk-ant-api03-" + rnd(r, 93, alnum)
	if ms := Find("ANTHROPIC_API_KEY=" + k); len(ms) != 1 || ms[0].Provider != "anthropic" {
		t.Errorf("overlap: %+v", ms)
	}
}

func TestFalsePositives(t *testing.T) {
	for _, l := range []string{
		"OPENAI_API_KEY=your-api-key-here-xxxxxxxxxxxxxxxxxxxx",
		"export ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}",
		"sk-" + strings.Repeat("a", 48),
		"hf_" + strings.Repeat("1", 40),
		"the task-management-system-with-long-name-12345678901234567890",
		"OPENAI_API_KEY=sk-proj-REPLACE_ME_WITH_YOUR_REAL_KEY_1234567890abcdef",
		"short sk-abc",
	} {
		if ms := Find(l); len(ms) != 0 {
			t.Errorf("false positive on %q: %+v", l, ms)
		}
	}
}

func TestScrub(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for prov, k := range keys(r) {
		s := Scrub("curl -H 'x: " + k + "' and again " + k)
		if strings.Contains(s, k) || strings.Contains(s, k[:20]) {
			t.Errorf("%s not scrubbed: %s", prov, s)
		}
		if !strings.Contains(s, "[REDACTED:") {
			t.Errorf("%s: missing marker: %s", prov, s)
		}
	}
	s := Scrub("postgresql://admin:Sup3rS3cretPw@db.local:5432/x")
	if strings.Contains(s, "Sup3rS3cretPw") {
		t.Errorf("url creds leaked: %s", s)
	}
	s = Scrub("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789")
	if strings.Contains(s, "abcdefghijklmnopqrstuvwxyz") {
		t.Errorf("bearer leaked: %s", s)
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Fingerprint("sk-abcdef0123456789abcdef", "sk-")
	b := Fingerprint("sk-abcdef0123456789abcdef", "sk-")
	c := Fingerprint("sk-abcdef0123456789abcdeg", "sk-")
	if a != b || a == c {
		t.Errorf("fingerprint not stable/distinct: %s %s %s", a, b, c)
	}
	if strings.Contains(a, "abcdef0123") {
		t.Errorf("leak: %s", a)
	}
}

func TestSecretAssignment(t *testing.T) {
	yes := [][2]string{{"API_KEY", "a8Kd93kLmQ02xZpR7vNb"}, {"GITHUB_PERSONAL_ACCESS_TOKEN", "ghp_1234abcd5678EFGH"}, {"Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9abc"}, {"DB_PASSWORD", "hunter2hunter2!"}}
	no := [][2]string{{"API_KEY", "${API_KEY}"}, {"TOKEN", "${env:TOKEN}"}, {"API_KEY", "your-api-key"}, {"LOG_LEVEL", "debuglevel1234"}, {"TOKEN", "short"}, {"SECRET", "$MY_SECRET"}, {"AUTH_MODE", "basic"}, {"API_KEY", "op://vault/item/key"}}
	for _, kv := range yes {
		if !LooksLikeSecretAssignment(kv[0], kv[1]) {
			t.Errorf("should flag %v", kv)
		}
	}
	for _, kv := range no {
		if LooksLikeSecretAssignment(kv[0], kv[1]) {
			t.Errorf("should not flag %v", kv)
		}
	}
}

func TestLongLivedDevTokens(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	b64 := alnum + "/+"
	cases := []struct{ line, prov, secret string }{}
	for _, p := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
		s := p + rnd(r, 36, alnum)
		cases = append(cases, struct{ line, prov, secret string }{"https://u:" + s + "@github.com", "github", s})
	}
	fg := "github_pat_" + rnd(r, 82, alnum+"_")
	cases = append(cases, struct{ line, prov, secret string }{"GH_TOKEN=" + fg, "github", fg})
	aws := rnd(r, 40, b64)
	cases = append(cases, struct{ line, prov, secret string }{"AWS_SECRET_ACCESS_KEY=" + aws, "aws", aws})
	cases = append(cases, struct{ line, prov, secret string }{"aws_secret_access_key = " + aws, "aws", aws})
	for _, c := range cases {
		ms := Find(c.line)
		if len(ms) != 1 || ms[0].Provider != c.prov {
			t.Errorf("%q: got %+v", c.line[:12], ms)
			continue
		}
		if c.line[ms[0].Start:ms[0].End] != c.secret || strings.Contains(ms[0].Fingerprint, c.secret) {
			t.Errorf("%s: bad span or leaky fingerprint", c.prov)
		}
		if strings.Contains(Scrub(c.line), c.secret) {
			t.Errorf("%s: Scrub leaves the secret", c.prov)
		}
	}
	for _, neg := range []string{"ghp_short", "aws_secret_access_key = ${AWS_SECRET}", "aws_secret_access_key = " + rnd(r, 41, alnum), "the github_pat_ prefix"} {
		if ms := Find(neg); len(ms) != 0 {
			t.Errorf("false positive on %q: %+v", neg, ms)
		}
	}
}
