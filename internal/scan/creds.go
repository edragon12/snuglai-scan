package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
)

// v0.2.4: long-lived cloud credentials on the endpoint. AI agents with file access (and any
// prompt injection steering them) can read these; long-lived tokens and over-permissioned
// service accounts are the usual root cause of AI-agent incidents.

var (
	awsKeyIDRe   = regexp.MustCompile(`(?i)^\s*aws_access_key_id\s*=\s*((?:AKIA)[A-Z0-9]{16})\s*$`)
	awsSecretRe  = regexp.MustCompile(`(?i)^\s*aws_secret_access_key\s*=\s*\S+`)
	awsSessionRe = regexp.MustCompile(`(?i)^\s*aws_session_token\s*=\s*\S+`)
	iniSection   = regexp.MustCompile(`^\s*\[\s*([^\]]+?)\s*\]\s*$`)
	keyJSONRe    = regexp.MustCompile(`(?i)(service[-_]?account|credential|gcp|gcloud|-sa[-_.]|_sa[-_.]|sa[-_]key|-[0-9a-f]{12}\.json$)`)
)

// isKeyJSONName reports whether a JSON file name suggests a cloud key file worth opening.
func isKeyJSONName(name string) bool {
	l := strings.ToLower(name)
	return strings.HasSuffix(l, ".json") && keyJSONRe.MatchString(l)
}

func (s *Scanner) checkCredentials() {
	s.checkAWSStaticKeys()
	s.checkServiceAccountKeys()
}

func (s *Scanner) checkAWSStaticKeys() {
	path := s.cfg.Env("AWS_SHARED_CREDENTIALS_FILE")
	if path == "" {
		path = s.home(".aws/credentials")
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return
	}
	b, err := s.readFileGuarded(path)
	if !s.readable(err) {
		return
	}
	type prof struct {
		keyID          string
		line           int
		secret, sessTk bool
	}
	profs := map[string]*prof{}
	var order []string
	cur := ""
	for i, ln := range strings.Split(string(b), "\n") {
		if m := iniSection.FindStringSubmatch(ln); m != nil {
			cur = m[1]
			continue
		}
		p := profs[cur]
		if p == nil {
			p = &prof{}
			profs[cur] = p
			order = append(order, cur)
		}
		if m := awsKeyIDRe.FindStringSubmatch(ln); m != nil {
			p.keyID, p.line = strings.ToUpper(m[1]), i+1
		}
		if awsSecretRe.MatchString(ln) {
			p.secret = true
		}
		if awsSessionRe.MatchString(ln) {
			p.sessTk = true
		}
	}
	var names, ev []string
	var lines []int
	for _, n := range order {
		p := profs[n]
		if p.keyID == "" || !p.secret || p.sessTk {
			continue // temporary (ASIA / session token) or incomplete profiles are fine
		}
		names = append(names, n)
		lines = append(lines, p.line)
		ev = append(ev, fmt.Sprintf("profile [%s]: long-term access key %s", n, redact.Fingerprint(p.keyID, "AKIA")))
	}
	if len(names) == 0 {
		return
	}
	sev, permEv := s.secretPerm(path)
	if sev == model.High {
		// world/group-readable or replaceable: keep High
	} else {
		sev = model.Medium
	}
	disp := s.display(path)
	ev = append(ev, "the secret access keys are never read into the report; key IDs are shown as fingerprints")
	ev = append(ev, permEv...)
	s.add(model.Finding{
		Rule: "cred.aws-static-key", Check: "credentials", Severity: sev,
		Title: fmt.Sprintf("Long-lived AWS access key(s) on disk (%d profile(s): %s)", len(names), strings.Join(limit(names, 5), ", ")),
		Path:  disp, Lines: lines, Evidence: ev,
		Impact: "Long-term IAM user keys (AKIA…) never expire. Any process running as you, including AI coding agents and anything a prompt injection steers them to do, can read this file and use the keys from anywhere until someone revokes them. Long-lived tokens and over-permissioned accounts are the usual root cause in AI-agent incidents.",
		Fix:    "Replace long-term keys with short-lived credentials (aws configure sso / IAM Identity Center, or aws-vault), deactivate and delete the old access keys in IAM, and keep AI agents away from ~/.aws.",
		Key:    "cred-aws|" + disp,
	})
}

type saKey struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
}

func (s *Scanner) checkServiceAccountKeys() {
	cands := map[string]bool{}
	for _, p := range s.walk.keyJSONs {
		cands[p] = true
	}
	if v := s.cfg.Env("GOOGLE_APPLICATION_CREDENTIALS"); v != "" {
		cands[v] = true
	}
	cands[s.home(".config/gcloud/application_default_credentials.json")] = true
	if m, err := filepath.Glob(s.home(".config/gcloud/legacy_credentials/*/adc.json")); err == nil {
		for _, p := range m {
			cands[p] = true
		}
	}
	paths := make([]string, 0, len(cands))
	for p := range cands {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if s.cancelled() {
			return
		}
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 || st.Size() == 0 {
			continue
		}
		b, err := s.readFileGuarded(p)
		if !s.readable(err) || !strings.Contains(string(b), "service_account") {
			continue
		}
		var k saKey
		if json.Unmarshal(b, &k) != nil || k.Type != "service_account" || !strings.Contains(k.PrivateKey, "PRIVATE KEY") {
			continue
		}
		sev, permEv := s.secretPerm(p)
		_ = sev // a private key file is High regardless; the modes are still reported
		disp := s.display(p)
		acct := k.ClientEmail
		if acct == "" {
			acct = "(no client_email)"
		}
		ev := []string{"service account: " + acct, "private key id: " + redact.Fingerprint(k.PrivateKeyID, ""), "the private key itself is never read into the report"}
		ev = append(ev, permEv...)
		s.add(model.Finding{
			Rule: "cred.gcp-service-account-key", Check: "credentials", Severity: model.High,
			Title: "Google Cloud service-account private key on disk",
			Path:  disp, Evidence: ev,
			Impact: "A service-account key file is a long-lived credential that works from anywhere until the key is deleted, and service accounts are often over-permissioned. AI agents with file access, or a prompt injection steering them, can read and exfiltrate it.",
			Fix:    "Delete the key in the Google Cloud console (IAM > Service accounts > Keys), delete this file, and use short-lived credentials instead (gcloud auth application-default login, service-account impersonation or workload identity).",
			Key:    "cred-gcp|" + disp + "|" + redact.ShortID(k.PrivateKeyID),
		})
	}
}
