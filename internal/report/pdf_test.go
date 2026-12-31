package report

import (
	"bytes"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

// High-entropy fake key with no placeholder words, so redact.Scrub matches it.
const pdfPlanted = "sk-ant-api03-Zx9Qm2Lp7Vw4Nt8Rk1Ys6Hd3Bf0Jc5UeRw7"

func pdfSample() *model.Report {
	r := &model.Report{
		Schema: "snuglai-scan/1", Tool: "snuglai-scan", Version: "0.3.4",
		Score: 42, Grade: "D", StartedAt: "2026-12-31T09:00:00Z",
		Counts:     map[string]int{"critical": 1, "high": 1, "medium": 0, "low": 1, "info": 1},
		Client:     "Example Co",
		PreparedBy: "Snuglai",
		Findings: []model.Finding{
			{
				ID: "AIR-001", Severity: model.Critical, Title: "Plaintext AI API key",
				Path: "~/.env", Lines: []int{4},
				Evidence: []string{"OpenAI API key sk-ant-…(48 chars, sha256:deadbeef)", "leaked " + pdfPlanted},
				Impact:   "Anyone who can read the file can use the account.",
				Fix:      "Rotate the key and store it in a password manager.",
				Remediation: []string{
					"Revoke the exposed key in the provider console.",
					"Remove the key from ~/.env.",
				},
				Explanation:      "A live-looking key is sitting in a file. Replace it first.",
				ExplanationModel: "llama3.2:3b",
			},
			{
				ID: "AIR-002", Severity: model.High, Title: "Ollama is reachable beyond localhost",
				Path: "/etc/systemd/system/ollama.service", Evidence: []string{"OLLAMA_HOST=0.0.0.0"},
				Impact: "Anyone on the network can use the model.", Fix: "Bind Ollama to 127.0.0.1.",
			},
			{ID: "AIR-003", Severity: model.Info, Title: "Ollama installed", Path: "/usr/local/bin/ollama"},
		},
	}
	r.Host.Hostname = "demo-laptop"
	r.Host.OS = "linux"
	r.Host.Arch = "amd64"
	return r
}

func TestPDFContainsScoreFindingsAndExplain(t *testing.T) {
	b, err := PDF(pdfSample())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("%PDF")) {
		t.Fatalf("not a PDF: %q", b[:min(8, len(b))])
	}
	text := string(b)
	for _, want := range []string{
		"Snuglai AI Risk Audit",
		"Score: 42/100",
		"grade D",
		"Example Co",
		"demo-laptop",
		"Plaintext AI API key",
		"~/.env",
		"Why it matters",
		"How to fix",
		"Rotate the key",
		"In plain English",
		"A live-looking key is sitting in a file",
		"llama3.2:3b",
		"Ollama is reachable beyond localhost",
		"Secret values are never printed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("PDF missing %q", want)
		}
	}
}

func TestPDFOmitsPlantedSecret(t *testing.T) {
	b, err := PDF(pdfSample())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(pdfPlanted)) {
		t.Fatal("planted secret appeared in PDF bytes")
	}
	if len(pdfPlanted) >= 28 && bytes.Contains(b, []byte(pdfPlanted[10:26])) {
		t.Fatal("fragment of planted secret appeared in PDF bytes")
	}
	if !bytes.Contains(b, []byte("[REDACTED:anthropic]")) && !bytes.Contains(b, []byte("sha256:deadbeef")) {
		t.Fatal("expected redacted evidence to remain in the PDF")
	}
}

func TestPDFOmitsExplanationByDefault(t *testing.T) {
	r := pdfSample()
	r.Findings[0].Explanation = ""
	r.Findings[0].ExplanationModel = ""
	b, err := PDF(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("In plain English")) {
		t.Fatal("default PDF must not include the explanation box")
	}
}
