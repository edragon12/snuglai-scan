package report

import (
	"encoding/json"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func TestHTMLEscapesExplanationAndLabelsLocalModel(t *testing.T) {
	r := &model.Report{
		Schema: "snuglai-scan/1", Tool: "snuglai-scan", Version: "0.3.4",
		Score: 50, Grade: "D",
		Counts: map[string]int{"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
		Findings: []model.Finding{{
			ID: "AIR-001", Severity: model.Critical, Title: "Example finding",
			Impact: "Something bad.", Fix: "Update the tool.",
			Remediation:      []string{"Update the tool to a fixed release."},
			Explanation:      `This is <script>alert(1)</script> & "quoted".`,
			ExplanationModel: `llama3.2:3b<script>`,
		}},
	}
	r.Host.Hostname = "demo"
	b, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	if !strings.Contains(html, "In plain English") {
		t.Fatal("missing In plain English box")
	}
	if !strings.Contains(html, "AI-written by a local model") {
		t.Fatal("missing AI-written label")
	}
	if !strings.Contains(html, "may be imperfect") {
		t.Fatal("missing imperfect warning")
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("explanation was not HTML-escaped")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("escaped explanation missing")
	}
	if strings.Contains(html, "llama3.2:3b<script>") {
		t.Fatal("model name was not HTML-escaped")
	}
	fixAt := strings.Index(html, "How to fix")
	plainAt := strings.Index(html, "In plain English")
	if fixAt < 0 || plainAt < 0 || plainAt < fixAt {
		t.Fatal("plain-English box must sit below the original fix steps")
	}
}

func TestHTMLAndJSONOmitExplanationByDefault(t *testing.T) {
	r := &model.Report{
		Schema: "snuglai-scan/1", Tool: "snuglai-scan", Version: "0.3.4",
		Score: 100, Grade: "A",
		Counts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		Findings: []model.Finding{{
			ID: "AIR-001", Severity: model.Low, Title: "Example",
			Impact: "Low.", Fix: "None.",
		}},
	}
	r.Host.Hostname = "demo"
	hb, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(hb), "In plain English") {
		t.Fatal("default HTML must not include the explanation box")
	}
	jb, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jb), `"explanation"`) {
		t.Fatalf("default JSON must omit explanation fields:\n%s", jb)
	}
	var decoded map[string]any
	if err := json.Unmarshal(jb, &decoded); err != nil {
		t.Fatal(err)
	}
}
