package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

const planted = "sk-ant-api03-PLANTEDSECRETVALUE0123456789abcdef"

func sampleReport() *model.Report {
	r := &model.Report{
		Schema: "snuglai-scan/1", Tool: "snuglai-scan", Version: "0.3.0",
		Score: 42, Grade: "D",
		Counts: map[string]int{"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 3},
		Host:   model.Host{Hostname: "demo-laptop"},
		Findings: []model.Finding{
			{ID: "AIR-001", Severity: model.Critical, Title: "Possible tool-description poisoning in MCP server", Evidence: []string{"leaked " + planted}, Path: "~/.cursor/mcp.json"},
			{ID: "AIR-002", Severity: model.High, Title: "Plaintext AI API key", Evidence: []string{planted}, Path: "~/.env"},
			{ID: "AIR-003", Severity: model.Info, Title: "Ollama installed"},
		},
		BaselineDiff: &model.BaselineDiff{NewCount: 2, FixedCount: 1, UnchangedCount: 4, PreviousScore: 70, CurrentScore: 42, ScoreDelta: -28},
	}
	return r
}

func TestBuildSummaryOmitsSecretsAndEvidence(t *testing.T) {
	s := BuildSummary(sampleReport())
	blob, _ := json.Marshal(s)
	text := string(blob) + s.Text
	if strings.Contains(text, planted) || strings.Contains(text, planted[10:26]) {
		t.Fatalf("secret leaked into notification payload: %s", text)
	}
	if strings.Contains(text, "~/.env") || strings.Contains(text, "leaked") {
		t.Fatalf("evidence or path leaked into payload: %s", text)
	}
	for _, want := range []string{"demo-laptop", "42", "grade D", "Possible tool-description poisoning", "2 new"} {
		if !strings.Contains(s.Text, want) && !strings.Contains(string(blob), want) {
			t.Errorf("summary missing %q\n%s", want, s.Text)
		}
	}
	if s.Content != s.Text {
		t.Error("Discord content alias missing")
	}
}

func TestBuildSummaryIncludesUpdateNotice(t *testing.T) {
	notice := "Update available: v0.3.1 (current: v0.3.0) — run brew upgrade snuglai-scan or see Releases"
	s := BuildSummaryNotice(sampleReport(), notice)
	if s.UpdateNotice != notice {
		t.Fatalf("update_notice field: %q", s.UpdateNotice)
	}
	if !strings.Contains(s.Text, notice) {
		t.Fatalf("text missing update notice:\n%s", s.Text)
	}
	blob, _ := json.Marshal(s)
	if !strings.Contains(string(blob), `"update_notice"`) || strings.Contains(string(blob), planted) {
		t.Fatalf("payload: %s", blob)
	}
	plain := BuildSummary(sampleReport())
	if plain.UpdateNotice != "" || strings.Contains(plain.Text, "Update available") {
		t.Fatalf("default summary should omit update notice: %+v", plain)
	}
}

func TestNotifyOnChangeGating(t *testing.T) {
	r := sampleReport()
	if !ShouldSend(r, false) {
		t.Fatal("without --notify-on-change, always send")
	}
	if !ShouldSend(r, true) {
		t.Fatal("new findings should send")
	}
	r.BaselineDiff.NewCount = 0
	r.BaselineDiff.CurrentScore = 70
	r.BaselineDiff.PreviousScore = 70
	r.BaselineDiff.ScoreDelta = 0
	if ShouldSend(r, true) {
		t.Fatal("0 new and score unchanged should suppress")
	}
	r.BaselineDiff.CurrentScore = 80
	r.BaselineDiff.ScoreDelta = 10
	if ShouldSend(r, true) {
		t.Fatal("0 new and score improved should suppress")
	}
	r.BaselineDiff.CurrentScore = 60
	r.BaselineDiff.ScoreDelta = -10
	if !ShouldSend(r, true) {
		t.Fatal("score decrease should send")
	}
	r.BaselineDiff = nil
	if !ShouldSend(r, true) {
		t.Fatal("no baseline: cannot gate, should send")
	}
}

func TestSlackAndWebhookHTTPTest(t *testing.T) {
	var slackBody, hookBody []byte
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackBody, _ = io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("slack content-type %s", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(200)
	}))
	defer slack.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(204)
	}))
	defer hook.Close()

	rep := sampleReport()
	if err := Send(rep, Options{Slack: true, SlackURL: slack.URL, Webhook: true, WebhookURL: hook.URL}, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(slackBody), `"text"`) || !strings.Contains(string(slackBody), "demo-laptop") {
		t.Fatalf("slack body: %s", slackBody)
	}
	if strings.Contains(string(slackBody), planted) || strings.Contains(string(hookBody), planted) {
		t.Fatal("secret leaked over HTTP")
	}
	var payload Summary
	if err := json.Unmarshal(hookBody, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Host != "demo-laptop" || payload.Score != 42 || payload.Content == "" {
		t.Fatalf("webhook payload: %+v", payload)
	}
}

func TestSendHonorsOnChangeSkip(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(200)
	}))
	defer srv.Close()
	r := sampleReport()
	r.BaselineDiff.NewCount = 0
	r.BaselineDiff.CurrentScore = r.BaselineDiff.PreviousScore
	err := Send(r, Options{Slack: true, SlackURL: srv.URL, OnChange: true, UpdateNotice: "Update available: v0.3.1 (current: v0.3.0) — run brew upgrade snuglai-scan or see Releases"}, "")
	if !Skipped(err) {
		t.Fatalf("want skip, got %v", err)
	}
	if called {
		t.Fatal("suppressed notification still posted")
	}
}

func TestSendIncludesUpdateNoticeWhenDelivered(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	notice := "Update available: v0.3.1 (current: v0.3.0) — run brew upgrade snuglai-scan or see Releases"
	if err := Send(sampleReport(), Options{Webhook: true, WebhookURL: srv.URL, UpdateNotice: notice}, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), notice) {
		t.Fatalf("webhook missing update notice: %s", body)
	}
}

func TestMIMEEmailAssembly(t *testing.T) {
	dir := t.TempDir()
	html := filepath.Join(dir, "report.html")
	if err := os.WriteFile(html, []byte("<html><body>safe report</body></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	msg, err := BuildEmail("scan@example.com", "ops@example.com", "Snuglai AI Risk Audit", "Score: 42/100", html)
	if err != nil {
		t.Fatal(err)
	}
	s := string(msg)
	for _, want := range []string{
		"From: scan@example.com",
		"To: ops@example.com",
		"multipart/mixed",
		"Content-Type: text/plain",
		"Score: 42/100",
		"Content-Disposition: attachment",
		"report.html",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("MIME missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "SNUGLAI_SMTP_PASS") || strings.Contains(s, "super-secret") {
		t.Fatal("SMTP secret appeared in the assembled message")
	}
}

func TestResolveRequiresEnvFallbacks(t *testing.T) {
	_, err := Resolve(true, false, false, "", "", "", func(string) string { return "" })
	if err == nil {
		t.Fatal("slack without URL or env should fail")
	}
	o, err := Resolve(true, true, false, "", "", "", func(k string) string {
		switch k {
		case "SNUGLAI_SLACK_WEBHOOK":
			return "https://hooks.slack.com/x"
		case "SNUGLAI_WEBHOOK_URL":
			return "https://example.invalid/hook"
		}
		return ""
	})
	if err != nil || o.SlackURL == "" || o.WebhookURL == "" {
		t.Fatalf("env fallback: %+v %v", o, err)
	}
}
