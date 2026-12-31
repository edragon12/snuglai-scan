package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractPDFArgs(t *testing.T) {
	rest, p := extractPDFArgs([]string{"--out", "r", "--pdf", "report.pdf", "--slack-pdf"})
	if strings.Join(rest, " ") != "--out r" {
		t.Fatalf("rest: %v", rest)
	}
	if !p.set || p.path != "report.pdf" || p.beside || !p.slackPDF {
		t.Fatalf("%+v", p)
	}
	_, p = extractPDFArgs([]string{"--pdf", "--notify-on-change"})
	if !p.set || !p.beside || p.path != "" {
		t.Fatalf("bare --pdf: %+v", p)
	}
	_, p = extractPDFArgs([]string{"--pdf=out/audit.pdf"})
	if !p.set || p.path != "out/audit.pdf" || p.beside {
		t.Fatalf("--pdf= path: %+v", p)
	}
}

func TestExtractNotifyArgs(t *testing.T) {
	rest, n := extractNotifyArgs([]string{"--out", "r", "--notify-slack", "https://hooks.slack.com/x", "--notify-on-change", "--email-to", "ops@example.com", "--notify-email"})
	if strings.Join(rest, " ") != "--out r" {
		t.Fatalf("rest: %v", rest)
	}
	if !n.slackSet || n.slackURL != "https://hooks.slack.com/x" || !n.onChange || !n.email || n.emailTo != "ops@example.com" {
		t.Fatalf("%+v", n)
	}
	_, n = extractNotifyArgs([]string{"--notify-webhook"})
	if !n.webhookSet || n.webhookURL != "" {
		t.Fatalf("bare webhook flag: %+v", n)
	}
}

func TestHelpMentionsOfflineAndCommands(t *testing.T) {
	if os.Getenv("SNUGLAI_HELP_TEST_CHILD") == "1" {
		os.Args = []string{"snuglai-scan", "--help"}
		os.Exit(run())
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelpMentionsOfflineAndCommands$")
	cmd.Env = append(os.Environ(), "SNUGLAI_HELP_TEST_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--help: %v\n%s", err, out)
	}
	for _, want := range []string{
		"100% offline",
		"schedule install|status|remove|run",
		"check-update",
		"--notify-slack",
		"--pdf",
		"--slack-pdf",
		"-explain",
		"-explain-model",
		"-explain-host",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("--help missing %q\n%s", want, out)
		}
	}
}

func TestDefaultScanJSONOmitsExplanation(t *testing.T) {
	if os.Getenv("SNUGLAI_EXPLAIN_DEFAULT_CHILD") == "1" {
		os.Args = []string{"snuglai-scan", "--home", os.Getenv("SNUGLAI_EXPLAIN_HOME"), "--sysroot", os.Getenv("SNUGLAI_EXPLAIN_SYSROOT"), "--no-probe", "--json-only", "--quiet", "--out", os.Getenv("SNUGLAI_EXPLAIN_OUT")}
		os.Exit(run())
	}
	home := t.TempDir()
	sys := t.TempDir()
	out := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDefaultScanJSONOmitsExplanation$")
	cmd.Env = append(os.Environ(),
		"SNUGLAI_EXPLAIN_DEFAULT_CHILD=1",
		"SNUGLAI_EXPLAIN_HOME="+home,
		"SNUGLAI_EXPLAIN_SYSROOT="+sys,
		"SNUGLAI_EXPLAIN_OUT="+out,
		"OLLAMA_HOST=8.8.8.8:11434",
	)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("default scan: %v\n%s", err, b)
	}
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var jsonPath string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			jsonPath = filepath.Join(out, e.Name())
		}
	}
	if jsonPath == "" {
		t.Fatal("no JSON report")
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"explanation"`) {
		t.Fatal("default scan JSON must not include explanation fields")
	}
}

func TestScheduledUpdateNoticeMocksReleaseCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v0.3.1","html_url":"https://github.com/edragon12/snuglai-scan/releases/tag/v0.3.1"}`))
	}))
	defer srv.Close()
	got := scheduledUpdateNotice("0.3.0", srv.URL)
	for _, want := range []string{"Update available: v0.3.1 (current: v0.3.0)", "brew upgrade snuglai-scan", "Releases"} {
		if !strings.Contains(got, want) {
			t.Errorf("notice missing %q: %s", want, got)
		}
	}
	if scheduledUpdateNotice("0.3.1", srv.URL) != "" {
		t.Fatal("current version should not emit an update notice")
	}
	if scheduledUpdateNotice("0.3.0", "http://127.0.0.1:1/") != "" {
		t.Fatal("network errors must be ignored")
	}
}

func TestCheckUpdateUsesInjectedURL(t *testing.T) {
	if os.Getenv("SNUGLAI_UPDATE_TEST_CHILD") == "1" {
		os.Args = []string{"snuglai-scan", "check-update", "--url", os.Getenv("SNUGLAI_UPDATE_TEST_URL")}
		os.Exit(run())
	}
	// The child hits a closed port so this test never needs the public GitHub API.
	cmd := exec.Command(os.Args[0], "-test.run=^TestCheckUpdateUsesInjectedURL$")
	cmd.Env = append(os.Environ(),
		"SNUGLAI_UPDATE_TEST_CHILD=1",
		"SNUGLAI_UPDATE_TEST_URL=http://127.0.0.1:1/",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected check-update to fail against a closed port, got:\n%s", out)
	}
	if !strings.Contains(string(out), "check-update") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}
