package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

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
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("--help missing %q\n%s", want, out)
		}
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
