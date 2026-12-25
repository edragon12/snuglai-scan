package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// v0.2.10: --help points to the public source repo and the AI Risk Audit page.
func TestHelpLinks(t *testing.T) {
	if os.Getenv("SNUGLAI_HELP_TEST_CHILD") == "1" {
		os.Args = []string{"snuglai-scan", "--help"}
		os.Exit(run())
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelpLinks$")
	cmd.Env = append(os.Environ(), "SNUGLAI_HELP_TEST_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--help exited with error: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Usage: snuglai-scan [flags]",
		"https://github.com/edragon12/snuglai-scan",
		"https://snuglai.com/ai-risk-audit.html",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("--help output missing %q\n%s", want, out)
		}
	}
}
