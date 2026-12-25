package main

import (
	"os"
	"strings"
	"testing"
)

// The managed-settings paths can only be moved by the existing --sysroot prefix. The Go-level
// test hook (Config.CanWrite) must not be reachable from a flag or an environment variable.
func TestNoTestOnlyOverridesExposed(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, banned := range []string{"CanWrite", "CLAUDE_MANAGED", "MANAGED_SETTINGS", "managed-settings"} {
		if strings.Contains(src, banned) {
			t.Errorf("main.go references %q: no CLI flag or env var may override the managed-settings check", banned)
		}
	}
	if !strings.Contains(src, `fs.String("sysroot", "/"`) {
		t.Error("--sysroot must keep its production default of /")
	}
}
