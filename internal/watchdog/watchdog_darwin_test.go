package watchdog

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestAgentPlistIsValid(t *testing.T) {
	p := filepath.Join(t.TempDir(), "check.plist")
	if err := os.WriteFile(p, []byte(agentText()), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", p).CombinedOutput(); err != nil {
		t.Fatalf("plutil: %v: %s", err, out)
	}
}
