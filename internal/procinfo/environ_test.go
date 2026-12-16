//go:build darwin || linux || windows

package procinfo

import (
	"io"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// TestEnvironChild is the process TestEnviron reads: it waits for its input
// to close.
func TestEnvironChild(t *testing.T) {
	if os.Getenv("ABA_ENVIRON_CHILD") == "" {
		t.Skip("run by TestEnviron")
	}
	io.Copy(io.Discard, os.Stdin)
}

// Environ reads another process's environment (what tells a coding agent's
// program made to run someone else's code: see the classify package).
func TestEnviron(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestEnvironChild$")
	cmd.Env = append(os.Environ(), "ABA_ENVIRON_CHILD=1", "ELECTRON_RUN_AS_NODE=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	pid := uint32(cmd.Process.Pid)
	var env []string
	for range 50 {
		if env = Environ(pid); slices.Contains(env, "ELECTRON_RUN_AS_NODE=1") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !slices.Contains(env, "ELECTRON_RUN_AS_NODE=1") || !slices.Contains(env, "ABA_ENVIRON_CHILD=1") {
		t.Fatalf("child's environment not read: %d entries %q", len(env), env)
	}
	if Environ(0x7ffffff0) != nil {
		t.Fatal("a process that doesn't exist has an environment")
	}
}
