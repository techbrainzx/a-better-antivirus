package provenance

import (
	"os/exec"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The fingerprints read from a program file include the one the kernel
// gives for that program running (what "Kill it" compares: the service's
// ranFingerprint); another program's file doesn't.
func TestFileCDHashesHoldTheRunningCode(t *testing.T) {
	c := exec.Command("/bin/sleep", "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	time.Sleep(200 * time.Millisecond)
	code := procinfo.CodeOf(uint32(c.Process.Pid), 0)
	if !code.Known || code.CDHash == "" {
		t.Skipf("the kernel didn't say: %+v", code)
	}
	own, err := FileCDHashes("/bin/sleep")
	if err != nil || !hasString(own, code.CDHash) {
		t.Fatalf("sleep's file %v (%v) lacks the running %s", own, err, code.CDHash)
	}
	other, err := FileCDHashes("/bin/cat")
	if err != nil || hasString(other, code.CDHash) {
		t.Fatalf("cat's file: %v (%v)", other, err)
	}
	if _, err := FileCDHashes("/etc/hosts"); err == nil {
		t.Fatal("a text file has code fingerprints")
	}
}
