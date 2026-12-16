//go:build linux || darwin

package procinfo

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestKillExactChecksStartAndProgram(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	pid := uint32(cmd.Process.Pid)
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer cmd.Process.Kill()
	var ct int64
	var img string
	self, _ := os.Executable()
	for i := 0; i < 250; i++ { // (until the exec has happened: before it, the child is still this test's program)
		ct, _ = CreateTime(pid)
		img, _ = ImagePath(pid)
		if ct != 0 && img != "" && img != "/usr/bin/env" && img != self {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := KillExact(pid, ct+1, img); !errors.Is(err, ErrNotSame) {
		t.Fatalf("another start: %v", err)
	}
	if err := KillExact(pid, ct, img+"x"); !errors.Is(err, ErrNotSame) {
		t.Fatalf("another program: %v", err)
	}
	if err := KillExact(pid, 0, img); !errors.Is(err, ErrNotSame) {
		t.Fatalf("no start: %v", err)
	}
	select {
	case <-done:
		t.Fatal("ended on a mismatch")
	case <-time.After(100 * time.Millisecond):
	}
	if err := KillExact(pid, ct, img); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("not ended")
	}
	if err := KillExact(1, 1, "/sbin/init"); err == nil {
		t.Fatal("pid 1")
	}
}

// ABA's macOS password prompt (aba-app --admin) runs only when the app's
// own program started it (#72).
func TestSameProgramAsParent(t *testing.T) {
	img := map[uint32]string{10: "/Applications/ABA.app/Contents/MacOS/aba-app", 11: "/Applications/ABA.app/Contents/MacOS/aba-app", 12: "/tmp/evil", 1: "/sbin/launchd"}
	now := func(pid uint32) (string, bool) { s, ok := img[pid]; return s, ok }
	cases := []struct {
		self, parent uint32
		want         bool
	}{
		{11, 10, true},  // the app's window or icon asked
		{11, 12, false}, // another program asked
		{11, 1, false},  // its parent is gone (launchd took it)
		{11, 0, false},
		{11, 11, false},
		{11, 99, false}, // the parent can't be looked at
		{99, 10, false}, // nor this one
	}
	for _, c := range cases {
		if got := SameProgramAsParent(c.self, c.parent, now); got != c.want {
			t.Errorf("self %d, parent %d: %v, want %v", c.self, c.parent, got, c.want)
		}
	}
}
