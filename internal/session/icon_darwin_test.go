package session

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestRunningIconHelper stands in for an icon (run by the test below).
func TestRunningIconHelper(t *testing.T) {
	if os.Getenv("ABA_TEST_TRAY") != "1" {
		t.Skip("run by TestRunningTrayIsFoundAndWatched")
	}
	time.Sleep(time.Minute)
}

// An icon this service didn't start (one from before it restarted, or the
// copy an icon started of itself after an update) is found and watched:
// ended, the service starts it again (PC round 4's Windows bug, macOS side).
func TestRunningIconIsFoundAndWatched(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if r := RunningIcon(uid, exe); r != nil {
		t.Fatal("this test itself (no --tray) was taken for an icon")
	}
	cmd := exec.Command(exe, "-test.run=^TestRunningTrayHelper$", "--", "--tray")
	cmd.Env = append(os.Environ(), "ABA_TEST_TRAY=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var r *IconRun
	for i := 0; i < 50 && r == nil; i++ {
		time.Sleep(20 * time.Millisecond)
		r = RunningIcon(uid, exe)
	}
	if r == nil {
		t.Fatal("the running icon wasn't found")
	}
	if ended, _ := r.Ended(); ended {
		t.Fatal("a running icon was said to have ended")
	}
	if RunningIcon(uid+1, exe) != nil {
		t.Fatal("someone else's icon was taken for this person's")
	}
	cmd.Process.Kill()
	cmd.Wait()
	if ended, code := r.Ended(); !ended || code != -1 {
		t.Fatalf("ended %v (%d) after it was killed", ended, code)
	}
}
