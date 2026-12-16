package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A program still running from the program folder (the popups that wait
// for a click) is ended by the uninstall, even once its file is deleted;
// nothing outside the folder is touched.
func TestStopProgramsIn(t *testing.T) {
	src, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	dir := t.TempDir()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "aba")
	if err := os.WriteFile(prog, b, 0o755); err != nil {
		t.Fatal(err)
	}
	in := exec.Command(prog, "60")
	out := exec.Command(src, "60")
	if err := in.Start(); err != nil {
		t.Fatal(err)
	}
	if err := out.Start(); err != nil {
		t.Fatal(err)
	}
	defer out.Process.Kill()
	defer in.Process.Kill()
	time.Sleep(100 * time.Millisecond)
	os.Remove(prog) // (deleted, still running)
	if n := stopProgramsIn("/proc", dir); n != 1 {
		t.Fatalf("ended %d, want 1", n)
	}
	done := make(chan error, 1)
	go func() { done <- in.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the program in the folder still runs")
	}
	if out.ProcessState != nil {
		t.Fatal("a program outside the folder was ended")
	}
}
