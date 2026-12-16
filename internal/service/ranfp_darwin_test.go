package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// copyProgram copies the program src to dst.
func copyProgram(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

// From the re-check of the final Mac fixes: what ran is fingerprinted only
// from the file that is the code running; a file written over, or swapped
// in, after the start gives no fingerprint (and ok: what ran is known not
// to be it). A tag added to the file after the start (its change time
// moves, its code doesn't: row 6+, a self-signed program macOS tagged at
// its first run) keeps the fingerprint.
func TestRanFingerprintIsTheCodeRunning(t *testing.T) {
	if os.Getenv("ABA_RANFP_SLEEP") == "1" {
		time.Sleep(30 * time.Second) // (the copy run below)
		return
	}
	// (A copy of this test program, ABA's own build: macOS ends a copy of
	// one of its own programs run from elsewhere.)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "tool")
	copyProgram(t, self, tool)
	time.Sleep(50 * time.Millisecond)
	c := exec.Command(tool, "-test.run=^TestRanFingerprintIsTheCodeRunning$")
	c.Env = append(os.Environ(), "ABA_RANFP_SLEEP=1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	pid := uint32(c.Process.Pid)
	time.Sleep(200 * time.Millisecond) // (exec done: its code mapped)
	ct, err := procinfo.CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{}
	fp, size, ok := s.ranFingerprint(pid, ct, tool)
	fi, _ := os.Stat(tool)
	if !ok || fp == "" || size != fi.Size() {
		t.Fatalf("the file it runs: %q %d %v", fp, size, ok)
	}
	if fp2, _, ok := s.ranFingerprint(pid, ct+1, tool); ok || fp2 != "" {
		t.Errorf("another process (start time): %q %v", fp2, ok)
	}
	// A tag and a permission change after the start: the same code.
	time.Sleep(50 * time.Millisecond)
	if err := exec.Command("/usr/bin/xattr", "-w", "com.example.aba-test", "1", tool).Run(); err != nil {
		t.Fatal(err)
	}
	os.Chmod(tool, 0o700)
	if fp3, _, ok := s.ranFingerprint(pid, ct, tool); !ok || fp3 != fp {
		t.Errorf("tagged after the start: %q %v, want %q", fp3, ok, fp)
	}
	// Another program renamed into its place: not what runs.
	other := filepath.Join(dir, "other")
	copyProgram(t, "/bin/cat", other) // (another program's code: only its file)
	if err := os.Rename(tool, filepath.Join(dir, "tool-old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, tool); err != nil {
		t.Fatal(err)
	}
	if fp4, _, ok := s.ranFingerprint(pid, ct, tool); !ok || fp4 != "" {
		t.Errorf("another program swapped in: %q %v", fp4, ok)
	}
	// Written over in place after the start: not what runs.
	if err := os.WriteFile(tool, []byte("swapped in after the start"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fp5, _, ok := s.ranFingerprint(pid, ct, tool); !ok || fp5 != "" {
		t.Errorf("a file changed after the start: %q %v", fp5, ok)
	}
}
