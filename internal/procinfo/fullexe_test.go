package procinfo

import (
	"os"
	"path/filepath"
	"testing"
)

// A start record's look at what runs already names each by its full path.
func TestFullExeOfARunningProcess(t *testing.T) {
	pid := uint32(os.Getpid())
	ct, err := CreateTime(pid)
	if err != nil {
		t.Skip(err)
	}
	exe, _ := os.Executable()
	got := FullExe(Entry{PID: pid, Exe: "short", CreateTime: ct})
	if !filepath.IsAbs(got) || filepath.Base(got) != filepath.Base(exe) {
		t.Fatalf("FullExe(self) = %q, want the full path of %s", got, exe)
	}
	// Another process by that number now (another start): its short name only.
	if got := FullExe(Entry{PID: pid, Exe: "short", CreateTime: ct + 1}); got != "short" {
		t.Fatalf("a number used again: %q", got)
	}
}
