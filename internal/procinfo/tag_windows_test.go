package procinfo

import (
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The offline mark goes on a running process's token, reads back, and is
// in every process it starts afterwards (Windows copies it as it creates
// them). Needs SYSTEM's rights (the service's): skipped otherwise.
func TestOfflineMarkIsInheritedByWhatItStarts(t *testing.T) {
	cmd := exec.Command(`C:\Windows\System32\cmd.exe`, "/d", "/c", `C:\Windows\System32\ping.exe -n 4 127.0.0.1 >nul`)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	pid := uint32(cmd.Process.Pid)
	if _, ok := OfflineMarkOf(pid); ok {
		t.Fatal("a fresh process has the mark already")
	}
	err := MarkOffline(pid, "abc123")
	var st ntStatus
	if errors.As(err, &st) && uint32(st) == 0xC0000061 { // STATUS_PRIVILEGE_NOT_HELD
		Resume(pid)
		t.Skip("needs SYSTEM (SeTcbPrivilege)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := OfflineMarkOf(pid); !ok || v != "abc123" {
		t.Fatalf("mark reads back %q %v", v, ok)
	}
	// Again (same value): fine; another value replaces it.
	if err := MarkOffline(pid, "abc123"); err != nil {
		t.Fatal(err)
	}
	if err := MarkOffline(pid, "def456"); err != nil {
		t.Fatal(err)
	}
	if v, _ := OfflineMarkOf(pid); v != "def456" {
		t.Fatalf("replaced mark reads %q", v)
	}
	if err := Resume(pid); err != nil {
		t.Fatal(err)
	}
	var child uint32
	for i := 0; i < 100 && child == 0; i++ {
		snap, _ := Snapshot()
		for p, e := range snap {
			if e.PPID == pid && e.Exe != "" && equalFoldASCII(e.Exe, "PING.EXE") {
				child = p
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("ping never started")
	}
	if v, ok := OfflineMarkOf(child); !ok || v != "def456" {
		t.Fatalf("the child's token: %q %v (not inherited)", v, ok)
	}
	if err := UnmarkOffline(pid); err != nil {
		t.Fatal(err)
	}
	if _, ok := OfflineMarkOf(pid); ok {
		t.Fatal("mark still there after UnmarkOffline")
	}
	if err := MarkOffline(uint32(windows.GetCurrentProcessId()), "x"); err == nil {
		t.Fatal("ABA marked itself")
	}
}
