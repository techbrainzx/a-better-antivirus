package procinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The test clone (round 4): its clock went back 8 hours after it started. A
// hidden Edge got the number smss had when it started csrss and winlogon;
// csrss and winlogon then said they started after it, so they passed for
// its children and were frozen with it.
func TestClockPutBackIsNoParent(t *testing.T) {
	const now = 1000
	snap := map[uint32]Entry{
		5656: {PID: 5656, PPID: 2892, CreateTime: 900, Exe: "msedge.exe"},
		820:  {PID: 820, PPID: 5656, CreateTime: 901, Exe: "msedge.exe"}, // smss's old number
		828:  {PID: 828, PPID: 820, CreateTime: 5000, Exe: "csrss.exe"},  // started before the clock went back
		888:  {PID: 888, PPID: 820, CreateTime: 5000, Exe: "winlogon.exe"},
		1316: {PID: 1316, PPID: 888, CreateTime: 5002, Exe: "dwm.exe"},
		930:  {PID: 930, PPID: 820, CreateTime: 950, Exe: "msedge.exe"}, // a real child
	}
	dropClockedBackParents(snap, now)
	got := Tree(snap, 5656)
	want := map[uint32]bool{5656: true, 820: true, 930: true}
	if len(got) != len(want) {
		t.Fatalf("tree %v, want %v", got, want)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("tree %v has %d", got, p)
		}
	}
	// Both from before the clock went back: told apart as before.
	if snap[1316].PPID != 888 {
		t.Fatalf("dwm lost winlogon as its parent: %+v", snap[1316])
	}
	// The real ones stay: a process started after now under one older.
	if snap[930].PPID != 820 || snap[820].PPID != 5656 {
		t.Fatalf("real parents dropped: %+v %+v", snap[930], snap[820])
	}
}

// Windows' own core processes are never frozen or ended, whatever tree
// they turn up in; ABA's own test process is no such thing.
func TestWindowsCore(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"csrss.exe", "winlogon.exe", "dwm.exe", "fontdrvhost.exe", "LogonUI.exe", "smss.exe", "lsass.exe"} {
		if !coreImage(filepath.Join(sys, n)) {
			t.Errorf("%s isn't core", n)
		}
	}
	for _, p := range []string{filepath.Join(sys, "notepad.exe"), `C:\Users\x\Downloads\csrss.exe`, filepath.Join(filepath.Dir(sys), "explorer.exe")} {
		if coreImage(p) {
			t.Errorf("%s is core", p)
		}
	}
	if WindowsCore(uint32(os.Getpid())) {
		t.Fatal("the test itself is core")
	}
	if !WindowsCore(4) || !WindowsCore(0) {
		t.Fatal("System isn't core")
	}
	snap, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for pid, e := range snap {
		switch strings.ToLower(e.Exe) {
		case "csrss.exe", "winlogon.exe", "dwm.exe", "smss.exe", "services.exe":
			found++
			if !WindowsCore(pid) {
				t.Errorf("%s (pid %d) isn't core", e.Exe, pid)
				continue // (never tried on one the guard misses)
			}
			if Kill(pid) != ErrCritical || Suspend(pid) != ErrCritical {
				t.Errorf("Kill/Suspend(%s) wasn't refused", e.Exe)
			}
		}
	}
	if found == 0 {
		t.Fatal("no core process found running")
	}
}
