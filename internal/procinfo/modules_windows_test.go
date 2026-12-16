package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// CurrentDir reads the folder a process runs in; Modules lists what it loaded.
func TestCurrentDirAndModules(t *testing.T) {
	dir := t.TempDir()
	c := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "30", "127.0.0.1")
	c.Dir = dir
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	pid := uint32(c.Process.Pid)
	var got string
	for i := 0; i < 50 && got == ""; i++ {
		got = CurrentDir(pid)
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(dir)) {
		t.Errorf("CurrentDir = %q, want %q", got, dir)
	}
	var mods []string
	complete := false
	for i := 0; i < 50; i++ {
		if mods, complete = Modules(pid); len(mods) > 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !complete {
		t.Error("an ordinary process's list came back incomplete")
	}
	found := map[string]bool{}
	for _, m := range mods {
		found[strings.ToLower(filepath.Base(m))] = true
	}
	if !found["ping.exe"] || !found["ntdll.dll"] || !found["kernel32.dll"] {
		t.Errorf("Modules = %q", mods)
	}
	if CurrentDir(0xFFFFFFF0) != "" {
		t.Error("a process that doesn't exist has a folder")
	}
}

// A process that floods its memory with reservations can make the walk run
// out of time: the list says it's incomplete, and what the loader's list
// points to is still named (by Windows).
//
// The walk is given a time already over. A short limit (it was 20 ms) made
// the test a race with the machine: Go's clock on Windows moves only at the
// timer tick (15.6 ms), so 20 ms is first seen as over after up to 31 ms,
// and a fast machine walks 200,000 regions in less (the 2026-12-10 VM did).
// How long the whole walk takes here is logged (go test -v).
func TestModulesFloodedIsIncomplete(t *testing.T) {
	var bases []uintptr
	for i := 0; i < 200000; i++ {
		b, err := windows.VirtualAlloc(0, 64<<10, windows.MEM_RESERVE, windows.PAGE_NOACCESS)
		if err != nil {
			break
		}
		bases = append(bases, b)
	}
	defer func() {
		for _, b := range bases {
			windows.VirtualFree(b, 0, windows.MEM_RELEASE)
		}
	}()
	start := time.Now()
	_, whole := ModulesWithin(uint32(os.Getpid()), time.Minute)
	t.Logf("%d reservations: the whole walk took %v (complete %v)", len(bases), time.Since(start), whole)
	old := modulesFor
	modulesFor = -time.Second // (over before it starts)
	defer func() { modulesFor = old }()
	mods, complete := Modules(uint32(os.Getpid()))
	if complete {
		t.Fatalf("complete after %d reservations with its time over", len(bases))
	}
	found := map[string]bool{}
	for _, m := range mods {
		found[strings.ToLower(filepath.Base(m))] = true
	}
	if !found["ntdll.dll"] || !found["kernel32.dll"] {
		t.Errorf("modules = %q", mods)
	}
}
