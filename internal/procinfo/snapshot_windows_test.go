package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Snapshot (from the kernel's list, B7) has this process as itself: its
// program's file name, its parent, when it started; and a child it starts.
func TestSnapshotListsProcessesAsTheyAre(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "pause")
	stdin, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	snap, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getpid())
	me, ok := snap[self]
	exe, _ := os.Executable()
	ct, _ := CreateTime(self)
	if !ok || !strings.EqualFold(me.Exe, filepath.Base(exe)) || me.PPID != uint32(os.Getppid()) || me.CreateTime != ct || ct == 0 {
		t.Fatalf("this process: %+v (want %s, parent %d, started %d)", me, filepath.Base(exe), os.Getppid(), ct)
	}
	child := snap[uint32(cmd.Process.Pid)]
	if !strings.EqualFold(child.Exe, "cmd.exe") || child.PPID != self || child.CreateTime < me.CreateTime {
		t.Fatalf("the child: %+v", child)
	}
	if sys := snap[4]; sys.Exe != "System" {
		t.Errorf("pid 4: %+v", sys)
	}
	if len(snap) < 10 {
		t.Errorf("only %d processes", len(snap))
	}
}
