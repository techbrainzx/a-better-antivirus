package service

import (
	"os/exec"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A reader ABA holds on to is known to have quit, by its number and start
// time, the moment it has: a process given its number within the same
// 10 ms start-time step is never taken for it (CreateTime says 0).
func TestReaderIDSeesItQuit(t *testing.T) {
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	pid := uint32(c.Process.Pid)
	h, err := fanwatch.Open(pid)
	if err != nil {
		c.Process.Kill()
		c.Wait()
		t.Skipf("no pidfd here: %v", err)
	}
	ct, err := procinfo.CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	readerIDs.keep(pid, ct, h)
	h.Close() // (the watcher closes its own once OnOpen returns: the set keeps a copy)
	if readerQuit(pid, ct) {
		t.Fatal("a running reader taken as quit")
	}
	if got := (&server{}).CreateTime(pid); got != ct {
		t.Fatalf("CreateTime of the running reader = %d, want %d", got, ct)
	}
	c.Process.Kill()
	c.Wait()
	if !readerQuit(pid, ct) {
		t.Fatal("a reader that quit isn't known to have")
	}
	if readerQuit(pid, ct+1) {
		t.Fatal("another start time is another process: not this reader")
	}
	if readerQuit(pid+1, ct) {
		t.Fatal("a number ABA holds no reader by")
	}
}
