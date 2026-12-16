package procinfo

import (
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// SignalIf signals only when the check says yes, and never a process
// that ended while it was looked at (with a pidfd, the signal goes to the
// process held, not to whoever has its number now).
func TestSignalIf(t *testing.T) {
	if fd, err := unix.PidfdOpen(1, 0); err == nil {
		unix.Close(fd)
		t.Log("pidfd: yes")
	} else {
		t.Log("pidfd: no:", err)
	}
	for _, off := range []bool{false, true} {
		pidfdOff = off
		start := func() (*exec.Cmd, chan struct{}) {
			t.Helper()
			c := exec.Command("sleep", "30")
			if err := c.Start(); err != nil {
				t.Skip(err)
			}
			done := make(chan struct{})
			go func() { c.Wait(); close(done) }()
			return c, done
		}
		gone := func(done chan struct{}) bool {
			select {
			case <-done:
				return true
			case <-time.After(3 * time.Second):
				return false
			}
		}

		c, done := start()
		if sent, err := SignalIf(uint32(c.Process.Pid), unix.SIGTERM, func() bool { return false }); sent || err != nil {
			t.Fatalf("off=%v: check said no: %v %v", off, sent, err)
		}
		select {
		case <-done:
			t.Fatalf("off=%v: signalled though the check said no", off)
		case <-time.After(100 * time.Millisecond):
		}
		if sent, err := SignalIf(uint32(c.Process.Pid), unix.SIGTERM, func() bool { return true }); !sent || err != nil || !gone(done) {
			t.Fatalf("off=%v: not ended: %v %v", off, sent, err)
		}

		// Ended (and collected) while it was looked at: nothing is sent.
		c, done = start()
		sent, err := SignalIf(uint32(c.Process.Pid), unix.SIGTERM, func() bool {
			c.Process.Kill()
			<-done
			return true
		})
		if sent || err != nil {
			t.Fatalf("off=%v: a process that ended was signalled: %v %v", off, sent, err)
		}
	}
	pidfdOff = false
	if _, err := SignalIf(1, unix.SIGTERM, func() bool { return true }); err == nil {
		t.Fatal("pid 1 signalled")
	}
}
