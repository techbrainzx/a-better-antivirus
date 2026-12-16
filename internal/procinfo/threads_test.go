package procinfo

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Threads lists this process's own threads, and ThreadUse finds the one
// that kept a processor busy.
func TestThreadsSeesABusyThread(t *testing.T) {
	self := uint32(os.Getpid())
	before, err := Threads(self, true)
	if err != nil || len(before) == 0 {
		t.Skipf("can't list this process's threads here: %v", err)
	}
	start := time.Now()
	stop := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		for {
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	after, err := Threads(self, true)
	close(stop)
	if err != nil {
		t.Fatal(err)
	}
	use := ThreadUse(before, after, time.Since(start), 3)
	if !strings.HasPrefix(use, "tid ") {
		t.Fatalf("no busy thread seen: %q", use)
	}
	// Go's own scheduler suspends a thread for a moment to preempt it (the
	// busy one above all, every 10 ms): only a thread that still
	// reads as suspended a while later is a wrong count.
	for _, th := range after {
		if th.Suspended <= 0 {
			continue
		}
		n := th.Suspended
		for i := 0; i < 20 && n > 0; i++ {
			time.Sleep(10 * time.Millisecond)
			n = stillSuspended(self, th.ID)
		}
		if n > 0 {
			t.Errorf("thread %d of this process reads as suspended (%d)", th.ID, n)
		}
	}
}

// stillSuspended is thread tid's suspend count now (0 once it is gone).
func stillSuspended(pid uint32, tid uint64) int {
	ts, err := Threads(pid, true)
	if err != nil {
		return 0
	}
	for _, th := range ts {
		if th.ID == tid {
			return th.Suspended
		}
	}
	return 0
}

func TestModuleAt(t *testing.T) {
	mods := []Module{{Name: "famsvc.exe", Base: 0x1000, Size: 0x1000}}
	if got := ModuleAt(mods, 0x1a2b); got != "famsvc.exe+0xa2b" {
		t.Fatal(got)
	}
	if got := ModuleAt(mods, 0x3000); got != "0x3000" {
		t.Fatal(got)
	}
}
