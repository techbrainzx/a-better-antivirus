package instant

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// What happened in the PC pass (2026-12-10, e2e run 4, a 4 GB VM): ten
// stealers opened baits at once, and one open was "all woke": the stealer
// and Memory Compression, whose threads wait in the kernel all the time,
// woke in the same instant. The stealer wasn't frozen inside its open. The
// kernel's own processes are never among who's paused.
func TestKernelsOwnAreNeverPaused(t *testing.T) {
	ps, err := procinfo.SystemProcesses(nil)
	if err != nil {
		t.Fatal(err)
	}
	minimal := map[uint32]string{}
	for _, p := range ps {
		if p.Minimal() {
			minimal[p.PID] = p.Name
		}
	}
	if len(minimal) == 0 {
		t.Skip("no Registry or Memory Compression here")
	}
	for i := 0; i < 40; i++ {
		ts, err := StuckThreads(0)
		if err != nil {
			t.Fatal(err)
		}
		for _, th := range ts {
			if n, ok := minimal[th.PID]; ok {
				t.Fatalf("look %d: %s (pid %d) was listed as paused", i, n, th.PID)
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
}
