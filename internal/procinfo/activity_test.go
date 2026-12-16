package procinfo

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// Activity sees this process's own CPU time grow while it works, and the
// system's thread switches go on.
func TestActivity(t *testing.T) {
	cpu0, sw0, err := Activity()
	if err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getpid())
	if _, ok := cpu0[me]; !ok {
		t.Fatalf("this process (%d) isn't in the list of %d", me, len(cpu0))
	}
	// Work until this process has had 300 ms of processor time. Counted by
	// the clock alone it may get much less on a busy computer (the whole
	// test suite running at once), which isn't what's being tested.
	var cpu1 map[uint32]time.Duration
	var sw1 uint64
	start := time.Now()
	for {
		for end := time.Now().Add(50 * time.Millisecond); time.Now().Before(end); {
		}
		if cpu1, sw1, err = Activity(); err != nil {
			t.Fatal(err)
		}
		if cpu1[me]-cpu0[me] >= 300*time.Millisecond {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("20 s of work read as %v", cpu1[me]-cpu0[me])
		}
	}
	if d := cpu1[me] - cpu0[me]; d > time.Since(start)*time.Duration(runtime.NumCPU()+1) {
		t.Fatalf("%v of work read as %v", time.Since(start), d)
	}
	// The switches are summed over the processes running at each reading,
	// so the sum drops when one with many ends in between (a whole test
	// suite at once: go test's programs come and go). The service's stall
	// line knows (see stall.go); here a few readings, one of them up.
	for try := 0; sw1 <= sw0; try++ {
		if try == 20 {
			t.Fatalf("thread switches didn't grow in 20 readings: %d then %d", sw0, sw1)
		}
		time.Sleep(50 * time.Millisecond)
		sw0 = sw1
		if _, sw1, err = Activity(); err != nil {
			t.Fatal(err)
		}
	}
}
