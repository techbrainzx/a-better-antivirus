package netrec

import (
	"testing"
	"time"
)

// The kernel's record stopped (by an administrator's one command): what it
// saw before the stop stays confirmed; only what started while it was off
// is unknown, until it runs again.
func TestKernelStoppedKeepsWhatItSaw(t *testing.T) {
	r := originRecord(t)
	k := r.Kernel()
	k.Began(t0.Add(-24 * time.Hour))
	r.StartedFromAt(500, 100, 100, at(10), stealer, 0, 0, at(10))
	r.StartedFromAt(800, 500, 500, at(12), cmdExe, 0, 0, at(12))
	k.Started(500, 100, at(10))
	k.Started(800, 500, at(12))
	k.Stopped("something stopped it")
	if l := r.Lineage(800, at(12), 3); len(l) == 0 || l[0].PID != 500 || l[0].Unconfirmed {
		t.Fatalf("seen before the stop, now unconfirmed: %+v", l)
	}
	if m, ok := k.MakerOf(800, at(12)); !ok || m != 500 {
		t.Fatalf("maker %d %v", m, ok)
	}
	if got, _ := k.Made(500, at(10), 3, 10, nil); len(got) != 1 || got[0].PID != 800 {
		t.Fatalf("made %+v", got)
	}
	// Started while it was off: unknown.
	late := time.Now().Add(time.Second)
	r.StartedFromAt(900, 500, 500, late, cmdExe, 0, 0, late)
	if _, ok := k.MakerOf(900, late); ok {
		t.Fatal("a start while it was off was answered")
	}
}
