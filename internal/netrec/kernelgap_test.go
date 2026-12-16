package netrec

import (
	"testing"
	"time"
)

// The service itself was down (an update, a crash): that time is a gap in
// the kernel's starts too. A child of the caught program that ended then,
// its number used again by an innocent program that makes a child, never
// makes that child the caught program's.
func TestServiceRestartIsAGap(t *testing.T) {
	r := New()
	r.RestoreAtBegin(Kept{Version: keptVersion, Boot: "b", Saved: kat(20), Creators: true, Procs: []KeptProc{
		{PID: 500, PPID: 100, Start: kat(10), Creator: 100, Made: true},
		{PID: 600, PPID: 500, Start: kat(11), Creator: 500, Made: true}}})
	r.Began(kat(30), nil) // (600 ended at 22, an innocent one got 600 at 25: not seen)
	k := r.Kernel()
	k.Began(kat(30))
	k.Started(900, 600, kat(40)) // (the innocent 600 starts 900)
	alive := func(pid uint32, at time.Time) bool {
		created := map[uint32]time.Time{500: kat(10), 600: kat(25), 900: kat(40)}[pid]
		return !created.IsZero() && !created.After(at)
	}
	got, _ := k.Made(500, kat(10), 6, 256, alive)
	if notInnocent(t, got, 900) && !madePIDs(got)[600] {
		t.Errorf("600 (ended) not listed: %+v", got)
	}
}

// notInnocent fails when the innocent child, or the number used again as
// a running one, is listed as the caught program's.
func notInnocent(t *testing.T, got []KernelChild, innocent uint32) bool {
	t.Helper()
	for _, c := range got {
		if c.PID == innocent || (c.PID == 600 && !c.Ended) {
			t.Errorf("made %+v", got)
			return false
		}
	}
	return true
}

func reusedAlive(created600, createdChild time.Time, child uint32) func(uint32, time.Time) bool {
	return func(pid uint32, at time.Time) bool {
		created := map[uint32]time.Time{600: created600, child: createdChild}[pid]
		return !created.IsZero() && !created.After(at)
	}
}

// Several stops and starts in a row: each time off is a gap.
func TestSeveralTimesOffAreGaps(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(10))
	k.Started(600, 500, kat(11))
	k.Stopped("a")
	k.Began(kat(20))
	k.Stopped("b")
	k.Stopped("c")
	k.Began(kat(25))
	k.Stopped("d") // (600 ends, an innocent one gets 600 at 27)
	k.Began(kat(30))
	k.Started(800, 600, kat(31))
	got, _ := k.Made(500, kat(10), 6, 256, reusedAlive(kat(27), kat(31), 800))
	notInnocent(t, got, 800)
}

// A number used again twice within one time off.
func TestNumberUsedTwiceInOneGap(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(10))
	k.Started(600, 500, kat(11))
	k.Stopped("a") // (600 ends; 600 used at 14, ends; used again at 17)
	k.Began(kat(20))
	k.Started(800, 600, kat(21))
	got, _ := k.Made(500, kat(10), 6, 256, reusedAlive(kat(17), kat(21), 800))
	notInnocent(t, got, 800)
}

// A time off wholly before the caught program started: nothing lost, its
// grandchild through a child that ended is still followed.
func TestGapBeforeTheCatchLosesNothing(t *testing.T) {
	k := kernelOn()
	k.Stopped("a")
	k.Began(kat(5))
	grandchildFollowed(t, k)
}

// Never off: the grandchild through a child that ended is followed.
func TestNeverOffFollowsThroughEnded(t *testing.T) {
	grandchildFollowed(t, kernelOn())
}

func grandchildFollowed(t *testing.T, k *KernelStarts) {
	t.Helper()
	k.Started(500, 100, kat(10))
	k.Started(600, 500, kat(11))
	k.Started(700, 600, kat(12))
	k.Ended(600, kat(13))
	got, ok := k.Made(500, kat(10), 6, 256, reusedAlive(time.Time{}, kat(12), 700))
	if !ok || !madePIDs(got)[700] {
		t.Errorf("ok %v, made %+v", ok, got)
	}
}

// Stopped while the caught program's child runs (made before the time
// off): the child is still listed running, so still frozen.
func TestRunningChildMadeBeforeAGapStays(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(10))
	k.Started(600, 500, kat(11))
	k.Stopped("a")
	k.Began(kat(20))
	got, _ := k.Made(500, kat(10), 6, 256, reusedAlive(kat(11), time.Time{}, 0))
	for _, c := range got {
		if c.PID == 600 && !c.Ended {
			return
		}
	}
	t.Errorf("the running child is gone: %+v", got)
}
