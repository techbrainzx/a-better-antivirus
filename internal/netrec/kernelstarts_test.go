package netrec

import (
	"encoding/binary"
	"testing"
	"time"
)

var kt0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func kat(s float64) time.Time { return kt0.Add(time.Duration(s * float64(time.Second))) }

func kernelOn() *KernelStarts {
	k := (&Record{}).Kernel()
	k.Began(kt0)
	return k
}

func madePIDs(l []KernelChild) map[uint32]bool {
	m := map[uint32]bool{}
	for _, c := range l {
		m[c.PID] = true
	}
	return m
}

// A start report written a moment before the process it names exists (for
// a number about to be used again: the person's next PowerShell) never
// ties that process to its writer: the watcher drops it once the process
// runs (ReportBeforeProcess), and the kernel's own starts say who made it.
func TestReportWrittenBeforeItsProcessTiesNothing(t *testing.T) {
	forgedAt := kat(12).Add(time.Millisecond)
	forgedStart := kat(12)
	realStart := kat(12.5)
	if !ReportBeforeProcess(forgedStart, forgedAt, realStart) {
		t.Fatal("a report written before its process was taken")
	}
	if ReportBeforeProcess(realStart, realStart.Add(time.Millisecond), realStart) {
		t.Fatal("the kernel's own report was dropped")
	}
	// (one written late for a process that has ended since, its number
	// used again before the report: that process's own)
	if ReportBeforeProcess(kat(1), kat(4), kat(2)) {
		t.Fatal("an ended process's report was dropped")
	}
	k := kernelOn()
	k.Started(500, 100, kat(10))   // the stealer
	k.Started(700, 100, realStart) // the person's PowerShell, from their desktop
	got, _ := k.Made(500, kat(10), 6, 256, nil)
	if madePIDs(got)[700] {
		t.Fatalf("the stealer made 700: %+v", got)
	}
}

// A process the caught program made whose first thread came seconds after
// it was created (its start written late) is still the caught program's:
// the kernel's own start is written in its maker, however late.
func TestLateStartStillPartOfTheCatch(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(10))
	k.Started(720, 500, kat(16)) // created at 12, first thread at 16
	alive := func(pid uint32, at time.Time) bool { return pid == 720 && !kat(12).After(at) }
	got, _ := k.Made(500, kat(10), 6, 256, alive)
	if len(got) != 1 || got[0].PID != 720 || got[0].Ended {
		t.Fatalf("made %+v", got)
	}
}

// Through a process that ended: what it made in its own lifetime is
// followed; what a later process with its number made is not; nothing
// the caught program made before it was created (an earlier holder of its
// number) is its own.
func TestKernelMadeFollowsNumbersByTime(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(5)) // an earlier holder of 500
	k.Started(650, 500, kat(6))
	k.Ended(500, kat(7))
	k.Started(500, 100, kat(10)) // the caught program
	k.Started(710, 500, kat(11))
	k.Started(720, 710, kat(11.5))
	k.Ended(710, kat(12))
	k.Started(710, 300, kat(13)) // 710 used again
	k.Started(730, 710, kat(14))
	got, ok := k.Made(500, kat(10), 6, 256, nil)
	m := madePIDs(got)
	if !ok || !m[710] || !m[720] || m[650] || m[730] || len(got) != 2 {
		t.Fatalf("made %+v (ok %v)", got, ok)
	}
	// Events lost since: nothing is followed through one that ended.
	k.Lost(kat(11.8), kat(12.2))
	got, ok = k.Made(500, kat(10), 6, 256, nil)
	if ok || madePIDs(got)[720] {
		t.Fatalf("after a loss: %+v (ok %v)", got, ok)
	}
	// Before the kernel's starts were read: not complete.
	if _, ok := k.Made(500, kt0.Add(-time.Minute), 6, 256, nil); ok {
		t.Fatal("complete before the events were read")
	}
}

// The kernel's process events: the number after a pointer-sized key; a
// start written in the new process itself says nothing of its maker.
func TestKernelEventLayout(t *testing.T) {
	k := kernelOn()
	d := make([]byte, 16)
	binary.LittleEndian.PutUint32(d[8:], 900)
	k.KernelEvent(kOpStart, 0x0140, 500, kat(1), d) // 64-bit header, classic
	d32 := make([]byte, 12)
	binary.LittleEndian.PutUint32(d32[4:], 901)
	k.KernelEvent(kOpStart, 0x0120, 500, kat(2), d32) // 32-bit header, classic
	d2 := make([]byte, 16)
	binary.LittleEndian.PutUint32(d2[8:], 903)
	k.KernelEvent(kOpStart, 0x0150, 500, kat(2.5), d2) // 64-bit, classic, no CPU time
	k.KernelEvent(kOpStart, kFlag64, 902, kat(3), func() []byte { b := make([]byte, 16); binary.LittleEndian.PutUint32(b[8:], 902); return b }())
	got, _ := k.Made(500, kt0, 6, 256, nil)
	if m := madePIDs(got); !m[900] || !m[901] || !m[903] || len(m) != 3 {
		t.Fatalf("made %+v", got)
	}
	if k.NoMaker() != 1 {
		t.Fatalf("no maker: %d", k.NoMaker())
	}
}

// kernelAgrees has the kernel's own starts say what r's start reports
// said (the usual case: the reports are the kernel's).
func kernelAgrees(r *Record) {
	k := r.Kernel()
	if !k.On() {
		k.Began(t0.Add(-24 * time.Hour))
	}
	r.mu.Lock()
	var ps []*proc
	for _, l := range r.procs {
		ps = append(ps, l...)
	}
	r.mu.Unlock()
	for _, p := range ps {
		if p.creator != 0 && !k.MadeBy(p.pid, p.start, p.creator) {
			k.Started(p.pid, p.creator, p.start)
		}
	}
}

// Where the kernel's own starts say nothing of a process (or name another
// maker), what the start report said of who made it is unconfirmed.
func TestStartReportAloneIsUnconfirmed(t *testing.T) {
	r := originRecord(t)
	r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
	r.StartedFrom(600, 100, 500, at(12), pythonw, 0, 0)
	if _, _, _, confirmed, _ := r.Origin(600, at(12)); confirmed {
		t.Fatal("confirmed on a start report alone")
	}
	k := r.Kernel()
	k.Began(t0)
	k.Started(600, 100, at(12)) // the kernel says Explorer made it
	if _, _, _, confirmed, _ := r.Origin(600, at(12)); confirmed {
		t.Fatal("confirmed against the kernel's word")
	}
	if got := r.Lineage(600, at(12), 3); len(got) == 0 || !got[0].Unconfirmed {
		t.Fatalf("lineage %+v", got)
	}
}

// Ends lost, and a number used again by an innocent process created later
// (which then makes a child of its own): neither the innocent one nor its
// child is ever taken for the caught program's.
func TestReusedNumberAfterLostEndsIsNotTheCatchs(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(10))
	k.Started(600, 500, kat(11))
	k.Started(700, 600, kat(12))
	k.Lost(kat(12.5), kat(14)) // (600's and 700's ends among what was lost)
	// 600 again: an innocent process created at 15; its start was lost too
	k.Started(800, 600, kat(16))
	alive := func(pid uint32, at time.Time) bool {
		created := map[uint32]time.Time{600: kat(15), 800: kat(16)}[pid]
		return !created.IsZero() && !created.After(at)
	}
	got, ok := k.Made(500, kat(10), 6, 256, alive)
	if ok {
		t.Error("complete despite the loss")
	}
	for _, c := range got {
		if c.PID == 800 || (c.PID == 600 && !c.Ended) {
			t.Fatalf("made %+v", got)
		}
	}
}

// The kernel's events stop for a while and are read again: the time they
// weren't read is a gap. An end not seen then, and the number used again
// by an innocent program that then makes a child, never makes that child
// the caught program's.
func TestTimeOffIsAGap(t *testing.T) {
	k := kernelOn()
	k.Started(500, 100, kat(10))
	k.Started(600, 500, kat(11))
	k.Stopped("something stopped it") // (600 ends, an innocent one gets 600 at 14: not seen)
	k.Began(kat(20))
	k.Started(800, 600, kat(21)) // (the innocent 600 starts 800)
	alive := func(pid uint32, at time.Time) bool {
		created := map[uint32]time.Time{600: kat(14), 800: kat(21)}[pid]
		return !created.IsZero() && !created.After(at)
	}
	got, ok := k.Made(500, kat(10), 6, 256, alive)
	if ok {
		t.Error("complete despite the time off")
	}
	for _, c := range got {
		if c.PID == 800 || (c.PID == 600 && !c.Ended) {
			t.Fatalf("made %+v", got)
		}
	}
	if !madePIDs(got)[600] {
		t.Errorf("600 (ended) not listed: %+v", got)
	}
}
