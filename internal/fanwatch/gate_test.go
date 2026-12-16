package fanwatch

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// admit is what Watcher.event does with one open: a held slot, a late slot,
// or noted to be reported with the rest of its process's.
func admit(g *gate, pid uint32, bait string) string {
	switch {
	case g.hold(pid):
		return "held"
	case g.lateSlot(pid):
		g.count(1)
		return "late"
	default:
		g.note(pid, bait)
		return "noted"
	}
}

// A wave of held opens from many programs never has more than maxHeld
// decisions running (or openers waiting), nor more than maxLate judged
// after the fact at once; every open past that is reported to the judge,
// each program's once, never dropped. It's said at most once a minute.
func TestGateBoundsAWave(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var lines []string
	g := newGate(maxHeld, maxLate)
	g.now = func() time.Time { return now }
	g.logf = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }

	n := map[string]int{}
	for i := 0; i < 1000; i++ { // 1000 opens by 100 programs while every decision is slow (none ends)
		n[admit(g, uint32(1000+i%100), fmt.Sprintf("bait-%d", i%7))]++
		now = now.Add(10 * time.Millisecond)
	}
	if n["held"] != maxHeld || n["late"] != maxLate || n["noted"] != 1000-maxHeld-maxLate {
		t.Fatalf("held %d late %d noted %d", n["held"], n["late"], n["noted"])
	}
	over := g.take()
	opens := 0
	for _, o := range over {
		opens += o.Opens
		if len(o.Baits) == 0 {
			t.Errorf("pid %d reported without a bait", o.PID)
		}
		if o.Flood {
			t.Errorf("pid %d was one of a crowd, not past its own share, but reported as a flood", o.PID)
		}
	}
	if len(over) != 100 || opens != n["noted"] {
		t.Fatalf("%d programs reported with %d opens; want 100 with %d", len(over), opens, n["noted"])
	}
	if g.take() != nil {
		t.Fatal("reported twice")
	}
	// 10 s of opens: the first one said so, the rest wait for the minute.
	if len(lines) != 1 {
		t.Fatalf("%d lines in 10 s, want 1: %q", len(lines), lines)
	}
	now = now.Add(time.Minute)
	g.count(1)
	if len(lines) != 2 {
		t.Fatalf("no line after a minute: %q", lines)
	}
	// Slots free up as decisions end.
	for i := 0; i < perPID; i++ {
		g.unhold(1000)
	}
	if !g.hold(1000) {
		t.Fatal("no slot after decisions ended")
	}
}

// One program opening baits by the hundred at once takes its share of the
// slots, no more: the next program's open is still held and decided before
// it goes ahead. Every open of the flooder past its share is reported, as a
// flood.
func TestGateOneFlooderLeavesRoomAndIsReported(t *testing.T) {
	g := newGate(maxHeld, maxLate)
	const flooder = 4242
	n := map[string]int{}
	for i := 0; i < 500; i++ {
		n[admit(g, flooder, fmt.Sprintf("bait-%d", i%40))]++
	}
	if n["held"] != perPID || n["late"] != perPIDLate || n["noted"] != 500-perPID-perPIDLate {
		t.Fatalf("flooder: held %d late %d noted %d", n["held"], n["late"], n["noted"])
	}
	if got := admit(g, 7, "bait-0"); got != "held" {
		t.Fatalf("another program's open during the flood: %s, want held", got)
	}
	over := g.take()
	if len(over) != 1 || over[0].PID != flooder || !over[0].Flood || over[0].Opens != n["noted"] {
		t.Fatalf("reported: %+v", over)
	}
	if len(over[0].Baits) != maxOverBaits {
		t.Errorf("%d baits named, want the first %d", len(over[0].Baits), maxOverBaits)
	}
}

// Slots are safe to take and give back from many goroutines.
func TestGateConcurrent(t *testing.T) {
	g := newGate(4, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	most, cur := 0, 0
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pid := uint32(i % 9)
			if !g.hold(pid) {
				return
			}
			mu.Lock()
			cur++
			if cur > most {
				most = cur
			}
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			cur--
			mu.Unlock()
			g.unhold(pid)
		}()
	}
	wg.Wait()
	if most > 4 {
		t.Fatalf("%d decisions at once, want at most 4", most)
	}
}

// Security review 2026-12-14, U02 (the slot-filling variant): an open that
// got no held slot because other programs' opens took them all is
// "crowded" (judged after the fact, strictly); one past its own share
// isn't (that's its own flood).
func TestGateCrowded(t *testing.T) {
	g := newGate(8, 8)
	for p := uint32(1); p <= 2; p++ {
		for i := 0; i < perPID; i++ {
			if !g.hold(p) {
				t.Fatalf("pid %d's hold %d refused", p, i)
			}
		}
	}
	if g.hold(9) || !g.crowded(9) {
		t.Fatal("pid 9 found every hold taken by others, and wasn't crowded")
	}
	if g.hold(1) || g.crowded(1) {
		t.Fatal("pid 1, past its own share, was taken as crowded out")
	}
	g.unhold(2)
	if g.crowded(9) {
		t.Fatal("a free hold, and still crowded")
	}
}
