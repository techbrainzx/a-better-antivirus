package instant

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeClock is a clock tests move by hand.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newWave(c *fakeClock, log *[]string) *Wave {
	return &Wave{Now: c.now, Logf: func(f string, a ...any) { *log = append(*log, fmt.Sprintf(f, a...)) }}
}

// A reader judged harmless passes its next opens without the full job, for
// a while after its last one; nobody else does, and a reader that turns
// suspect stops passing at once.
func TestWavePassesAReaderJudgedHarmless(t *testing.T) {
	c := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	var log []string
	v := newWave(c, &log)
	indexer := Reader{PID: 812, Created: 111}
	stealer := Reader{PID: 4040, Created: 222}

	if m := v.Mode(); m != Full {
		t.Fatalf("nobody judged yet: mode %v, want full", m)
	}
	if v.Passable([]Reader{indexer}, 7) {
		t.Fatal("a reader never judged passed")
	}
	v.Harmless(indexer)
	if m := v.Mode(); m != Pass {
		t.Fatalf("a harmless reader at work: mode %v, want pass", m)
	}
	// Its walk over the baits: one open every 20 s for 10 minutes keeps passing.
	for i := 0; i < 30; i++ {
		c.add(20 * time.Second)
		if !v.Passable([]Reader{indexer}, 7) {
			t.Fatalf("open %d of the indexer's walk wasn't passed", i)
		}
	}
	// The same number reused by another program (another start) doesn't pass.
	if v.Passable([]Reader{{PID: 812, Created: 999}}, 7) {
		t.Fatal("a reused process number passed")
	}
	// A stealer paused alongside it: the full job, for both.
	if v.Passable([]Reader{indexer, stealer}, 7) {
		t.Fatal("an unknown reader paused next to the harmless one passed")
	}
	// ABA itself paused alongside the harmless reader: passes.
	if !v.Passable([]Reader{indexer, {PID: 7}}, 7) {
		t.Fatal("ABA's own thread next to the harmless reader stopped the pass")
	}
	// Nobody paused: not passable (the full job looks back for a late guard).
	if v.Passable(nil, 7) {
		t.Fatal("an open with nobody paused passed")
	}
	// Quiet for longer than passFor: judged in full again.
	c.add(passFor + time.Second)
	if v.Passable([]Reader{indexer}, 7) {
		t.Fatal("a reader passed long after its last judged open")
	}
	if m := v.Mode(); m != Full {
		t.Fatalf("list expired: mode %v, want full", m)
	}
	// Suspect: off the list at once.
	v.Harmless(indexer)
	v.Suspect(indexer)
	if v.Passable([]Reader{indexer}, 7) {
		t.Fatal("a reader passed after it turned suspect")
	}
}

// When finding who's paused gets slow (Windows answering slower and slower,
// as in round 6: 1 s, then 4-44 s), the guards stop asking for a while and
// say so once; then they try again, and say that too.
func TestWaveShedsWhenAnswersAreSlow(t *testing.T) {
	c := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	var log []string
	v := newWave(c, &log)

	// Normal answers, even a slowish one: nothing changes.
	for _, d := range []time.Duration{80 * time.Millisecond, 250 * time.Millisecond, 1500 * time.Millisecond, 2 * time.Second} {
		v.Answer(d)
		c.add(5 * time.Second)
	}
	if m := v.Mode(); m != Full {
		t.Fatalf("normal answers: mode %v, want full", m)
	}
	// One slow answer is no wave; two within a minute are.
	v.Answer(4 * time.Second)
	if m := v.Mode(); m != Full {
		t.Fatalf("one slow answer: mode %v, want full", m)
	}
	c.add(70 * time.Second)
	v.Answer(4 * time.Second) // the first one is over a minute old
	if m := v.Mode(); m != Full {
		t.Fatalf("two slow answers a minute apart: mode %v, want full", m)
	}
	c.add(10 * time.Second)
	v.Answer(5 * time.Second)
	if m := v.Mode(); m != Shed {
		t.Fatalf("two slow answers within a minute: mode %v, want shed", m)
	}
	if len(log) != 1 || !strings.Contains(log[0], "letting bait opens go at once") {
		t.Fatalf("shedding said %q, want one line", log)
	}
	// Every open meanwhile is shed, and no more lines are written.
	for i := 0; i < 50; i++ {
		c.add(500 * time.Millisecond)
		if m := v.Mode(); m != Shed {
			t.Fatalf("open %d while shedding: mode %v", i, m)
		}
	}
	if len(log) != 1 {
		t.Fatalf("shedding wrote %d lines, want 1: %q", len(log), log)
	}
	// After shedFor: back to the full job, said once with the count.
	c.add(shedFor)
	if m := v.Mode(); m != Full {
		t.Fatalf("after shedding: mode %v, want full", m)
	}
	if len(log) != 2 || !strings.Contains(log[1], "back to judging every bait open in full (51 let go at once") {
		t.Fatalf("end of shedding said %q", log)
	}
	// One very slow answer is enough.
	v.Answer(9 * time.Second)
	if m := v.Mode(); m != Shed {
		t.Fatalf("a 9 s answer: mode %v, want shed", m)
	}
}

// Many readers judged harmless don't grow the list without a bound.
func TestWaveListIsBounded(t *testing.T) {
	c := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	var log []string
	v := newWave(c, &log)
	for i := 0; i < 10*maxPassers; i++ {
		v.Harmless(Reader{PID: uint32(i + 10), Created: int64(i)})
	}
	if n := len(v.passers); n > maxPassers {
		t.Fatalf("%d readers on the list, want at most %d", n, maxPassers)
	}
	// Expired entries make room.
	c.add(passFor + time.Second)
	v.Harmless(Reader{PID: 99999, Created: 1})
	if !v.Passes(Reader{PID: 99999, Created: 1}) {
		t.Fatal("a new harmless reader found no room after the list expired")
	}
}
