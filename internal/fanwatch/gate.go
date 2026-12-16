package fanwatch

// How many bait opens are decided at once (kept apart from the fanotify
// calls, so its test runs anywhere).
//
// Each open of a bait is decided in a goroutine of its own, and a held one
// (a permission event) keeps its opener waiting inside open() until then,
// up to Timeout. A harmless program walking every file (tracker-miner,
// baloo, a backup, a virus scan) opens the baits too, possibly many at
// once; on a busy PC the decisions slow down, and without a bound every
// waiting open is one more goroutine, one more file descriptor held, and
// one more program paused for up to Timeout (Windows round 6, 2026-12-09:
// the same kind of wave held openers for 44 s there). So:
//
//   - at most maxHeld held opens are decided at once, and at most perPID of
//     them are one process's: one program opening baits by the hundred
//     can't take every slot and leave the next program's open unheld;
//   - an open that gets no held slot goes ahead at once and is judged after
//     the fact, like an open seen without permission events: at most maxLate
//     of those at once, perPIDLate of them one process's;
//   - an open that gets neither is never just let go: it's noted against its
//     process (over), and every process with opens noted is reported to the
//     judge once, by one goroutine, with how many and which baits
//     (overflow). A process past its own share (more than perPID +
//     perPIDLate bait opens under way at the same moment) is reported as a
//     flood: no program needs that many of the fake secrets at once, and the
//     judge weighs it as such.

import (
	"fmt"
	"sync"
	"time"
)

const (
	maxHeld    = 32
	maxLate    = 64
	perPID     = 4
	perPIDLate = 4
	// maxOver is how many processes' opens can wait to be reported at once:
	// past that (thousands of processes opening baits at the same moment)
	// they're counted, and said.
	maxOver = 4096
)

// overflow is what one process opened past the slots, reported together.
type overflow struct {
	PID   uint32
	Opens int      // opens noted
	Baits []string // which baits (each once, at most maxOverBaits)
	Flood bool     // it was past its own share, not just in a crowd
	First time.Time
}

const maxOverBaits = 16

type gate struct {
	maxHeld, maxLate, perPID, perPIDLate int

	now  func() time.Time // (tests)
	logf func(format string, args ...any)

	mu             sync.Mutex
	held, late     int
	heldBy, lateBy map[uint32]int
	over           map[uint32]*overflow
	since          time.Time // start of the minute counted
	shed, noted    int
	dropped        int
	wake           chan struct{} // something to report (capacity 1)
}

func newGate(held, late int) *gate {
	return &gate{maxHeld: held, maxLate: late, perPID: perPID, perPIDLate: perPIDLate,
		heldBy: map[uint32]int{}, lateBy: map[uint32]int{}, over: map[uint32]*overflow{}, wake: make(chan struct{}, 1)}
}

func (g *gate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// hold takes a slot for a held open's decision of pid's; false when they're
// all taken, or pid has its share.
func (g *gate) hold(pid uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held >= g.maxHeld || g.heldBy[pid] >= g.perPID {
		return false
	}
	g.held++
	g.heldBy[pid]++
	return true
}

func (g *gate) unhold(pid uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held--
	if g.heldBy[pid]--; g.heldBy[pid] <= 0 {
		delete(g.heldBy, pid)
	}
}

// crowded reports whether pid's open got no held slot because the slots
// were all taken by other programs' opens (not because pid had its share):
// the hold it would have had is missing through no doing of its own.
func (g *gate) crowded(pid uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held >= g.maxHeld && g.heldBy[pid] < g.perPID
}

// lateSlot takes a slot for an open of pid's judged after the fact; false
// when they're all taken, or pid has its share.
func (g *gate) lateSlot(pid uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.late >= g.maxLate || g.lateBy[pid] >= g.perPIDLate {
		return false
	}
	g.late++
	g.lateBy[pid]++
	return true
}

func (g *gate) unlate(pid uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.late--
	if g.lateBy[pid]--; g.lateBy[pid] <= 0 {
		delete(g.lateBy, pid)
	}
}

// note keeps an open of pid's that got no slot, to be reported with the
// rest of its kind (take).
func (g *gate) note(pid uint32, bait string) {
	g.mu.Lock()
	o := g.over[pid]
	if o == nil {
		if len(g.over) >= maxOver {
			g.dropped++
			g.mu.Unlock()
			g.count(0)
			return
		}
		o = &overflow{PID: pid, First: g.clock()}
		g.over[pid] = o
	}
	o.Opens++
	g.noted++
	if g.heldBy[pid]+g.lateBy[pid] >= g.perPID+g.perPIDLate {
		o.Flood = true
	}
	known := false
	for _, b := range o.Baits {
		known = known || b == bait
	}
	if !known && len(o.Baits) < maxOverBaits {
		o.Baits = append(o.Baits, bait)
	}
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
	g.count(0)
}

// take hands over everything noted so far.
func (g *gate) take() []*overflow {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.over) == 0 {
		return nil
	}
	out := make([]*overflow, 0, len(g.over))
	for _, o := range g.over {
		out = append(out, o)
	}
	g.over = map[uint32]*overflow{}
	return out
}

// count notes opens let go unheld (shed), and says how a wave went at most
// once a minute.
func (g *gate) count(shed int) {
	g.mu.Lock()
	now := g.clock()
	if g.since.IsZero() {
		g.since = now
	}
	g.shed += shed
	var line string
	n := g.shed + g.noted + g.dropped
	if n > 0 && (now.Sub(g.since) >= time.Minute || n == 1) {
		line = fmt.Sprintf("fanotify: many bait opens at once (at most %d decisions, %d of one program's): %d let go without waiting for their verdict, judged after the fact; %d more reported to the judge by program",
			g.maxHeld, g.perPID, g.shed, g.noted)
		if g.dropped > 0 {
			line += fmt.Sprintf("; %d not judged (more than %d programs at once)", g.dropped, maxOver)
		}
		if n > 1 {
			g.since, g.shed, g.noted, g.dropped = now, 0, 0, 0
		}
	}
	g.mu.Unlock()
	if line != "" && g.logf != nil {
		g.logf("%s", line)
	}
}
