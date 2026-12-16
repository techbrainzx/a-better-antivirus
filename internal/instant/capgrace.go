package instant

// The hold cap's timer, and its one grace after a stop (Windows' guard,
// instant_windows.go; kept apart, with no Windows calls, so its tests run
// anywhere with a fake clock).
//
// The cap (maxHold) lets a guard's paused opener go when the guard hasn't
// within 10 s: it protects the PC from a guard that hangs. Its timer counts
// the steady clock, which goes on while ABA, or the whole PC, isn't running
// (a VM's clock catches up when it runs again). After such a stop longer
// than the cap, the cap and the guard come back at the same moment, and the
// cap could let the opener go before the guard had judged it: unnamed, and
// in a burst (several caps at once, two openers waking together) nobody is.
//
// So a cap whose timer runs more than capLateBy after it was due (ABA, or
// the PC, didn't run when it was due) gives the guard capGrace more first:
// once per held open, never more, never chained. A guard that finishes
// meanwhile lets go itself, and names its opener; one that hasn't is let go
// as before, and the line says it got the grace. When ABA runs normally
// nothing changes: the cap fires on time, and lets go then.
//
// What it costs (docs/limitations.md): after a stop of ABA's service alone,
// a program paused in a bait's open meanwhile waits up to 2 s more once ABA
// runs again.

import (
	"sync"
	"time"
)

const (
	// capLateBy: a cap timer that runs this much after it was due found ABA
	// (or the PC) not running when it was due.
	capLateBy = time.Second
	// capGrace: the guard's one extra time to finish, then.
	capGrace = 2 * time.Second
)

// capClock is the clock the cap runs on (a fake one in tests).
type capClock interface {
	Now() time.Time
	// AfterFunc runs f after d (in a goroutine of its own); the func it
	// returns stops that, reporting whether it did before f ran.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// theCapClock is the clock every guard's cap runs on.
var theCapClock capClock = realClock{}

// holdCap is the hold cap of one held open.
type holdCap struct {
	clock      capClock
	start, due time.Time

	mu     sync.Mutex
	stop   func() bool
	over   bool // fired, or stopped
	graced bool // the grace was given
}

// startCap starts the cap of one held open: fire runs after d, unless Stop
// comes first, with how long the open had been held (by c) and whether the
// grace was given. When its timer runs more than capLateBy after it was
// due, onGrace is told how late, and fire waits capGrace more, once.
func startCap(c capClock, d time.Duration, onGrace func(late time.Duration), fire func(held time.Duration, graced bool)) *holdCap {
	h := &holdCap{clock: c, start: c.Now()}
	h.due = h.start.Add(d)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stop = c.AfterFunc(d, func() { h.ring(onGrace, fire) })
	return h
}

func (h *holdCap) ring(onGrace func(time.Duration), fire func(time.Duration, bool)) {
	h.mu.Lock()
	if h.over {
		h.mu.Unlock()
		return
	}
	now := h.clock.Now()
	if late := now.Sub(h.due); !h.graced && late > capLateBy {
		h.graced = true
		h.stop = h.clock.AfterFunc(capGrace, func() { h.ring(onGrace, fire) })
		h.mu.Unlock()
		if onGrace != nil {
			onGrace(late)
		}
		return
	}
	h.over = true
	graced := h.graced
	h.mu.Unlock()
	fire(now.Sub(h.start), graced)
}

// Stop ends the cap (the guard let go itself): true when it hadn't fired.
func (h *holdCap) Stop() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.over {
		return false
	}
	h.over = true
	if h.stop != nil {
		h.stop()
	}
	return true
}
