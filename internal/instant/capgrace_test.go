package instant

import (
	"sort"
	"sync"
	"testing"
	"time"
)

// capFakeClock runs the cap's timers when the test moves the time on. Moving
// it a long way at once is a stop of ABA (or the PC): what was due meanwhile
// runs late, at the new time.
type capFakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*capFakeTimer
}

type capFakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func newCapClock() *capFakeClock {
	return &capFakeClock{now: time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)}
}

func (c *capFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *capFakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &capFakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// advance moves the time on by d, then runs what's due, earliest first.
func (c *capFakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var due []*capFakeTimer
		for _, t := range c.timers {
			if !t.stopped && !t.at.After(c.now) {
				due = append(due, t)
			}
		}
		sort.Slice(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
		for _, t := range due {
			t.stopped = true
		}
		c.mu.Unlock()
		if len(due) == 0 {
			return
		}
		for _, t := range due {
			t.f()
		}
	}
}

// capSeen is what one cap said.
type capSeen struct {
	graces []time.Duration
	fired  int
	held   time.Duration
	graced bool
}

func watchCap(c *capFakeClock, d time.Duration) (*holdCap, *capSeen) {
	s := &capSeen{}
	h := startCap(c, d, func(late time.Duration) { s.graces = append(s.graces, late) },
		func(held time.Duration, graced bool) { s.fired, s.held, s.graced = s.fired+1, held, graced })
	return h, s
}

// When ABA runs normally, the cap fires on time and lets go then: no grace.
func TestCapOnTimeIsUnchanged(t *testing.T) {
	c := newCapClock()
	_, s := watchCap(c, 10*time.Second)
	c.advance(9 * time.Second)
	if s.fired != 0 {
		t.Fatal("fired before it was due")
	}
	c.advance(time.Second)
	if s.fired != 1 || s.graced || len(s.graces) != 0 || s.held != 10*time.Second {
		t.Fatalf("on time: %+v", s)
	}
	// A timer a little late (under capLateBy) is on time too.
	c2 := newCapClock()
	_, s2 := watchCap(c2, 10*time.Second)
	c2.advance(10*time.Second + capLateBy)
	if s2.fired != 1 || s2.graced {
		t.Fatalf("late by capLateBy: %+v", s2)
	}
}

// A cap that comes late after a stop gives the guard 2 s; a guard that
// finishes meanwhile lets go itself (and names its opener): the cap never fires.
func TestLateCapGuardFinishesInTheGrace(t *testing.T) {
	c := newCapClock()
	h, s := watchCap(c, 10*time.Second)
	c.advance(53 * time.Second) // ABA (or the PC) stopped through the cap's moment
	if s.fired != 0 || len(s.graces) != 1 || s.graces[0] != 43*time.Second {
		t.Fatalf("late cap: %+v", s)
	}
	c.advance(time.Second) // the guard judged its opener
	if !h.Stop() {
		t.Fatal("the cap had fired already")
	}
	c.advance(10 * time.Second)
	if s.fired != 0 {
		t.Fatalf("the cap fired after the guard let go: %+v", s)
	}
}

// A guard that hasn't finished 2 s after the late cap is let go then, as
// before, and the cap says it gave the grace. Never a second grace, even
// when the grace's own timer runs late.
func TestLateCapGuardDoesNotFinish(t *testing.T) {
	c := newCapClock()
	_, s := watchCap(c, 10*time.Second)
	c.advance(53 * time.Second)
	c.advance(capGrace - time.Millisecond)
	if s.fired != 0 {
		t.Fatal("let go before the grace was over")
	}
	c.advance(time.Millisecond)
	if s.fired != 1 || !s.graced || s.held != 53*time.Second+capGrace || len(s.graces) != 1 {
		t.Fatalf("after the grace: %+v", s)
	}

	c2 := newCapClock()
	_, s2 := watchCap(c2, 10*time.Second)
	c2.advance(53 * time.Second)
	c2.advance(30 * time.Second) // a second stop, through the grace
	if s2.fired != 1 || len(s2.graces) != 1 {
		t.Fatalf("a grace chained: %+v", s2)
	}
}

// Several caps late at once (a burst held through a stop): each gets its own
// 2 s from its own late moment, and none waits on another.
func TestSeveralLateCapsEachGetTheirOwnGrace(t *testing.T) {
	c := newCapClock()
	var hs []*holdCap
	var ss []*capSeen
	for i := 0; i < 4; i++ {
		h, s := watchCap(c, 10*time.Second)
		hs, ss = append(hs, h), append(ss, s)
		c.advance(100 * time.Millisecond) // opened a moment apart
	}
	c.advance(50 * time.Second)
	for i, s := range ss {
		if len(s.graces) != 1 || s.fired != 0 {
			t.Fatalf("cap %d: %+v", i, s)
		}
	}
	hs[1].Stop() // its guard finished
	hs[2].Stop()
	c.advance(capGrace)
	for i, s := range ss {
		want := 1
		if i == 1 || i == 2 {
			want = 0
		}
		if s.fired != want {
			t.Fatalf("cap %d fired %d times, want %d: %+v", i, s.fired, want, s)
		}
		if s.fired == 1 && !s.graced {
			t.Fatalf("cap %d: no grace said", i)
		}
	}
}

// Stop after the cap fired says so (the guard's look then names nobody).
func TestCapStopAfterFire(t *testing.T) {
	c := newCapClock()
	h, s := watchCap(c, time.Second)
	c.advance(time.Second)
	if s.fired != 1 || h.Stop() {
		t.Fatalf("stop after fire: %+v", s)
	}
}
