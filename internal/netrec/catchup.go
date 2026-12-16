package netrec

// Catching up: Windows hands its reports over about once a second, so what
// happened a moment ago may not have reached the record yet. Asking about
// it (what started a process that started a moment ago; what a frozen
// program sent) can be worth a short wait: the watcher sends itself a
// mark, has Windows hand over what it has, and waits to read the mark (a
// round, see Began).
//
// Many ask at once when many programs read baits at once (issue #149: ten
// stealers in the same second), and each asks again and again (who started
// it, more than once per decision; the background check after each freeze). Each
// asking for a round of its own, the rounds took each other's mark away,
// most waited their whole time out, and the freezes those answers were
// for came one after another, seconds late (test, 2026-12-07: up to 4.3 s).
// So there's one round at a time, and everyone who asks while it's under
// way waits for that one; and asking about a moment the record has already
// read past costs no wait at all.

import (
	"sync"
	"time"
)

// roundWait is how long one round tries at most. Whoever waits for it may
// give up sooner (their own timeout); the round goes on for the others.
const roundWait = 4 * time.Second

// settled is how long after an event Windows has surely handed it over to
// a reader that keeps up: its buffers are flushed every second (the
// session's FlushTimer), and in order. Once the record has read an event
// from that much after a moment, everything up to that moment is in.
const settled = 2 * time.Second

// catcher shares catch-up rounds between everyone asking at once.
type catcher struct {
	round func(timeout time.Duration) bool // one round: the watcher's
	now   func() time.Time

	// last is the time of the latest event read (zero: not known).
	last func() time.Time

	mu  sync.Mutex
	cur *catchRound // the round under way, if any
	// caught: everything that happened up to then has been read (the mark
	// of the latest round that made sure).
	caught time.Time
}

// catchRound is one round: done is closed when it ends, ok then says
// whether it made sure everything up to mark was read.
type catchRound struct {
	mark time.Time
	done chan struct{}
	ok   bool
}

// covered reports whether everything that happened up to t has been read
// already.
func (c *catcher) covered(t time.Time) bool {
	c.mu.Lock()
	caught := c.caught
	c.mu.Unlock()
	if !caught.IsZero() && !caught.Before(t) {
		return true
	}
	last := c.last()
	return !last.IsZero() && !last.Before(t.Add(settled))
}

// through makes sure everything that happened up to t has reached the
// record, waiting at most timeout; false if it couldn't make sure in time.
func (c *catcher) through(t time.Time, timeout time.Duration) bool {
	if now := c.now(); t.After(now) {
		t = now // (nothing has happened after now)
	}
	if c.covered(t) {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		rd := c.join(t)
		if rd == nil {
			return true // (a round that just ended made sure)
		}
		select {
		case <-rd.done:
		case <-timer.C:
			return c.covered(t)
		}
		if c.covered(t) {
			return true // (a round that made sure moved caught on)
		}
		if !rd.mark.Before(t) {
			return false // a round that would have covered it couldn't make sure
		}
		// (It began before t: the next one covers it.)
	}
}

// join returns the round under way, or starts one; nil when one that
// just ended covers t. A round under way that began before t won't cover
// t: it's returned anyway, to be waited for before the next one starts.
func (c *catcher) join(t time.Time) *catchRound {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil {
		return c.cur
	}
	if !c.caught.IsZero() && !c.caught.Before(t) {
		return nil
	}
	rd := &catchRound{mark: c.now(), done: make(chan struct{})}
	c.cur = rd
	go func() {
		ok := c.round(roundWait)
		c.mu.Lock()
		rd.ok = ok
		if ok && rd.mark.After(c.caught) {
			c.caught = rd.mark
		}
		c.cur = nil
		c.mu.Unlock()
		close(rd.done)
	}()
	return rd
}

// LastRead tells the record when the latest event it was handed happened
// (see settled): last returns that, zero if none yet. Set it before Began.
func (r *Record) LastRead(last func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = last
}

// caughtUpThrough is catcher.through for the record's watcher; false if
// there's none (the record isn't running, or can't catch up).
func (r *Record) caughtUpThrough(t time.Time, timeout time.Duration) bool {
	r.mu.Lock()
	c := r.catchUp
	r.mu.Unlock()
	return c != nil && c.through(t, timeout)
}
