package engine

import "time"

// One open by one program is one alert.
//
// Windows 11's Notepad opens a file twice to show it, and the event log
// says so twice, a few milliseconds apart. Each word goes to a worker of
// its own: both looked for an alert about Notepad, found none yet (the
// first was still being made: its signature, its starter, its words), and
// both made one (PC test 2026-12-14, N2: two identical alerts for every
// open). A later word of a process whose new alert is in the making now
// waits for that alert to be on record, and then joins it the way every
// later read does (handle's aggregation: the same bait again is folded,
// another bait is a line in it). Only the same process (number and start
// time): never two programs, and the first word is never the one dropped.
// The instant path's catches are left as they are (each freeze its own
// alert).

// procKey is one process: its number and when it started.
type procKey struct {
	pid uint32
	ct  int64
}

// makingWait bounds how long a later word waits for the one before it
// (its alert is made in well under a second; seconds on a slow PC, a slow
// signature check): past it, it's judged on its own, as before.
const makingWait = 10 * time.Second

// startMaking waits while another word of pid's (started at ct) reads is
// being handled (at most makingWait), then notes that this one is; made
// says it's done, or that its new alert is on record: what waited goes on
// then, and joins that alert. Safe to call more than once.
func (e *Engine) startMaking(pid uint32, ct int64) (made func()) {
	k := procKey{pid, ct}
	deadline := time.Now().Add(makingWait)
	for {
		e.makingMu.Lock()
		if e.making == nil {
			e.making = map[procKey]chan struct{}{}
		}
		busy := e.making[k]
		if busy == nil {
			break // (still locked)
		}
		e.makingMu.Unlock()
		left := time.Until(deadline)
		if left <= 0 {
			return func() {} // (judged on its own, as before)
		}
		select {
		case <-busy:
		case <-time.After(left):
		}
	}
	ch := make(chan struct{})
	e.making[k] = ch
	e.makingMu.Unlock()
	return func() {
		e.makingMu.Lock()
		defer e.makingMu.Unlock()
		if e.making[k] == ch {
			delete(e.making, k)
			close(ch)
		}
	}
}
