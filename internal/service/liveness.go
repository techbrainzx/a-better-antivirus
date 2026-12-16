package service

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
)

// liveness is whether the service's own loops still move (round 6 of
// security fixes D: a lock-up of the service went unnoticed). The main loop
// ticks at each turn (it turns at least once a minute: the sign-of-life
// ticker), and each bait event's handling is timed from its start to its
// end. The main loop stuck for offwatch.HangLimit is a hang (one bait
// event's handling stuck is only logged: round 7): see watchHang, and
// offwatch/hang.go for the rest of the picture.
type liveness struct {
	mu     sync.Mutex
	mainAt time.Time
	next   int
	busy   map[int]time.Time
	// condemned: a hang was found and the service is ending itself for it
	// (Linux: systemd isn't told it's alive any more, either).
	condemned bool
}

func (l *liveness) tickMain(now time.Time) {
	l.mu.Lock()
	l.mainAt = now
	l.mu.Unlock()
}

// begin is the start of one event's handling; end(its token) its end.
func (l *liveness) begin(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy == nil {
		l.busy = map[int]time.Time{}
	}
	l.next++
	l.busy[l.next] = now
	return l.next
}

func (l *liveness) end(tok int) {
	l.mu.Lock()
	delete(l.busy, tok)
	l.mu.Unlock()
}

// stuck says which loop hasn't moved for limit ("" none). Only the main
// loop counts (round 7): one bait event's handling stuck holds that one
// program's events only (queue.go), so ABA as a whole goes on catching,
// and a program that can make its own check hang mustn't be able to
// restart ABA at times it chooses. Those are slow (below), not a hang.
func (l *liveness) stuck(now time.Time, limit time.Duration) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.mainAt.IsZero() && now.Sub(l.mainAt) > limit {
		return "its main loop"
	}
	return ""
}

// slow: how many bait events' handling has gone on for limit, and the
// longest one's start, each told once (said: the ones told already).
func (l *liveness) slow(now time.Time, limit time.Duration, said map[int]bool) (fresh int, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for tok, at := range l.busy {
		if now.Sub(at) > limit {
			n++
			if !said[tok] {
				said[tok] = true
				fresh++
			}
		}
	}
	for tok := range said {
		if _, ok := l.busy[tok]; !ok {
			delete(said, tok)
		}
	}
	return fresh, n
}

// alive: nothing stuck for limit, and no hang being acted on.
func (l *liveness) alive(now time.Time, limit time.Duration) bool {
	l.mu.Lock()
	c := l.condemned
	l.mu.Unlock()
	return !c && l.stuck(now, limit) == ""
}

// The hang watch's hands (tests stand in for them).
var (
	hangEvery = 30 * time.Second
	hangFile  = offwatch.HangFile
	hangExit  = func() { os.Exit(3) }
)

// watchHang looks every hangEvery whether a loop is stuck. One stuck for
// offwatch.HangLimit ends the service, so that the system's service manager
// starts it again, at most offwatch.HangRestarts times an hour; after that
// it's left as it is (logged once), and the stop check tells about it.
// Nothing here takes a lock any other part of the service takes, but the
// liveness one.
func (s *server) watchHang(ctx context.Context) {
	t := time.NewTicker(hangEvery)
	defer t.Stop()
	said := false
	slow := map[int]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.hangCheck(time.Now(), &said) {
			return
		}
		if fresh, n := s.live.slow(time.Now(), offwatch.HangLimit, slow); fresh > 0 {
			s.log.Printf("the handling of %d bait event(s) has gone on for more than %v (a file that doesn't answer?): left to finish; the rest of ABA goes on catching", n, offwatch.HangLimit)
		}
	}
}

// hangCheck is one look (see watchHang); true: the service is ending.
func (s *server) hangCheck(now time.Time, said *bool) bool {
	what := s.live.stuck(now, offwatch.HangLimit)
	if at := s.watchStuckSince(); what == "" && !at.IsZero() && now.Sub(at) > offwatch.HangLimit {
		// The Mac's bait watch: one of eslogger's reports whose handling
		// never ends holds every later one, so no bait open is seen (Mac
		// look 3 on 4i: 15 minutes, until a restart). Unlike one program's
		// event (below), that's the whole watch.
		what = "its bait watch: the handling of one file event"
	}
	if what == "" {
		*said = false
		return false
	}
	ok, n := offwatch.NoteHangRestart(hangFile(), now)
	if !ok {
		if !*said {
			s.log.Printf("ABA's service has stopped responding (%s), and was restarted %d times in the last hour for it already: left as it is", what, n)
			*said = true
		}
		return false
	}
	s.live.mu.Lock()
	s.live.condemned = true
	s.live.mu.Unlock()
	s.log.Printf("ABA's service has stopped responding (%s, for %v): ending it so that the system starts it again (%d of %d this hour)", what, offwatch.HangLimit, n, offwatch.HangRestarts)
	hangExit()
	return true
}
