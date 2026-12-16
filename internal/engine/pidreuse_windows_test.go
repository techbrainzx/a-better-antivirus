package engine

import (
	"testing"
	"time"
)

// B14 (test, run 3): a burst stealer got the number of the safe test's
// reader, caught a minute before and dealt with since. The instant path
// froze it inside its open; the event log's word of that same read came
// before the instant alert was on record, found the test's alert under the
// number, took it for "caught, then resumed by you", and froze and
// reported the stealer a second time. One process, one alert.
func TestInstantCatchOnAReusedNumberGetsOneAlert(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	f.created = map[uint32]int64{100: 1111}
	f.images[100] = `C:\Users\bob\AppData\Local\Temp\earlier.exe`
	if !e.DecideInstant(100, desktopBait) {
		t.Fatal("the earlier program wasn't frozen inside its open")
	}
	e.HandleOpen(100, desktopBait, time.Now(), []uint32{100})
	f.state.Frozen, f.state.Blocked = nil, nil // dealt with: resumed, then killed
	time.Sleep(20 * time.Millisecond)

	// It has ended; a stealer starts with its number and opens a bait.
	f.created[100] = 2222
	img := `C:\Users\bob\AppData\Local\Temp\burst2.exe`
	f.images[100] = img
	f.suspended = nil
	if ok, why := e.DecideInstantWhy(100, awsBait); !ok {
		t.Fatalf("the stealer wasn't frozen inside its open: %s", why)
	}
	// (The service freezes it, then raises the alert in the background;
	// the event log's word of the read gets in first.)
	e.HandleAccess(ev(100, img, awsBait, 1))
	e.HandleOpen(100, awsBait, time.Now(), []uint32{100})
	if len(f.saved) != 2 || len(f.suspended) != 0 {
		t.Fatalf("the stealer got %d alerts (want 1, plus the earlier program's), and the event log froze %v", len(f.saved)-1, f.suspended)
	}
}

// B14 again (test run 3's retest, the custom bait step): the instant path
// caught a reader, which is let go a moment before it's frozen, and read in
// that moment. The test resumed it, and only then did the event log's word
// of that read come in (6.8 s late, the PC was busy). It was made after the
// open the alert is timed by, so it looked like something done after the
// freeze was undone: a second alert. Made before the freeze, it's old news.
func TestReadBeforeTheFreezeLoggedAfterTheResumeIsOldNews(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	img := `C:\Users\bob\AppData\Local\Temp\stealer4.exe`
	f.images[100] = img
	open := time.Now().Add(-400 * time.Millisecond)
	if !e.DecideInstant(100, desktopBait) {
		t.Fatal("it wasn't frozen inside its open")
	}
	e.HandleOpen(100, desktopBait, open, []uint32{100})
	f.state.Frozen, f.state.Blocked = nil, nil // you resumed it
	e.mu.Lock()
	e.claimed[100] = pidMark{at: time.Now().Add(-claimDedupe)}
	e.mu.Unlock()
	time.Sleep(20 * time.Millisecond)

	read := ev(100, img, desktopBait, 1)
	read.Time = open.Add(200 * time.Millisecond) // after the open, before the freeze
	e.HandleAccess(read)
	if len(f.saved) != 1 {
		t.Fatalf("one process, %d alerts", len(f.saved))
	}

	// What it does after you resumed it is a new case, as before.
	e.HandleAccess(ev(100, img, awsBait, 1))
	if len(f.saved) != 2 {
		t.Fatalf("a read after the resume made %d alerts in all (want 2)", len(f.saved))
	}
}
