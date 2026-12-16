package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// B14 once more (round-4 PC night, e2e on the final rc): the instant path
// caught stealer4 reading the custom bait; the test released it and killed
// it. 7.5 s later the Security log's word of that same read came in. The
// process had exited, so ABA's record of process starts said which one it
// was, but joining the open alert compared that with the start time of
// whatever has the number now (nothing): a second alert, for one read.
func TestLateWordOfACatchThatHasExitedJoinsItsAlert(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	img := `C:\Users\bob\AppData\Local\Temp\stealer4.exe`
	f.images[100] = img
	f.created = map[uint32]int64{100: 4444}
	open := time.Now().Add(-400 * time.Millisecond)
	if !e.DecideInstant(100, desktopBait) {
		t.Fatal("it wasn't frozen inside its open")
	}
	e.HandleOpen(100, desktopBait, open, []uint32{100})
	f.state.Frozen, f.state.Blocked = nil, nil // you released it
	e.mu.Lock()
	e.claimed[100] = pidMark{at: time.Now().Add(-claimDedupe)}
	e.mu.Unlock()
	// then it was killed; the record of process starts still knows it
	f.gone = map[uint32]bool{100: true}
	f.starts = map[uint32]procinfo.Ancestor{100: {PID: 100, CreateTime: 4444, Image: img}}
	time.Sleep(20 * time.Millisecond)

	read := ev(100, img, desktopBait, 1)
	read.Time = open.Add(200 * time.Millisecond) // the read the catch was about
	e.HandleAccess(read)
	if len(f.saved) != 1 {
		t.Fatalf("one read by one process, %d alerts", len(f.saved))
	}
}
