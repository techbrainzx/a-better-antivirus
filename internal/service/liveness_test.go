package service

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
)

// Round 6 (the fifth re-check's Q1): a stuck main loop is a hang: the
// service ends itself so that the system starts it again, at most three
// times an hour. Round 7: a bait event whose handling never ends isn't.
func TestHangWatchEndsAStuckServiceThreeTimesAnHour(t *testing.T) {
	defer func(f func() string, x func()) { hangFile, hangExit = f, x }(hangFile, hangExit)
	file := filepath.Join(t.TempDir(), "hangs.json")
	hangFile = func() string { return file }
	exits := 0
	hangExit = func() { exits++ }
	now := time.Now()
	s := &server{log: logx.New(filepath.Join(t.TempDir(), "log"), false)}
	s.live.tickMain(now)
	said := false
	if s.hangCheck(now.Add(time.Minute), &said) || exits != 0 || !s.live.alive(now.Add(time.Minute), offwatch.HangLimit) {
		t.Fatal("a moving service ended")
	}
	// An event's handling stuck (round 7): logged, not a hang. The service
	// goes on, and its sign of life with it.
	tok := s.live.begin(now)
	later := now.Add(offwatch.HangLimit + time.Second)
	s.live.tickMain(later)
	if s.live.stuck(later, offwatch.HangLimit) != "" || !s.live.alive(later, offwatch.HangLimit) {
		t.Fatal("one stuck event is a hang")
	}
	if s.hangCheck(later, &said) || exits != 0 {
		t.Fatalf("stuck event: exits %d", exits)
	}
	s.live.end(tok)
	// The main loop stuck: ended three times, then left as it is.
	for i := 1; i <= 4; i++ {
		at := later.Add(time.Duration(i) * time.Minute)
		s.live.mu.Lock()
		s.live.mainAt = at.Add(-offwatch.HangLimit - time.Second)
		s.live.condemned = false
		s.live.mu.Unlock()
		ended := s.hangCheck(at, &said)
		if want := i <= 3; ended != want || exits != min(i, 3) {
			t.Fatalf("hang %d: ended %v, exits %d", i, ended, exits)
		}
	}
	if !said {
		t.Fatal("the fourth hang in an hour isn't logged")
	}
}

// Round 7 (the sixth re-check, item 4a): one program whose check hangs
// (its file on a share that stopped answering) doesn't restart ABA, nor
// keep it from catching the next program; and the check that had no time
// limit (is it ABA itself, on macOS and Linux) gives up as a failed one.
func TestAHungCheckDoesntRestartABAOrStopOtherCatches(t *testing.T) {
	defer func(f func() string, x func()) { hangFile, hangExit = f, x }(hangFile, hangExit)
	file := filepath.Join(t.TempDir(), "hangs.json")
	hangFile = func() string { return file }
	var exits atomic.Int32
	hangExit = func() { exits.Add(1) }
	s := &server{log: logx.New(filepath.Join(t.TempDir(), "log"), false)}
	done := make(chan struct{})
	defer close(done)
	hung := make(chan struct{})
	defer close(hung)
	caught := make(chan uint32, 4)
	started := make(chan struct{})
	d := newDispatcher(done, func(oa *detect.Access) {
		tok := s.live.begin(time.Now())
		defer s.live.end(tok)
		if oa.PID == 1 {
			close(started)
			<-hung
		}
		caught <- oa.PID
	})
	d.push(&detect.Access{PID: 1}, nil)
	<-started
	d.push(&detect.Access{PID: 2}, nil)
	select {
	case pid := <-caught:
		if pid != 2 {
			t.Fatalf("caught %d", pid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the next program wasn't caught behind the hung check")
	}
	later := time.Now().Add(offwatch.HangLimit + time.Minute)
	s.live.tickMain(later)
	said := false
	if s.hangCheck(later, &said) || exits.Load() != 0 || !s.live.alive(later, offwatch.HangLimit) {
		t.Fatalf("a hung check restarted ABA (exits %d)", exits.Load())
	}
	if fresh, n := s.live.slow(later, offwatch.HangLimit, map[int]bool{}); fresh != 1 || n != 1 {
		t.Fatalf("slow: %d %d", fresh, n)
	}
}
