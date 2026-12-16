package service

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// Many asks about one file that never answers start one look, not one
// each; once it's been stuck longer than an ask's time, the next ask
// doesn't wait at all. Another file still gets its own look.
func TestOnceOneLookPerFile(t *testing.T) {
	stuck := make(chan struct{})
	defer close(stuck)
	var started atomic.Int32
	look := func() int { started.Add(1); <-stuck; return 1 }
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, skip := once("t1|stuck", 50*time.Millisecond, look); skip != safefile.SkipSlow {
				t.Errorf("a stuck look: %q", skip)
			}
		}()
	}
	wg.Wait()
	if n := started.Load(); n != 1 {
		t.Fatalf("%d looks started for one file", n)
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if _, skip := once("t1|stuck", 200*time.Millisecond, look); skip != safefile.SkipSlow || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("an ask about a file stuck for long waited %v (%q)", time.Since(start), skip)
	}
	if v, skip := once("t1|other", time.Second, func() int { return 7 }); skip != "" || v != 7 {
		t.Fatalf("another file: %d %q", v, skip)
	}
	// Answered: the next ask looks again (nothing kept here).
	n := 0
	for i := 0; i < 2; i++ {
		once("t1|again", time.Second, func() int { n++; return n })
	}
	if n != 2 {
		t.Fatalf("looked %d times", n)
	}
}

// Followers get the leader's answer.
func TestOnceFollowersShare(t *testing.T) {
	gate := make(chan struct{})
	var started atomic.Int32
	var wg sync.WaitGroup
	got := make(chan int, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, skip := once("t2|slowish", 2*time.Second, func() int { started.Add(1); <-gate; return 42 })
			if skip != "" {
				t.Errorf("skip %q", skip)
			}
			got <- v
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(got)
	for v := range got {
		if v != 42 {
			t.Errorf("got %d", v)
		}
	}
	if started.Load() != 1 {
		t.Errorf("%d looks", started.Load())
	}
}

// With every safefile slot taken, an ask is refused at once as busy (not
// slow: see provenance.UncheckedBusy); a look that panics is no answer.
func TestOnceBusyAndPanic(t *testing.T) {
	stuck := make(chan struct{})
	n := 0
	for safefile.Go(func() { <-stuck }) {
		n++
	}
	start := time.Now()
	_, skip := once("t3|busy", time.Second, func() int { return 1 })
	close(stuck)
	if skip != safefile.SkipBusy || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("all slots taken (%d): %q after %v", n, skip, time.Since(start))
	}
	for i := 0; i < 100; i++ {
		if _, skip := once("t3|after", time.Second, func() int { return 1 }); skip == "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, skip := once("t3|panic", time.Second, func() int { panic("x") }); skip != safefile.SkipCrashed {
		t.Fatalf("a panicking look: %q", skip)
	}
}
