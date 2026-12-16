package netrec

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #149 again (test, 2026-12-07): ten stealers read baits in the same
// second, and each decision asks the record what started its program,
// which started a moment ago. They share one catch-up round, rather than
// each taking the others' mark away and waiting its whole time out.
func TestManyAskingAtOnceShareOneRound(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(20) }
	var rounds atomic.Int32
	release := make(chan struct{})
	r.Began(at(0), func(time.Duration) bool {
		rounds.Add(1)
		<-release // (Windows handing its reports over)
		for i := 0; i < 10; i++ {
			pid := uint32(1000 + i)
			r.StartedSeq(pid, 500, at(19), `C:\Users\u\AppData\Local\Temp\burst.exe`, uint64(60+i), 41)
		}
		return true
	})
	r.StartedSeq(500, 100, at(18), `C:\lab\medium.exe`, 41, 0)
	r.Exited(500, at(18), at(19.1))
	var wg sync.WaitGroup
	got := make([]int, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i] = len(r.Lineage(uint32(1000+i), at(19), 6))
		}(i)
	}
	time.Sleep(50 * time.Millisecond) // (all of them asking)
	close(release)
	wg.Wait()
	if n := rounds.Load(); n != 1 {
		t.Fatalf("%d catch-up rounds for ten asking at once, want 1", n)
	}
	for i, n := range got {
		if n != 1 {
			t.Fatalf("reader %d: lineage has %d, want its launcher", i, n)
		}
	}
	// Asked again about the same moment: already caught up, no wait.
	r.Lineage(1000, at(19), 6)
	r.StartOf(4242, at(19.5))
	if n := rounds.Load(); n != 1 {
		t.Fatalf("asked again about a moment already caught up: %d rounds", n)
	}
}

// A moment the record has read past by more than Windows ever holds its
// reports back is in: nobody waits for it.
func TestReadPastIsNoWait(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(20) }
	r.LastRead(func() time.Time { return at(17) })
	var rounds atomic.Int32
	r.Began(at(0), func(time.Duration) bool { rounds.Add(1); return true })
	r.Lineage(1000, at(14), 6) // (at most at(15) matters: read past it by 2 s)
	r.StartOf(1000, at(13.5))
	if n := rounds.Load(); n != 0 {
		t.Fatalf("waited %d rounds for a moment read past long ago", n)
	}
	// Read past by less than that: a round.
	r.Lineage(1000, at(15.5), 6)
	if n := rounds.Load(); n != 1 {
		t.Fatalf("%d rounds for a moment not surely read yet, want 1", n)
	}
}

// Whoever waits gives up after its own time; the round goes on for the
// others, and a later ask is answered by it.
func TestGivingUpLeavesTheRound(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(20) }
	release := make(chan struct{})
	var rounds atomic.Int32
	r.Began(at(0), func(time.Duration) bool { rounds.Add(1); <-release; return true })
	c := r.catchUp
	start := time.Now()
	if c.through(at(19), 30*time.Millisecond) {
		t.Fatal("caught up before the round ended")
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("gave up after %v", d)
	}
	close(release)
	if !c.through(at(19), time.Second) || rounds.Load() != 1 {
		t.Fatalf("the round under way didn't answer the next ask (%d rounds)", rounds.Load())
	}
	// A round that couldn't make sure: false, not a wait for another.
	r.Began(at(0), func(time.Duration) bool { return false })
	if r.catchUp.through(at(19.5), time.Second) {
		t.Fatal("a failed round said caught up")
	}
}
