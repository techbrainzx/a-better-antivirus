package eswatch

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// An eslogger that was watching and is killed is started again at once, not
// after a wait that doubles up to 32 s (test 2026-12-14: a few kills in a row
// left ABA blind for 32 s). Killed over and over, the wait grows to 5 s at
// most. A start that fails keeps the doubling wait.
func TestLoggerKilledIsRestartedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kernel fakeKernel
		var mu sync.Mutex
		var procs []*fakeProc
		var spawned []time.Time
		w := New()
		w.memOf = func(int) (uint64, error) { return 0, nil }
		w.spawn = func() (proc, error) {
			p := kernel.spawn(0, false)
			mu.Lock()
			procs, spawned = append(procs, p), append(spawned, time.Now())
			mu.Unlock()
			return p, nil
		}
		go w.Run()
		defer w.Close()
		synctest.Wait()
		// Kill each one 2 s after it started, 12 times: what a program
		// with root could do.
		var gaps []time.Duration
		for i := 0; i < 12; i++ {
			time.Sleep(2 * time.Second)
			mu.Lock()
			p, n := procs[len(procs)-1], len(spawned)
			mu.Unlock()
			p.Kill()
			killed := time.Now()
			for {
				synctest.Wait()
				mu.Lock()
				m := len(spawned)
				mu.Unlock()
				if m > n {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			mu.Lock()
			gaps = append(gaps, spawned[len(spawned)-1].Sub(killed))
			mu.Unlock()
		}
		for i, g := range gaps {
			if i < restartQuick && g > restartPause {
				t.Errorf("kill %d: started again after %v, want at once (%v)", i+1, g, restartPause)
			}
			if g > restartMax {
				t.Errorf("kill %d: blind for %v, more than %v", i+1, g, restartMax)
			}
		}
	})
}

func TestLoggerFailedStartKeepsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var tries []time.Time
		w := New()
		w.spawn = func() (proc, error) {
			mu.Lock()
			tries = append(tries, time.Now())
			mu.Unlock()
			return nil, errors.New("can't run eslogger")
		}
		go w.Run()
		time.Sleep(40 * time.Second)
		w.Close()
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		// 0, 1, 3, 7, 15, 31 s: six tries in 40 s, never more.
		if len(tries) != 6 {
			t.Fatalf("%d tries in 40 s, want 6 (1, 2, 4, 8, 16 s apart)", len(tries))
		}
	})
}
