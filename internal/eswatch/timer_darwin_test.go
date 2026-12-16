package eswatch

import (
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type stubbornProc struct{ *fakeProc }

func (p stubbornProc) Stop() {} // only Kill ends the fake process

func TestLoggerCloseDuringStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kernel fakeKernel
		w := New()
		w.spawn = func() (proc, error) {
			w.Close()
			return stubbornProc{kernel.spawn(0, true)}, nil
		}
		w.OnUp = func(bool) { t.Error("announced a startup after shutdown") }
		if _, err := w.runOnce(); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("close during startup returned %v", err)
		}
		if len(w.kids) != 0 || len(kernel.procs) != 0 {
			t.Fatal("child still running after interrupted startup")
		}
	})
}

// Only the supervisor runs. Memory and startup both come from the test.
// Failed starts leave the old reader in place and keep its retry spacing.
func TestLoggerSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &Watcher{lim: defaultLimits}
		c := &child{p: &fakeProc{}, started: time.Now(), done: make(chan struct{})}
		var reads, starts atomic.Int32
		var mem atomic.Uint64
		w.memOf = func(int) (uint64, error) { reads.Add(1); return mem.Load(), nil }
		w.spawn = func() (proc, error) { starts.Add(1); return nil, errors.New("fake start") }
		go w.supervise(c)
		synctest.Wait()
		advance := func(d time.Duration, wantReads, wantStarts int32) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if reads.Load() != wantReads || starts.Load() != wantStarts {
				t.Fatalf("at %v: %d reads.Load(), %d attempts", time.Since(c.started), reads.Load(), starts.Load())
			}
		}
		advance(24*time.Hour-time.Nanosecond, 2879, 0)
		advance(time.Nanosecond, 2880, 1)
		mem.Store(w.lim.soft)
		advance(30*time.Second, 2881, 1)
		advance(25*time.Second, 2886, 1)
		advance(5*time.Second, 2887, 2)
		mem.Store(w.lim.hard)
		advance(5*time.Second, 2888, 3)
		close(c.done)
		synctest.Wait()
		advance(time.Hour, 2888, 3)
	})
}

func TestLoggerFirstEventTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kernel fakeKernel
		w := &Watcher{lim: defaultLimits, spawn: func() (proc, error) { return kernel.spawn(0, true), nil }}
		start := time.Now()
		old := &child{started: start, done: make(chan struct{})}
		if w.swap(old, "test") != nil || old.gated || time.Since(start) != 15*time.Second {
			t.Fatal("an unresponsive replacement should time out and release the old reader")
		}
	})
}
