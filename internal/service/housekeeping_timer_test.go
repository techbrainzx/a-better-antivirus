package service

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

func TestHousekeepingTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		advance := func(d time.Duration) { synctest.Wait(); time.Sleep(d); synctest.Wait() }
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var icon, dns, watchdog atomic.Int32
		go pollNow(ctx, watchdogEvery, func() { watchdog.Add(1) })
		go pollNow(ctx, iconEvery, func() { icon.Add(1) })
		go pollNow(ctx, upstreamEvery, func() { dns.Add(1) })
		advance(3*time.Second - time.Nanosecond)
		if icon.Load() != 1 || dns.Load() != 1 || watchdog.Load() != 1 {
			t.Fatalf("early poll %d %d", icon.Load(), dns.Load())
		}
		advance(2*time.Second + time.Nanosecond)
		if icon.Load() != 2 || dns.Load() != 2 || watchdog.Load() != 2 {
			t.Fatalf("missing poll %d %d", icon.Load(), dns.Load())
		}
		cancel()
		advance(time.Hour)
		if icon.Load() != 2 || dns.Load() != 2 || watchdog.Load() != 2 {
			t.Fatal("poll after shutdown")
		}
		s := &server{healthSoon: make(chan struct{}, 1)}
		s.checkSoon(time.Minute)
		s.checkSoon(time.Minute)
		advance(time.Minute - time.Nanosecond)
		if len(s.healthSoon) > 0 {
			t.Fatal("health check fired early")
		}
		advance(time.Nanosecond)
		if len(s.healthSoon) != 1 {
			t.Fatal("missing coalesced health check")
		}
	})
}

func TestRecorderRestartSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		attempts := 0
		recorderSchedule(t.Context(), func() error {
			attempts++
			if attempts > 2 {
				t.Fatal("unsupported recorder retried")
			}
			if attempts == 2 {
				return platform.ErrUnsupported
			}
			return errors.New("temporary")
		}, t.Logf)
		if attempts != 2 || time.Since(begin) != time.Minute {
			t.Fatalf("%d attempts over %v", attempts, time.Since(begin))
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go recorderSchedule(ctx, func() error { attempts++; return errors.New("retry") }, t.Logf)
		synctest.Wait()
		cancel()
		synctest.Wait()
		time.Sleep(2 * time.Minute)
		if attempts != 3 {
			t.Fatal("restart after cancellation")
		}
	})
}

func TestWalletRefreshSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		var scans, changes atomic.Int32
		var stamp atomic.Value
		stamp.Store("original")
		go watchPrefs(done, func() string { scans.Add(1); return stamp.Load().(string) }, func() { changes.Add(1) })
		synctest.Wait()
		time.Sleep(89 * time.Second)
		synctest.Wait()
		if scans.Load() != 2 || changes.Load() != 0 {
			t.Fatal("unexpected initial refresh")
		}
		stamp.Store("updated")
		time.Sleep(time.Second)
		synctest.Wait()
		close(done)
		synctest.Wait()
		time.Sleep(time.Hour)
		if scans.Load() != 3 || changes.Load() != 1 {
			t.Fatalf("%d scans.Load(), %d changes", scans.Load(), changes.Load())
		}
	})
}

func TestFileDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		start := time.Now()
		_, skip := once(t.Name(), time.Minute, func() bool { <-gate; return true })
		if skip != safefile.SkipSlow || time.Since(start) != time.Minute {
			t.Fatal("missed the first caller's deadline")
		}
		_, skip = once(t.Name(), time.Minute, func() bool { t.Error("duplicate work"); return false })
		if skip != safefile.SkipSlow || time.Since(start) != time.Minute {
			t.Fatal("stuck work received another full timeout")
		}
		release()
		synctest.Wait()
		if ready, skip := once(t.Name(), time.Minute, func() bool { return true }); !ready || skip != "" {
			t.Fatal("finished work still blocked")
		}
	})
}

func TestFastLossSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := new(fakeFast)
		f, log := newFast(k, nil)
		stop := make(chan struct{})
		defer close(stop)
		go f.watchLosses(k, stop)
		synctest.Wait()
		k.lossesEv.Store(1)
		const warning = "Windows dropped some of its reports"
		advance := func(d time.Duration, want int) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if got := log.count(warning); got != want {
				t.Fatalf("%d warnings, want %d", got, want)
			}
		}
		advance(5*time.Second-time.Nanosecond, 0)
		advance(time.Nanosecond, 1)
		k.lossesEv.Store(2)
		advance(55*time.Second, 1)
		k.lossesEv.Store(3)
		advance(5*time.Second, 2)
	})
}

func TestNativeWatchSchedules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		var audits, elevations atomic.Int32
		go pollWhile(done, auditEvery, nil, func() bool { audits.Add(1); return true })
		go pollWhile(done, elevationEvery, nil, func() bool { elevations.Add(1); return true })
		synctest.Wait()
		advance := func(d time.Duration, a, e int32) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if audits.Load() != a || elevations.Load() != e {
				t.Fatalf("after %v: %d audits.Load(), %d elevations", d, audits.Load(), elevations.Load())
			}
		}
		advance(5*time.Second-time.Nanosecond, 0, 0)
		advance(time.Nanosecond, 1, 0)
		advance(10*time.Second, 3, 1)
		close(done)
		synctest.Wait()
		advance(time.Hour, 3, 1)
		start := time.Now()
		sleep(t.Context(), startRecordRetry)
		if time.Since(start) != time.Minute {
			t.Fatal("unexpected Linux start record retry")
		}
	})
}

func TestReaderIdleSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var idle readerIdle
		var expired atomic.Int32
		reset := func() {
			mu.Lock()
			defer mu.Unlock()
			idle.reset(&mu, func() { expired.Add(1) })
		}
		reset()
		time.Sleep(time.Minute - time.Nanosecond)
		reset()
		time.Sleep(time.Minute - time.Nanosecond)
		synctest.Wait()
		if expired.Load() != 0 {
			t.Fatal("an old timeout closed an active helper")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if expired.Load() != 1 {
			t.Fatal("idle helper left open")
		}
		reset()
		mu.Lock()
		idle.stop()
		mu.Unlock()
		time.Sleep(time.Hour)
		synctest.Wait()
		if expired.Load() != 1 {
			t.Fatal("idle callback after shutdown")
		}
	})
}

func TestMaintenanceLimits(t *testing.T) {
	start := time.Now()
	var w repairWindow
	for i := 0; i < 6; i++ {
		at := start.Add(time.Duration(i) * 20 * time.Second)
		if !w.allow(at) || w.allow(at.Add(20*time.Second-time.Nanosecond)) {
			t.Fatalf("unexpected repair allowance for run %d", i+1)
		}
	}
	if w.allow(start.Add(time.Hour-time.Nanosecond)) || !w.allow(start.Add(time.Hour)) {
		t.Fatal("hourly repair cap")
	}
	if !dumpDue(time.Time{}, start) || dumpDue(start, start.Add(5*time.Minute-time.Nanosecond)) || !dumpDue(start, start.Add(5*time.Minute)) {
		t.Fatal("unexpected diagnostic dump schedule")
	}
}
