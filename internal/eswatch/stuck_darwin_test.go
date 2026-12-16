package eswatch

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Mac look 3 on 4i: eslogger ended (a zombie: ABA never waited for it,
// because its reading of eslogger's output never got to the end), and for
// 15 minutes ABA said the watch was on. An eslogger that has ended is
// started again within a few seconds even when its output was never read to
// the end; in between the watch says it's down.
func TestEndedUnreadIsStartedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kernel fakeKernel
		var mu sync.Mutex
		var procs []*fakeProc
		var logs []string
		w := New()
		w.memOf = func(int) (uint64, error) { return 0, nil }
		w.Logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, f); mu.Unlock() }
		w.spawn = func() (proc, error) {
			p := kernel.spawn(0, false)
			mu.Lock()
			procs = append(procs, p)
			mu.Unlock()
			return p, nil
		}
		go w.Run()
		defer w.Close()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if running, _, _ := w.Status(); !running {
			t.Fatal("not running after its start")
		}
		// It ends; its output stays open (whatever held it).
		mu.Lock()
		first := procs[0]
		mu.Unlock()
		first.ended.Store(true)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		mu.Lock()
		n := len(procs)
		mu.Unlock()
		if n < 2 {
			t.Fatalf("an eslogger that ended with its output unread wasn't started again in 10 s (%d started)", n)
		}
		if !first.abandoned.Load() {
			t.Error("the ended one wasn't given up (its output closed, it reaped)")
		}
		if running, _, err := w.Status(); !running {
			t.Errorf("the new one isn't running: %v", err)
		}
	})
}

// The reading of eslogger's output held inside one line (a handler that
// doesn't return): every later report waits, so the watch is down, and
// Status (what `aba status`, `aba doctor`, Home and the tray all go by) says
// so, and Counts arms nothing, until the handling ends.
func TestStuckReadingIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kernel fakeKernel
		release := make(chan struct{})
		var once sync.Once
		w := New()
		w.memOf = func(int) (uint64, error) { return 0, nil }
		w.Sync([]string{fakeBait})
		for k := range w.added {
			w.added[k] = time.Time{}
		}
		w.OnEvent = func(Event) { once.Do(func() { <-release }) }
		w.spawn = func() (proc, error) { return kernel.spawn(0, false), nil }
		go w.Run()
		defer w.Close()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		kernel.emit()
		time.Sleep(StuckAfter / 2)
		synctest.Wait()
		if running, _, err := w.Status(); !running {
			t.Fatalf("down after %v of one line's handling, want on until %v: %v", StuckAfter/2, StuckAfter, err)
		}
		time.Sleep(StuckAfter)
		synctest.Wait()
		running, _, err := w.Status()
		var se *StuckError
		if running || !errors.As(err, &se) {
			t.Fatalf("one line's handling held for %v: running %v, %v; want down, stuck", StuckAfter*3/2, running, err)
		}
		if armed, want := w.Counts(); armed != 0 || want != 1 {
			t.Errorf("armed %d of %d while stuck, want 0 of 1", armed, want)
		}
		if !strings.Contains(err.Error(), "hasn't finished since") {
			t.Errorf("words: %q", err)
		}
		close(release)
		time.Sleep(time.Second)
		synctest.Wait()
		if running, _, err := w.Status(); !running {
			t.Errorf("still down once the handling ended: %v", err)
		}
	})
}

// Ended with its reader held inside one line: given up and started again,
// and the log says where the reader was held (its stack), so the cause can
// be found.
func TestEndedWhileStuckLogsWhere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var kernel fakeKernel
		release := make(chan struct{})
		var once sync.Once
		var mu sync.Mutex
		var procs []*fakeProc
		var logs []string
		w := New()
		w.memOf = func(int) (uint64, error) { return 0, nil }
		w.Logf = func(f string, a ...any) {
			mu.Lock()
			logs = append(logs, strings.TrimSpace(fmt.Sprintf(f, a...)))
			mu.Unlock()
		}
		w.Sync([]string{fakeBait})
		for k := range w.added {
			w.added[k] = time.Time{}
		}
		w.OnEvent = func(Event) { once.Do(func() { <-release }) }
		w.spawn = func() (proc, error) {
			p := kernel.spawn(0, false)
			mu.Lock()
			procs = append(procs, p)
			mu.Unlock()
			return p, nil
		}
		go w.Run()
		defer func() { close(release); w.Close() }()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		kernel.emit()
		synctest.Wait()
		mu.Lock()
		procs[0].ended.Store(true)
		mu.Unlock()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(procs) < 2 {
			t.Fatalf("not started again (%d started)", len(procs))
		}
		said := strings.Join(logs, "\n")
		if !strings.Contains(said, "held inside the handling of one line") || !strings.Contains(said, "TestEndedWhileStuckLogsWhere") {
			t.Errorf("the log doesn't say where the reader was held:\n%s", said)
		}
	})
}
