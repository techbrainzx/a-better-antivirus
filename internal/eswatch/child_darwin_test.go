package eswatch

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeKernel hands every event to every eslogger stand-in running when it
// happens, the way Endpoint Security does, with the same mach_time in each.
type fakeKernel struct {
	mu    sync.Mutex
	mach  uint64
	procs []*fakeProc
	pids  int
}

const fakeBait = "/Users/a/Documents/passwords.txt"

// emit makes one event: a read of the bait by a process whose pid is the
// event's number, so every event can be told apart in OnEvent.
func (k *fakeKernel) emit() uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.mach++
	n := uint32(k.mach)
	line := fmt.Sprintf(`{"mach_time":%d,"process":{"audit_token":{"euid":501,"pid":%d},"executable":{"path":"/tmp/stealer"}},"event_type":10,"time":"2026-12-09T10:00:00Z","event":{"open":{"fflag":1,"file":{"path":%q}}}}`+"\n", k.mach*1000, n, fakeBait)
	for _, p := range k.procs {
		p.push([]byte(line))
	}
	return n
}

// fakeProc is one eslogger stand-in: a queue (its memory) and a writer that
// delivers it at its own pace.
type fakeProc struct {
	k       *fakeKernel
	pid     int
	pr      *io.PipeReader
	pw      *io.PipeWriter
	mu      sync.Mutex
	cond    *sync.Cond
	q       [][]byte
	stopped bool
	delay   time.Duration // per line
	paused  bool
	// ended: the process has ended (Ended), with its output maybe still
	// open (a reader that never got to its end); abandoned: Abandon ran.
	ended, abandoned atomic.Bool
}

func (k *fakeKernel) spawn(delay time.Duration, paused bool) *fakeProc {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.pids++
	p := &fakeProc{k: k, pid: 1000 + k.pids, delay: delay, paused: paused}
	p.cond = sync.NewCond(&p.mu)
	p.pr, p.pw = io.Pipe()
	k.procs = append(k.procs, p)
	go p.deliver()
	return p
}

func (p *fakeProc) push(line []byte) {
	p.mu.Lock()
	p.q = append(p.q, line)
	p.mu.Unlock()
	p.cond.Signal()
}

func (p *fakeProc) deliver() {
	for {
		p.mu.Lock()
		for !p.stopped && (len(p.q) == 0 || p.paused) {
			p.cond.Wait()
		}
		if p.stopped {
			p.mu.Unlock()
			p.pw.Close()
			return
		}
		line := p.q[0]
		p.q = p.q[1:]
		p.mu.Unlock()
		if p.delay > 0 {
			time.Sleep(p.delay)
		}
		p.pw.Write(line)
	}
}

func (p *fakeProc) queued() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.q)
}

func (p *fakeProc) Pid() int       { return p.pid }
func (p *fakeProc) Out() io.Reader { return p.pr }
func (p *fakeProc) Kill()          { p.Stop() }
func (p *fakeProc) Wait() error    { return errors.New("stopped") }
func (p *fakeProc) Ended() bool    { return p.ended.Load() }
func (p *fakeProc) Abandon() {
	p.abandoned.Store(true)
	p.pr.CloseWithError(errors.New("given up"))
	p.Stop()
}
func (p *fakeProc) Stop() {
	p.k.mu.Lock()
	for i, q := range p.k.procs {
		if q == p {
			p.k.procs = append(p.k.procs[:i], p.k.procs[i+1:]...)
			break
		}
	}
	p.k.mu.Unlock()
	p.mu.Lock()
	p.stopped = true
	p.mu.Unlock()
	p.cond.Broadcast()
}

// rig is a Watcher on a fake kernel: the stand-ins' memory is 1 MB per
// event queued, so a slow one grows like eslogger does.
type rig struct {
	t     *testing.T
	k     *fakeKernel
	w     *Watcher
	mu    sync.Mutex
	seen  map[uint32]int
	procs []*fakeProc
	logs  []string
	ups   []bool
}

func newRig(t *testing.T, lim limits, make func(i int) (delay time.Duration, paused bool, err error)) *rig {
	r := &rig{t: t, k: &fakeKernel{}, seen: map[uint32]int{}}
	w := New()
	w.lim = lim
	w.Sync([]string{fakeBait})
	for k := range w.added {
		w.added[k] = time.Time{}
	}
	w.OnEvent = func(e Event) {
		r.mu.Lock()
		r.seen[e.Proc.PID]++
		r.mu.Unlock()
	}
	w.OnUp = func(up bool) { r.mu.Lock(); r.ups = append(r.ups, up); r.mu.Unlock() }
	w.Logf = func(f string, a ...any) { r.mu.Lock(); r.logs = append(r.logs, fmt.Sprintf(f, a...)); r.mu.Unlock() }
	w.spawn = func() (proc, error) {
		r.mu.Lock()
		i := len(r.procs)
		r.mu.Unlock()
		delay, paused, err := make(i)
		if err != nil {
			r.mu.Lock()
			r.procs = append(r.procs, nil)
			r.mu.Unlock()
			return nil, err
		}
		p := r.k.spawn(delay, paused)
		r.mu.Lock()
		r.procs = append(r.procs, p)
		r.mu.Unlock()
		return p, nil
	}
	w.memOf = func(pid int) (uint64, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, p := range r.procs {
			if p != nil && p.pid == pid {
				return uint64(p.queued()) << 20, nil
			}
		}
		return 0, errors.New("no such process")
	}
	r.w = w
	go w.Run()
	// Wait for the first one to be up.
	for deadline := time.Now().Add(2 * time.Second); ; {
		if running, _, _ := w.Status(); running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never started")
		}
		time.Sleep(time.Millisecond)
	}
	return r
}

// load makes events for d, n at a time every millisecond; it returns the
// numbers of the events made.
func (r *rig) load(d time.Duration, n int) (first, last uint32) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		for i := 0; i < n; i++ {
			x := r.k.emit()
			if first == 0 {
				first = x
			}
			last = x
		}
		time.Sleep(time.Millisecond)
	}
	return
}

// settle waits until every stand-in has delivered all it had, then closes.
func (r *rig) settle() {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		busy := false
		r.k.mu.Lock()
		for _, p := range r.k.procs {
			if p.queued() > 0 {
				busy = true
			}
		}
		r.k.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Then until the watcher has handled what it got: nothing new for a
	// while (a fixed wait was too short on a busy machine: "1 missed").
	for deadline, prev := time.Now().Add(5*time.Second), -1; time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		n := r.handled()
		if n == prev {
			break
		}
		prev = n
	}
	r.w.Close()
	time.Sleep(20 * time.Millisecond)
}

// handled is how many events the watcher has handled so far.
func (r *rig) handled() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.seen {
		n += c
	}
	return n
}

// once checks every event in [first, last] was handled exactly once.
func (r *rig) once(first, last uint32) {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	missed, twice := 0, 0
	for i := first; i <= last; i++ {
		switch n := r.seen[i]; {
		case n == 0:
			missed++
		case n > 1:
			twice++
		}
	}
	if missed > 0 || twice > 0 {
		r.t.Errorf("of events %d..%d: %d missed, %d handled more than once", first, last, missed, twice)
	}
}

func (r *rig) logged(sub string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func testLimits() limits {
	l := defaultLimits
	l.every, l.busyEvery, l.spacing = 5*time.Millisecond, 5*time.Millisecond, 0
	l.firstWait, l.drainMax, l.settle = time.Second, 2*time.Second, 5*time.Millisecond
	return l
}

// Past its memory limit (a slow eslogger, events piling up), the running
// one is swapped for a fresh one; the old one first catches up, so every
// event is handled, and none twice.
func TestSwapForMemoryMissesNothing(t *testing.T) {
	lim := testLimits()
	lim.soft, lim.hard, lim.ceiling = 30<<20, 1<<40, 1<<40
	r := newRig(t, lim, func(i int) (time.Duration, bool, error) {
		if i == 0 {
			return 300 * time.Microsecond, false, nil // the slow one
		}
		return 0, false, nil
	})
	first, last := r.load(300*time.Millisecond, 20)
	r.settle()
	r.once(first, last)
	if r.w.Swaps.Load() < 1 {
		t.Fatalf("no swap; logs: %q", r.logs)
	}
	if !r.logged("nothing missed") || !r.logged("of memory") {
		t.Errorf("logs: %q", r.logs)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ups) != 2 || !r.ups[0] || r.ups[1] {
		t.Errorf("OnUp was told %v: the watch is up once and down once, never during a swap", r.ups)
	}
}

// The fresh one dies during the catch-up, after it handled events from the
// boundary on: the old one carries on alone and skips just those, so none is
// handled twice (a second alert or freeze in the service) and none missed.
// The same happens when the fresh one's first event comes just as the wait
// for it runs out, on a busy Mac.
func TestSwapFreshOneDiesHandlesNothingTwice(t *testing.T) {
	lim := testLimits()
	lim.soft, lim.hard, lim.ceiling, lim.spacing = 30<<20, 1<<40, 1<<40, time.Hour
	lim.drainMax = 10 * time.Second
	r := newRig(t, lim, func(i int) (time.Duration, bool, error) {
		if i == 0 {
			return 300 * time.Microsecond, false, nil // the slow one
		}
		return 0, false, nil
	})
	go func() {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Microsecond) {
			r.mu.Lock()
			var old, fresh *fakeProc
			if len(r.procs) > 1 {
				old, fresh = r.procs[0], r.procs[1]
			}
			r.mu.Unlock()
			if fresh == nil {
				continue
			}
			// The old one stays behind while the fresh one takes over its
			// part, then the fresh one dies and the old one goes on.
			old.mu.Lock()
			old.paused = true
			old.mu.Unlock()
			time.Sleep(30 * time.Millisecond)
			fresh.Stop()
			time.Sleep(20 * time.Millisecond)
			old.mu.Lock()
			old.paused = false
			old.mu.Unlock()
			old.cond.Broadcast()
			return
		}
	}()
	first, last := r.load(300*time.Millisecond, 10)
	r.settle()
	r.once(first, last)
	if !r.logged("the fresh one stopped") {
		t.Errorf("the fresh one didn't die during the swap; logs: %q", r.logs)
	}
}

// After its maximum age it's swapped whatever its memory, again and again,
// with nothing missed or handled twice: the old one may be ahead of the new
// one's first event as well as behind it.
func TestSwapForAgeMissesNothing(t *testing.T) {
	lim := testLimits()
	lim.maxAge = 40 * time.Millisecond
	r := newRig(t, lim, func(i int) (time.Duration, bool, error) {
		if i%2 == 1 {
			return 20 * time.Microsecond, false, nil
		}
		return 0, false, nil
	})
	first, last := r.load(500*time.Millisecond, 5)
	r.settle()
	r.once(first, last)
	if n := r.w.Swaps.Load(); n < 3 {
		t.Fatalf("only %d swaps in half a second with a 40 ms age; logs: %q", n, r.logs)
	}
}

// Over the limit again right after a swap: no second swap until spacing has
// passed (it says so, once), unless it's past the hard limit.
func TestSwapsAreSpaced(t *testing.T) {
	lim := testLimits()
	lim.soft, lim.hard, lim.ceiling, lim.spacing = 10<<20, 1<<40, 1<<40, time.Hour
	r := newRig(t, lim, func(i int) (time.Duration, bool, error) {
		return 200 * time.Microsecond, false, nil // every one is slow
	})
	first, last := r.load(250*time.Millisecond, 8)
	r.settle()
	r.once(first, last)
	if n := r.w.Swaps.Load(); n != 1 {
		t.Fatalf("%d swaps within the spacing; logs: %q", n, r.logs)
	}
	if !r.logged("within 1h0m0s of the last swap") {
		t.Errorf("didn't say it waits; logs: %q", r.logs)
	}

	// Past the hard limit it's swapped anyway.
	lim.hard = 20 << 20
	r = newRig(t, lim, func(i int) (time.Duration, bool, error) {
		return 200 * time.Microsecond, false, nil
	})
	first, last = r.load(250*time.Millisecond, 8)
	r.settle()
	r.once(first, last)
	if n := r.w.Swaps.Load(); n < 2 {
		t.Fatalf("%d swaps past the hard limit; logs: %q", n, r.logs)
	}
}

// An old one that can't catch up (stuck) is stopped after drainMax: what it
// hadn't delivered is lost, and the log says so with how long a stretch.
// Everything from the new one's first event on is handled.
func TestSwapGivesUpOnAStuckOldOne(t *testing.T) {
	lim := testLimits()
	lim.soft, lim.hard, lim.ceiling, lim.drainMax = 10<<20, 1<<40, 1<<40, 100*time.Millisecond
	var stuck atomic.Bool
	r := newRig(t, lim, func(i int) (time.Duration, bool, error) {
		if i == 0 {
			stuck.Store(true)
			return 0, true, nil // delivers nothing at all
		}
		return 0, false, nil
	})
	var gaps []time.Time
	var gapMu sync.Mutex
	r.w.OnGap = func(n uint64, since time.Time) {
		gapMu.Lock()
		defer gapMu.Unlock()
		if n == 0 {
			gaps = append(gaps, since)
		}
	}
	before := time.Now()
	r.load(100*time.Millisecond, 5)
	first, last := r.load(200*time.Millisecond, 5)
	r.settle()
	r.once(first, last) // the new one was up before the second batch
	if !r.logged("were missed") || !r.logged("hadn't caught up") {
		t.Errorf("logs: %q", r.logs)
	}
	// What was missed is a gap like a skip in macOS's numbering: what
	// started in it is looked at again (Mac night: two load storms swapped
	// eslogger, about 1m23s of events missed, and nothing was looked at).
	gapMu.Lock()
	defer gapMu.Unlock()
	if len(gaps) != 1 || !gaps[0].Before(before) {
		t.Errorf("gaps handed on: %v, want one from before the swap began (%v)", gaps, before)
	}
	if n, _, at := r.w.MissedSince(); n != 1 || at.IsZero() {
		t.Errorf("MissedSince: %d swaps, last %v", n, at)
	}
}

// A fresh one that can't be started leaves the running one going, every
// event handled.
func TestSwapKeepsTheOldOneWhenTheNewOneFails(t *testing.T) {
	lim := testLimits()
	lim.maxAge = 30 * time.Millisecond
	lim.spacing = 50 * time.Millisecond
	r := newRig(t, lim, func(i int) (time.Duration, bool, error) {
		if i > 0 {
			return 0, false, errors.New("no")
		}
		return 0, false, nil
	})
	first, last := r.load(200*time.Millisecond, 10)
	r.settle()
	r.once(first, last)
	if r.w.Swaps.Load() != 0 || !r.logged("couldn't start a fresh one") {
		t.Errorf("swaps %d, logs %q", r.w.Swaps.Load(), r.logs)
	}
}

func TestMachTime(t *testing.T) {
	if m := machTime([]byte(`{"a":1,"mach_time":24250231737,"time":"x"}`)); m != 24250231737 {
		t.Error(m)
	}
	if m := machTime([]byte(`{"a":1}`)); m != 0 {
		t.Error(m)
	}
}
