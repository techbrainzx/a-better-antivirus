package eswatch

// Keeping eslogger's memory in bounds (docs/mac-eslogger-memory.md).
//
// eslogger takes every event Endpoint Security hands it into a queue of its
// own and writes them out one by one as JSON, on about one core. When the
// Mac makes file events faster than that (a build, a VM, Spotlight on a busy
// Mac: tens of thousands of opens a second), the queue grows without limit:
// measured in a VM, 1 GB after 15 s of heavy load, 5.7 GB after a minute;
// 17 GB on a real Mac after two days. It isn't ABA's reader: a reader that
// throws every line away sees the same.
//
// So the watcher reads its child's memory now and then (one system call)
// and, past a limit or a maximum age, swaps it for a fresh one without
// missing an event in between:
//
//  1. A new eslogger is started next to the old one. Both see every event.
//  2. The first event the new one delivers fixes a boundary: the kernel's
//     mach_time on it (each event carries the same mach_time in every
//     client), or just past the newest event the old one has delivered if
//     that's later. From then on events before the boundary are taken only
//     from the old one and events from the boundary on only from the new
//     one, so none is handled twice.
//  3. The old one keeps going until it has delivered events a little past
//     the boundary (it may be minutes behind: that's why it got big), then
//     it's stopped. Only if it can't catch up in time, or grows past a
//     ceiling while trying, is it stopped first: what it hadn't delivered
//     yet is lost, and the log says how many seconds of events that was.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// limits are when the eslogger child is swapped for a fresh one.
type limits struct {
	soft      uint64        // memory past which it's swapped
	hard      uint64        // past which it's swapped even if the last swap was only just now
	ceiling   uint64        // an old one still catching up is stopped past this
	maxAge    time.Duration // swapped after running this long, whatever its memory
	every     time.Duration // how often its memory is read
	endEvery  time.Duration // how often whether it has ended is looked at (endedProc)
	drain     time.Duration // how long its output may go unread once it has ended
	busyEvery time.Duration // how often once it uses more than busyAt
	busyAt    uint64
	spacing   time.Duration // least time between the end of a swap and a swap for memory under hard
	firstWait time.Duration // how long a new one may take to deliver its first event
	drainMax  time.Duration // how long an old one may take to catch up with the new one
	settle    time.Duration // how far past the boundary the old one must get before it's stopped
}

// The figures, from measurements (docs/mac-eslogger-memory.md): idle and
// under ordinary load eslogger stays under 10 MB; ordinary bursts on a busy
// developer's Mac take it to about 300 MB and back down within a minute.
// 512 MB is past those and still small next to the 17 GB it reached.
var defaultLimits = limits{
	soft:      512 << 20,
	hard:      1536 << 20,
	ceiling:   2 << 30,
	maxAge:    24 * time.Hour,
	every:     30 * time.Second,
	endEvery:  time.Second,
	drain:     3 * time.Second,
	busyEvery: 5 * time.Second,
	busyAt:    128 << 20,
	spacing:   time.Minute,
	firstWait: 15 * time.Second,
	drainMax:  3 * time.Minute,
	settle:    250 * time.Millisecond,
}

// proc is one eslogger process (a stand-in in tests).
type proc interface {
	Pid() int
	Out() io.Reader
	Stop()       // asks it to end
	Kill()       // ends it
	Wait() error // why it ended, once Out has ended
	// Ended: it has ended (a zombie nobody has waited for yet), whatever
	// its output does: the kernel's word, never a guess from silence.
	Ended() bool
	// Abandon gives up its output (closed) and waits for it (it's reaped):
	// for one that ended while its output was never read to the end.
	Abandon()
}

// esProc is the real eslogger.
type esProc struct {
	cmd    *exec.Cmd
	out    io.Reader
	stderr bytes.Buffer
}

func startEslogger() (proc, error) {
	p := &esProc{cmd: exec.Command("/usr/bin/eslogger", events...)}
	// eslogger ignores every process in its own process group. In ours, that
	// would be whatever started this one too (a terminal, a test); in a group
	// of its own it ignores only itself.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	p.cmd.Stderr = &limited{w: &p.stderr, n: 4096}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	p.out = out
	if err := p.cmd.Start(); err != nil {
		return nil, fmt.Errorf("start eslogger: %w", err)
	}
	return p, nil
}

func (p *esProc) Pid() int       { return p.cmd.Process.Pid }
func (p *esProc) Out() io.Reader { return p.out }
func (p *esProc) Stop()          { p.cmd.Process.Signal(syscall.SIGTERM) }
func (p *esProc) Kill()          { p.cmd.Process.Kill() }

// szomb is the kernel's state of a process that has ended and hasn't been
// waited for (sys/proc.h).
const szomb = 5

func (p *esProc) Ended() bool {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", p.cmd.Process.Pid)
	return err == nil && k.Proc.P_stat == szomb
}

func (p *esProc) Abandon() {
	if c, ok := p.out.(io.Closer); ok {
		c.Close()
	}
	go p.cmd.Process.Wait()
}

func (p *esProc) Wait() error {
	werr := p.cmd.Wait()
	msg := strings.TrimSpace(p.stderr.String())
	if strings.Contains(msg, "NOT_PERMITTED") || strings.Contains(msg, "Not permitted") || strings.Contains(msg, "not permitted") {
		return ErrNoAccess
	}
	if msg != "" {
		return fmt.Errorf("%s (%v)", firstLine(msg), werr)
	}
	if werr == nil {
		werr = fmt.Errorf("eslogger exited")
	}
	return werr
}

// child is one eslogger and the goroutine reading it.
type child struct {
	p       proc
	started time.Time
	done    chan struct{} // closed once its output has ended and it was waited for
	err     error         // why it ended (once done)
	first   chan struct{} // closed when a new one's first event fixed the boundary
	mem     uint64        // its memory at the last reading

	// Under Watcher.lineMu: which of its events are handled (see gate).
	gated   bool
	pending *child // a new one's old one, until the boundary is fixed
	floor   uint64 // events before this mach_time are the old one's
	ceil    uint64 // events from this mach_time on are the new one's
	newest  uint64 // the newest mach_time it delivered while gated
	resume  uint64 // with ceil: events from here on are its own again (a given-up new one handled up to here)
	free    bool   // the swap is over: ungated once it gets past floor
	passed  time.Time

	// Under Watcher.lineMu: its own numbering of what macOS handed it (see seq).
	seq seqState
}

// start starts an eslogger and the goroutine reading it. prep (under
// lineMu, before any line is read) sets up its gate.
func (w *Watcher) start(prep func(c *child)) (*child, error) {
	if w.isClosed() {
		return nil, io.ErrClosedPipe
	}
	p, err := w.spawn()
	if err != nil {
		return nil, err
	}
	c := &child{p: p, started: time.Now(), done: make(chan struct{}), first: make(chan struct{})}
	if prep != nil {
		w.lineMu.Lock()
		prep(c)
		w.lineMu.Unlock()
	}
	w.mu.Lock()
	if w.kids == nil {
		w.kids = map[*child]bool{}
	}
	w.kids[c] = true
	closed := w.closed
	w.mu.Unlock()
	go func() {
		w.readFrom(c, p.Out())
		c.err = p.Wait()
		w.mu.Lock()
		delete(w.kids, c)
		w.mu.Unlock()
		close(c.done)
	}()
	if closed {
		// Close ran while spawn was in progress and didn't see this child.
		stop(c)
		return nil, io.ErrClosedPipe
	}
	return c, nil
}

// stop ends c and waits for its reader to finish.
func stop(c *child) {
	c.p.Stop()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		c.p.Kill()
		<-c.done
	}
}

// gate says whether a line from c is handled, while a swap is going on
// (under lineMu).
func (w *Watcher) gate(c *child, line []byte) bool {
	m := machTime(line)
	if m == 0 {
		// eslogger's events all carry one; whatever this is, take it once.
		return c.pending == nil && c.floor == 0
	}
	if o := c.pending; o != nil {
		// The new one's first event: the boundary.
		b := m
		if o.newest >= b {
			b = o.newest + 1
		}
		c.pending, c.floor, o.ceil = nil, b, b
		close(c.first)
	}
	if c.floor != 0 && m < c.floor {
		return false
	}
	if c.free {
		// Past the boundary with the swap over: every event is its own.
		c.gated, c.floor, c.free = false, 0, false
	}
	if c.ceil != 0 && m >= c.ceil {
		if c.resume == 0 || m < c.resume {
			if c.passed.IsZero() {
				c.passed = time.Now()
			}
			return false
		}
		// Past what a given-up new one handled: its own again.
		c.gated, c.ceil, c.resume = false, 0, 0
	}
	if m > c.newest {
		c.newest = m
	}
	return true
}

// machTime is the kernel's mach_time on an eslogger line, 0 if none.
func machTime(line []byte) uint64 {
	const key = `"mach_time":`
	i := bytes.Index(line, []byte(key))
	if i < 0 {
		return 0
	}
	var m uint64
	for _, b := range line[i+len(key):] {
		if b < '0' || b > '9' {
			break
		}
		m = m*10 + uint64(b-'0')
	}
	return m
}

// supervise watches c (the running eslogger) until it ends, swapping it for
// a fresh one when it gets too big or too old. It returns why the running
// one ended.
func (w *Watcher) supervise(c *child) error {
	var lastSwap, waitTold, busyTold time.Time
	var swaps []time.Time
	memAt := time.Now()
	var end endWatch
	for {
		every := w.lim.every
		if c.mem >= w.lim.busyAt {
			every = w.lim.busyEvery
		}
		tick := min(every, w.lim.endEvery)
		if tick <= 0 {
			tick = every
		}
		select {
		case <-c.done:
			return c.err
		case <-time.After(tick):
		}
		if err := w.endedProc(c, &end); err != nil {
			return err
		}
		if time.Since(memAt) < every {
			continue
		}
		memAt = time.Now()
		mem, err := w.memOf(c.p.Pid())
		if err != nil {
			continue
		}
		c.mem = mem
		why, forMem := "", true
		switch {
		case mem >= w.lim.hard, mem >= w.lim.soft && time.Since(lastSwap) >= w.lim.spacing:
			why = "it was using " + size(mem) + " of memory"
		case mem >= w.lim.soft:
			if time.Since(waitTold) > 10*time.Minute {
				waitTold = time.Now()
				w.logf("eslogger is over %s again (%s) within %s of the last swap: it's swapped again after %s, or at once past %s",
					size(w.lim.soft), size(mem), w.lim.spacing, w.lim.spacing, size(w.lim.hard))
			}
		case time.Since(c.started) >= w.lim.maxAge && time.Since(lastSwap) >= w.lim.spacing:
			why, forMem = "it had run for "+w.lim.maxAge.String(), false
		}
		if lag := time.Duration(w.lag.Load()); lag > 30*time.Second && time.Since(busyTold) > 10*time.Minute {
			busyTold = time.Now()
			w.logf("eslogger is %s behind: this Mac makes file events faster than eslogger can report them, so a bait opened now is noticed that late", lag.Round(time.Second))
		}
		if why == "" {
			continue
		}
		if n := w.swap(c, why); n != nil {
			c = n
		}
		lastSwap = time.Now()
		if forMem {
			swaps = append(swaps, lastSwap)
			for len(swaps) > 0 && time.Since(swaps[0]) > 15*time.Minute {
				swaps = swaps[1:]
			}
			if len(swaps) == 3 {
				w.logf("eslogger needed 3 swaps for memory within 15 minutes: this Mac makes file events faster than eslogger can report them; the watch goes on, swapping it whenever it's over %s", size(w.lim.soft))
			}
		}
	}
}

// endWatch is what endedProc keeps between its looks.
type endWatch struct {
	at    time.Time // when its end was first seen, or when its reading last moved after that
	lines uint64    // the lines read by then
}

// errEndedUnread: eslogger ended and what it reported was never read to the
// end (look 3 on 4i: its reader was held inside one line, the watch dead for
// 15 minutes while ABA said it was on).
var errEndedUnread = errors.New("eslogger ended, and ABA's reading of what it reported never finished")

// endedProc looks whether c's eslogger has ended (the kernel says so: its
// process is a zombie). Ordinarily its reader gets to the end of its output
// at once, waits for it and Run starts a new one. If the reader hasn't
// moved for lim.drain after that, its output is given up: c is abandoned
// (reaped, its pipe closed) and errEndedUnread returned, so Run starts a new
// one. What the reader was doing goes in the log (readerState).
func (w *Watcher) endedProc(c *child, end *endWatch) error {
	if !c.p.Ended() {
		return nil
	}
	lines := w.Lines.Load()
	if end.at.IsZero() || lines != end.lines {
		end.at, end.lines = time.Now(), lines
		return nil
	}
	if time.Since(end.at) < w.lim.drain {
		return nil
	}
	select {
	case <-c.done:
		return nil
	default:
	}
	w.logf("eslogger (pid %d) ended, but ABA hadn't finished reading what it reported %s later (%s): given up, and started again",
		c.p.Pid(), w.lim.drain, w.readerState())
	c.p.Abandon()
	select {
	case <-c.done:
	case <-time.After(time.Second):
	}
	return errEndedUnread
}

// swap starts a fresh eslogger next to old and stops old once the new one
// has taken over (see the top of this file). It returns the new one, or
// nil if it couldn't be started (old keeps running).
func (w *Watcher) swap(old *child, why string) *child {
	began := time.Now()
	// The old one counts what it delivers from before the new one starts:
	// an event it handled between the start and the new one's set-up could
	// otherwise be the new one's first, and be handled twice.
	w.lineMu.Lock()
	old.gated, old.newest, old.ceil, old.resume, old.free, old.passed = true, 0, 0, 0, false, time.Time{}
	w.lineMu.Unlock()
	n, err := w.start(func(c *child) {
		c.gated, c.pending = true, old
	})
	if err != nil {
		w.ungate(old)
		w.logf("eslogger swap (%s): couldn't start a fresh one: %v; the running one goes on", why, err)
		return nil
	}
	select {
	case <-n.first:
	case <-n.done:
		w.fallBack(old, n)
		w.logf("eslogger swap (%s): the fresh one stopped before it reported anything (%v); the running one goes on", why, n.err)
		return nil
	case <-old.done:
		// The old one ended meanwhile (stopped, or the watch was closed):
		// the new one is all there is.
		w.ungate(n)
		return n
	case <-time.After(w.lim.firstWait):
		stop(n)
		w.fallBack(old, n)
		w.logf("eslogger swap (%s): the fresh one reported nothing in %s; the running one goes on", why, w.lim.firstWait)
		return nil
	}
	// Both deliver now: the old one catches up to the boundary.
	lost := ""
	deadline := time.Now().Add(w.lim.drainMax)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
catchUp:
	for i := 0; ; i++ {
		select {
		case <-old.done:
			break catchUp
		case <-n.done:
			// The new one ended: the old one carries on alone.
			w.fallBack(old, n)
			if w.isClosed() {
				return nil
			}
			w.logf("eslogger swap (%s): the fresh one stopped (%v); the running one goes on", why, n.err)
			return nil
		case <-tick.C:
		}
		w.lineMu.Lock()
		passed := old.passed
		w.lineMu.Unlock()
		switch {
		case !passed.IsZero() && time.Since(passed) >= w.lim.settle:
			break catchUp
		case time.Now().After(deadline):
			lost = "it hadn't caught up in " + w.lim.drainMax.String()
			break catchUp
		case i%40 == 39:
			if mem, err := w.memOf(old.p.Pid()); err == nil && mem >= w.lim.ceiling {
				lost = "it reached " + size(mem) + " while catching up"
				break catchUp
			}
		}
	}
	stop(old)
	w.lineMu.Lock()
	if lost == "" && old.passed.IsZero() {
		lost = "it ended by itself first"
	}
	gap := uint64(0)
	if lost != "" && old.ceil > old.newest {
		gap = old.ceil - old.newest
	}
	// The new one may still be behind the boundary (the old one was ahead):
	// it goes on skipping events before it until it gets there.
	if n.newest >= n.floor {
		n.gated, n.floor = false, 0
	} else {
		n.free = true
	}
	w.lineMu.Unlock()
	w.Swaps.Add(1)
	switch {
	case w.isClosed():
	case lost != "":
		d := machDuration(gap).Round(time.Millisecond)
		w.logf("eslogger swapped for a fresh one (%s), but the old one was stopped before it caught up (%s): about %s of events it hadn't reported yet were missed",
			why, lost, d)
		w.swapLost(began, d)
	default:
		w.logf("eslogger swapped for a fresh one (%s) in %s, nothing missed", why, time.Since(began).Round(time.Millisecond))
	}
	return n
}

// ungate makes c the only eslogger again: every line of it handled.
// fallBack lets old carry on alone once the new one n was given up and its
// reader is done. If n had fixed the boundary, it handled the events from
// there to the newest it delivered: old skips those when it gets to them,
// or each would be handled twice (a second alert, a second freeze). This
// happens when the new one ends during the catch-up, or reports its first
// event just as the wait for it runs out (a busy Mac).
func (w *Watcher) fallBack(old, n *child) {
	w.lineMu.Lock()
	defer w.lineMu.Unlock()
	if n.pending == nil && old.ceil != 0 && n.newest >= old.ceil {
		old.pending, old.floor, old.resume = nil, 0, n.newest+1
		return
	}
	old.gated, old.pending, old.floor, old.ceil, old.resume = false, nil, 0, 0, 0
}

func (w *Watcher) ungate(c *child) {
	w.lineMu.Lock()
	c.gated, c.pending, c.floor, c.ceil, c.resume, c.free = false, nil, 0, 0, 0, false
	w.lineMu.Unlock()
}

// sampleLag notes how far behind eslogger is, from one line's time.
func (w *Watcher) sampleLag(line []byte, got time.Time) {
	var e struct {
		Time string `json:"time"`
	}
	if json.Unmarshal(line, &e) != nil {
		return
	}
	if at, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
		w.lag.Store(int64(got.Sub(at)))
	}
}

func size(b uint64) string {
	if b >= 1<<30 {
		return strconv.FormatFloat(float64(b)/(1<<30), 'f', 1, 64) + " GB"
	}
	return strconv.FormatUint(b>>20, 10) + " MB"
}

func (w *Watcher) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}
