package netrec

// The kernel's own process starts and ends (Windows: a session in
// system-logger mode, which only the kernel writes to and only an
// administrator can start). Unlike the record's start reports (see
// StartedFromAt), nothing in here can come from another program: who made
// each process is the process the kernel wrote the start in (its maker,
// whatever parent it was given), and every time is the kernel's.
//
// So it is what says "the caught program started this": a start report in
// the record only says where to look. A process is tied to an entry here
// by its number and times alone: an entry for pid started at t is the
// running process pid when that process was created no later than t and
// no end or new start for pid came after t.

import (
	"sort"
	"sync"
	"time"
)

// kernelKeep is how long kernel starts are kept, and kernelMax how many.
const (
	kernelKeep = 2 * time.Hour
	kernelMax  = 200000
)

// KernelStarts is the kernel's own process starts and ends.
type KernelStarts struct {
	mu sync.Mutex
	// since is when the kernel's events began to be read (zero: they
	// aren't). Before it, nothing is known.
	since time.Time
	why   string // why the kernel's events aren't read ("" while they are, or not tried yet)
	// off is when they stopped being read after they had been (zero: they
	// haven't stopped, or were never read): from then until they're read
	// again, nothing is known, and that time is a gap (see Began).
	off time.Time
	// onStop is told of each stop while ABA ran (see OnStop).
	onStop func(KernelStop)
	// unchecked: whether the running record still gets the kernel's
	// process events can't be checked (see flagCheck).
	unchecked bool
	starts    map[uint32][]kStart     // by pid, oldest first
	ends      map[uint32][]time.Time  // by pid, oldest first
	made      map[uint32][]kernelMade // by the maker's pid, oldest first
	lost      []gap
	n         int
	// noMaker counts starts that didn't say who made them (the kernel
	// wrote them in the new process's own name): see Started.
	noMaker int
	// cmd: the command lines of the latest starts (see kernelcmd.go).
	cmd kernelCmds
}

// KernelStop is the kernel's record of process starts stopped by
// something other than ABA while ABA ran (Why, At), and what came of
// ABA's starting it again: Back (it runs again), or Failed (why it
// couldn't, while ABA keeps trying).
type KernelStop struct {
	Why    string
	At     time.Time
	Back   bool
	Failed string
	// Count is how many times it was stopped within the last hour, this
	// time included.
	Count int
}

// OnStop has f told of each such stop, once: when ABA has started the
// record again, or its first try to failed. Never for ABA's own stop (its
// update, restart or shutdown), nor where it never started.
func (k *KernelStarts) OnStop(f func(KernelStop)) {
	k.mu.Lock()
	k.onStop = f
	k.mu.Unlock()
}

// stoppedBySomething and stoppedItself are why the kernel's record stopped
// while it ran (not ABA's doing: its own stop is "the service stopped").
const (
	stoppedBySomething = "something stopped it"
	stoppedItself      = "it stopped"
)

// processFlag is the kernel's process events' bit in a system-logger
// session's flags (EVENT_TRACE_FLAG_PROCESS).
const processFlag = 0x00000001

// flagCheck follows one run's answers to "which of the kernel's event
// groups does the record's session get" (asked every few seconds). An
// answer without process events after one with them: switched off while
// it ran (an administrator can change a running session's flags), a stop
// like any other: said, and the record starts again. Where Windows won't
// say (the question fails, or its first answer already lacks them, as
// where Windows doesn't answer it for such a session), that is not
// "off": it can't be checked on this Windows, said once and on Home,
// never an alert.
type flagCheck struct {
	on bool // it answered "process events on" in this run
}

// next takes one answer: stop, switched off; unknown, it can't be
// checked.
func (f *flagCheck) next(flags uint32, err error) (stop, unknown bool) {
	switch {
	case err == nil && flags&processFlag != 0:
		f.on = true
		return false, false
	case err == nil && f.on:
		return true, false
	}
	return false, !f.on
}

// stopTeller tells k's OnStop of each stop while it ran, once, when what
// came of starting it again is known.
type stopTeller struct {
	stop   *KernelStop
	ran    bool        // the record ran since the last end
	recent []time.Time // stops within the last hour
}

// ended: a run of the record ended (or its start failed) for why, at at.
// quick: it was stopped while it ran: start it again at once (a program
// stopping it again and again must not make ABA wait longer each time).
func (t *stopTeller) ended(k *KernelStarts, why string, at time.Time) (quick bool) {
	ran := t.ran
	t.ran = false
	switch {
	case t.stop != nil:
		t.stop.Failed = why
		k.tellStop(*t.stop)
		t.stop = nil
	case why == stoppedBySomething || why == stoppedItself:
		keep := t.recent[:0]
		for _, s := range t.recent {
			if at.Sub(s) < time.Hour {
				keep = append(keep, s)
			}
		}
		t.recent = append(keep, at)
		t.stop = &KernelStop{Why: why, At: at, Count: len(t.recent)}
	}
	return ran && (why == stoppedBySomething || why == stoppedItself)
}

// began: the record runs again.
func (t *stopTeller) began(k *KernelStarts) {
	t.ran = true
	if t.stop != nil {
		t.stop.Back = true
		k.tellStop(*t.stop)
		t.stop = nil
	}
}

func (k *KernelStarts) tellStop(s KernelStop) {
	k.mu.Lock()
	f := k.onStop
	k.mu.Unlock()
	if f != nil {
		f(s)
	}
}

type kStart struct {
	at    time.Time
	maker uint32 // 0: not said
}

type kernelMade struct {
	pid uint32
	at  time.Time
}

type gap struct{ from, to time.Time }

func newKernelStarts() *KernelStarts {
	return &KernelStarts{starts: map[uint32][]kStart{}, ends: map[uint32][]time.Time{}, made: map[uint32][]kernelMade{}}
}

// Kernel is r's record of the kernel's own process starts (see
// KernelStarts).
func (r *Record) Kernel() *KernelStarts {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kernel == nil {
		r.kernel = newKernelStarts()
	}
	return r.kernel
}

// Began says the kernel's events are read from at on. Read again after
// they stopped: the time they weren't is a gap (an end not seen then could
// otherwise hand a number used again to the process that had it before),
// so nothing that ended is followed through it.
func (k *KernelStarts) Began(at time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.off.IsZero() && !k.since.IsZero() {
		k.off = at // (read again without a stop said: still a gap)
	}
	if !k.off.IsZero() {
		from := k.off.Add(-2 * time.Second)
		if from.After(at) {
			from = at
		}
		k.lost = append(k.lost, gap{from, at})
		k.off = time.Time{}
	}
	k.since, k.why = at, ""
}

// downSince says the kernel's events weren't read from at on (the
// service was down): the next Began makes that time a gap.
func (k *KernelStarts) downSince(at time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.since.IsZero() && (k.off.IsZero() || at.Before(k.off)) {
		k.off = at
	}
}

// Stopped says they aren't read any more, and why (in plain words).
func (k *KernelStarts) Stopped(why string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.since.IsZero() && k.off.IsZero() {
		k.off = time.Now()
	}
	k.since, k.why = time.Time{}, why
}

// Off is why the kernel's events aren't read ("" when they are, or they
// were never tried: not Windows, the record off).
func (k *KernelStarts) Off() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.since.IsZero() {
		return ""
	}
	return k.why
}

// On says whether the kernel's events are being read.
func (k *KernelStarts) On() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.since.IsZero()
}

// Started records the kernel's start of pid at at, written in the process
// maker (0, or pid itself: not said).
func (k *KernelStarts) Started(pid, maker uint32, at time.Time) {
	if pid == 0 || at.IsZero() {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if maker == pid || maker == 0 || maker == ^uint32(0) {
		maker = 0
		k.noMaker++
	}
	k.starts[pid] = insertStart(k.starts[pid], kStart{at: at, maker: maker})
	if maker != 0 {
		k.made[maker] = append(k.made[maker], kernelMade{pid: pid, at: at})
		if l := k.made[maker]; len(l) > 1 && l[len(l)-1].at.Before(l[len(l)-2].at) {
			sort.SliceStable(l, func(i, j int) bool { return l[i].at.Before(l[j].at) })
		}
	}
	k.n++
	if k.n > kernelMax {
		k.trimLocked(at.Add(-kernelKeep))
	}
}

func insertStart(l []kStart, s kStart) []kStart {
	l = append(l, s)
	for i := len(l) - 1; i > 0 && l[i].at.Before(l[i-1].at); i-- {
		l[i], l[i-1] = l[i-1], l[i]
	}
	return l
}

// Ended records the kernel's end of pid at at.
func (k *KernelStarts) Ended(pid uint32, at time.Time) {
	if pid == 0 || at.IsZero() {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	l := append(k.ends[pid], at)
	for i := len(l) - 1; i > 0 && l[i].Before(l[i-1]); i-- {
		l[i], l[i-1] = l[i-1], l[i]
	}
	k.ends[pid] = l
}

// Lost says the kernel's events between from and to may be incomplete.
func (k *KernelStarts) Lost(from, to time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lost = append(k.lost, gap{from, to})
}

// SetUnchecked says whether it can't be checked that the record still
// gets the kernel's process events (see flagCheck).
func (k *KernelStarts) SetUnchecked(u bool) {
	k.mu.Lock()
	k.unchecked = u
	k.mu.Unlock()
}

// Unchecked: the record runs, but whether it still gets the kernel's
// process events can't be checked on this Windows (Home says so).
func (k *KernelStarts) Unchecked() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.unchecked && !k.since.IsZero()
}

// NoMaker is how many starts didn't say who made them.
func (k *KernelStarts) NoMaker() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.noMaker
}

// Prune drops what's older than kernelKeep.
func (k *KernelStarts) Prune(now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.trimLocked(now.Add(-kernelKeep))
}

func (k *KernelStarts) trimLocked(before time.Time) {
	n := 0
	for pid, l := range k.starts {
		i := 0
		for i < len(l) && l[i].at.Before(before) {
			i++
		}
		if i == len(l) && i > 0 && !k.endedAfterLocked(pid, l[i-1].at) {
			i-- // (still running: who made it is kept as long as it runs)
		}
		if i == len(l) {
			delete(k.starts, pid)
			continue
		}
		k.starts[pid] = l[i:]
		n += len(l) - i
	}
	for pid, l := range k.ends {
		i := 0
		for i < len(l) && l[i].Before(before) {
			i++
		}
		if i == len(l) {
			delete(k.ends, pid)
		} else {
			k.ends[pid] = l[i:]
		}
	}
	for m, l := range k.made {
		i := 0
		for i < len(l) && l[i].at.Before(before) {
			i++
		}
		if i == len(l) {
			delete(k.made, m)
		} else {
			k.made[m] = l[i:]
		}
	}
	var lost []gap
	for _, g := range k.lost {
		if !g.to.Before(before) {
			lost = append(lost, g)
		}
	}
	k.lost = lost
	k.n = n
	if !k.since.IsZero() && k.since.Before(before) {
		// What's older than this isn't known any more.
		k.since = before
	}
}

func (k *KernelStarts) endedAfterLocked(pid uint32, at time.Time) bool {
	for _, e := range k.ends[pid] {
		if !e.Before(at) {
			return true
		}
	}
	return false
}

// KernelChild is one process the kernel says a process made.
type KernelChild struct {
	PID   uint32
	Maker uint32
	// At is the kernel's start of it (no earlier than its creation).
	At time.Time
	// Ended: the kernel said it ended, or its number went to another
	// process since.
	Ended bool
	Depth int
}

// heldUntilLocked is when the process that held pid from from on (created
// at from, or started at from) let it go: its end, or the next start of
// pid, whichever is first (zero: it still holds it, as far as the kernel
// said). own is the kernel's start of that process, if heard.
func (k *KernelStarts) heldUntilLocked(pid uint32, from time.Time) (until time.Time, own time.Time) {
	starts := k.starts[pid]
	i := 0
	for i < len(starts) && starts[i].at.Before(from) {
		i++
	}
	next := i
	if i < len(starts) {
		own = starts[i].at
		next = i + 1
	}
	if next < len(starts) {
		until = starts[next].at
	}
	for _, e := range k.ends[pid] {
		if !e.Before(from) {
			if until.IsZero() || e.Before(until) {
				until = e
			}
			break
		}
	}
	return until, own
}

// lossSinceLocked says whether events since from may be missing.
func (k *KernelStarts) lossSinceLocked(from time.Time) bool {
	for _, g := range k.lost {
		if !g.to.Before(from) {
			return true
		}
	}
	return false
}

// Made is what the process pid, created at created, made, and what those
// made (parents before their children), as the kernel said: at most depth
// generations and max processes. alive says whether a process, by its
// number and the kernel's start of it, is the one running now (see the top
// of this file); through one that ended, its own children are followed
// only when no events were lost since it was made (a lost end could
// otherwise hand it another process's children).
//
// ok is false when the kernel's events don't cover the process's whole
// life (they weren't read when it was created), or some starts didn't say
// who made them: then what's listed is still the kernel's, but there may
// be more.
func (k *KernelStarts) Made(pid uint32, created time.Time, depth, max int, alive func(pid uint32, at time.Time) bool) (out []KernelChild, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.sawLocked(created) || pid == 0 || created.IsZero() {
		return nil, false
	}
	ok = !k.since.IsZero() && !created.Before(k.since) && k.noMaker == 0
	lossy := k.lossSinceLocked(created)
	if lossy {
		ok = false
	}
	type node struct {
		pid   uint32
		from  time.Time
		depth int
	}
	queue := []node{{pid, created, 0}}
	for len(queue) > 0 && len(out) < max {
		n := queue[0]
		queue = queue[1:]
		if n.depth >= depth {
			continue
		}
		until, _ := k.heldUntilLocked(n.pid, n.from)
		for _, m := range k.made[n.pid] {
			if m.at.Before(n.from) || (!until.IsZero() && !m.at.Before(until)) {
				continue
			}
			end, _ := k.heldUntilLocked(m.pid, m.at)
			c := KernelChild{PID: m.pid, Maker: n.pid, At: m.at, Ended: !end.IsZero(), Depth: n.depth + 1}
			if !c.Ended && alive != nil && !alive(m.pid, m.at) {
				c.Ended = true
			}
			out = append(out, c)
			if len(out) >= max {
				break
			}
			if !c.Ended || !lossy {
				queue = append(queue, node{m.pid, m.at, n.depth + 1})
			}
		}
	}
	return out, ok
}

// The kernel's process events (Windows' classic "Process" group: a
// pointer-sized key, then the process's number and its given parent's).
const (
	kOpStart = 1
	kOpEnd   = 2

	// header flags: the writer's pointers are 32 or 64 bits wide.
	// (EVENT_HEADER_FLAG_32_BIT_HEADER and _64_BIT_HEADER; 0x0010 is
	// "no CPU time", which says nothing of the layout.)
	kFlag32 = 0x0020
	kFlag64 = 0x0040
)

// KernelEvent takes one of the kernel's process events: opcode, the
// header's flags and the process it was written in (writer), its time and
// payload. Who made a started process is the process its start was
// written in (Windows writes it in the maker's context, whatever parent
// was given).
func (k *KernelStarts) KernelEvent(opcode uint8, flags uint16, writer uint32, at time.Time, d []byte) {
	ptr := 8
	if flags&kFlag32 != 0 {
		ptr = 4
	}
	if len(d) < ptr+8 {
		return
	}
	pid := uint32(d[ptr]) | uint32(d[ptr+1])<<8 | uint32(d[ptr+2])<<16 | uint32(d[ptr+3])<<24
	switch opcode {
	case kOpStart:
		k.Started(pid, writer, at)
	case kOpEnd:
		k.Ended(pid, at)
	}
}

// sawLocked says whether the kernel's events can speak for a process
// created at created: they're read now, or they were when it was made and
// stopped only after (what they saw before a stop stays what they saw;
// only what started while they were off is unknown).
func (k *KernelStarts) sawLocked(created time.Time) bool {
	if !k.since.IsZero() {
		return true
	}
	return !k.off.IsZero() && created.Before(k.off)
}

// MadeBy says whether the kernel's own starts say the process pid, started
// at start (a start report's word), was made by maker: its first start
// from then on was written in maker. False when they aren't read.
func (k *KernelStarts) MadeBy(pid uint32, start time.Time, maker uint32) bool {
	if maker == 0 {
		return false
	}
	m, ok := k.MakerOf(pid, start)
	return ok && m == maker
}

// startWithin is how long after a process's creation the kernel's own
// start of it may come (written as its first thread starts: seconds on a
// loaded PC); a start later than that is another process with the number.
const startWithin = 30 * time.Second

// MakerOf is who the kernel's own starts say made the process pid created
// at created (its first start from then on), if they say. Only that
// process's own start counts: one within startWithin of its creation, with
// no end of the number between (else the number was used again), and none
// where the kernel's events around its creation were lost (its own start
// may be the one lost: a later process with the number would answer for
// it). By number and time both, never by number alone.
func (k *KernelStarts) MakerOf(pid uint32, created time.Time) (uint32, bool) {
	if k == nil || created.IsZero() {
		return 0, false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.sawLocked(created) {
		return 0, false
	}
	for _, g := range k.lost {
		if !created.Before(g.from.Add(-startWithin)) && !created.After(g.to) {
			return 0, false
		}
	}
	for _, s := range k.starts[pid] {
		if !startedFrom(s.at, created) {
			continue // (an earlier process's; a moment before is the clocks apart)
		}
		if s.at.Sub(created) > startWithin {
			return 0, false
		}
		earlier, reused := false, false
		for _, e := range k.ends[pid] {
			switch {
			case s.at.Before(created) && !e.Before(s.at) && !e.After(created):
				earlier = true // (that start's process ended before this one was made)
			case !e.Before(created) && e.Before(s.at):
				reused = true
			}
		}
		if earlier {
			continue
		}
		if reused {
			return 0, false
		}
		return s.maker, s.maker != 0
	}
	return 0, false
}
