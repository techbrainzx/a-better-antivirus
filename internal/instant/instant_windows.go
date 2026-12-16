// Package instant catches a bait reader the moment it opens a bait.
//
// How it works, without a kernel driver:
//
//  1. ABA holds an exclusive opportunistic lock (oplock) on every bait file.
//  2. When another program opens the bait, Windows pauses that program inside
//     its "open file" call and tells ABA immediately (an oplock break).
//  3. Windows doesn't say who opened it, so ABA notes the threads whose kernel
//     wait began at that moment and are still stuck a few ms later.
//  4. ABA lets go. The opener wakes at that exact instant; an innocent thread
//     that happened to get stuck at the same time (e.g. reading a pipe) does
//     not. Whoever woke is the opener, identified precisely. When several
//     baits are opened at once, their guards let go one at a time (see
//     letGoMu), so the other openers are still held while each one wakes.
//  5. The service applies the usual verdict and freezes it a few ms after it
//     opened the bait, without waiting for the event log (0.2-1 s).
//
// (An earlier version froze candidates *before* releasing, so the reader got 0
// bytes, but CI showed that can freeze an innocent bystander. Precision wins.)
//
// A program can ask Windows not to pause it (FILE_COMPLETE_IF_OPLOCKED): its
// open returns at once, so no thread is ever stuck and step 3 finds nobody.
// That open does leave a handle behind, though, and Windows will say which
// programs hold a file open. So when nobody wakes, whoever newly holds the
// bait is the opener ("ghost open"). It can't read through that handle until
// ABA lets go, and asking not to be paused is itself a sign of evasion.
//
// Some programs open a file once only to look at it (its permissions)
// right before they open it to read it: everything built on Cygwin does,
// Git for Windows' bash and tools among them. The look breaks the oplock
// too, and its opener is paused like any other; but it can't read, so ABA
// lets it go, and the read right after it comes before the guard is back.
// So the one who looked is pinpointed the same way and reported (OnLook):
// the service judges the look as the read it's about to be (see engine's
// DecideLookWhy), and the guard goes back on at once.
//
// The regular audit-log detection keeps running as a backup in case the
// opener couldn't be pinpointed.
package instant

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// ---- oplock guard on one file ----

const (
	fsctlRequestOplock = 0x00090240
	oplockRWH          = 0x7 // read | handle | write caching: any other open breaks it
	oplockFlagRequest  = 0x1
)

type oplockIn struct {
	Version, Length uint16
	Level, Flags    uint32
}

type oplockOut struct {
	Version, Length         uint16
	OriginalLevel, NewLevel uint32
	Flags, AccessMode       uint32
	ShareMode, _            uint16
}

// Guard holds an oplock on one file. Its event fires when someone opens it.
type Guard struct {
	Path  string
	h     windows.Handle
	event windows.Handle
	// Kept alive (and in place) while the request is pending in the kernel.
	ov  *windows.Overlapped
	in  *oplockIn
	out *oplockOut
	// Programs that already held the file open when the guard was armed
	// (attribute-only handles don't break an oplock): never the opener.
	before map[uint32]bool

	mu       sync.Mutex // h and event, against holdAtMost's timer
	deadline *holdCap   // see holdAtMost
	// capped: holdAtMost's cap let the opener go (and named it): the
	// guard's own look after that names nobody. intent/lookOnly: what the
	// open asked for, once known (setIntent), for what the cap says.
	capped   bool
	intent   Intent
	lookOnly bool
}

// Capped reports whether the hold cap let go of the opener.
func (g *Guard) Capped() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.capped
}

// setIntent: what the paused open asked for (see Guard.intent).
func (g *Guard) setIntent(in Intent, lookOnly bool) {
	g.mu.Lock()
	g.intent, g.lookOnly = in, lookOnly
	g.mu.Unlock()
}

// ErrNotGranted means another handle is open right now; try again later.
var ErrNotGranted = errors.New("oplock not granted (file is open elsewhere)")

// Arm opens path and requests an exclusive oplock. The open asks for read
// access but never reads, so it doesn't produce an audit event.
func Arm(path string) (*Guard, error) { return arm(path, windows.GENERIC_READ) }

func arm(path string, access uint32) (*Guard, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Backup semantics: with the backup privilege (the service has it) the open
	// succeeds whatever the file's permissions say, so a program running as you
	// can't lock ABA out of a bait by rewriting them.
	h, err := windows.CreateFile(p, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	g := &Guard{Path: path, h: h, event: ev, ov: &windows.Overlapped{HEvent: ev},
		in:  &oplockIn{Version: 1, Length: uint16(unsafe.Sizeof(oplockIn{})), Level: oplockRWH, Flags: oplockFlagRequest},
		out: &oplockOut{}}
	err = windows.DeviceIoControl(h, fsctlRequestOplock,
		(*byte)(unsafe.Pointer(g.in)), uint32(unsafe.Sizeof(*g.in)),
		(*byte)(unsafe.Pointer(g.out)), uint32(unsafe.Sizeof(*g.out)), nil, g.ov)
	if err != windows.ERROR_IO_PENDING {
		windows.CloseHandle(h)
		windows.CloseHandle(ev)
		if err == nil {
			return nil, ErrNotGranted // completed immediately: not held
		}
		return nil, ErrNotGranted
	}
	g.before = map[uint32]bool{}
	for _, pid := range g.Users() {
		g.before[pid] = true
	}
	return g, nil
}

var procNtQueryInformationFile = ntdll.NewProc("NtQueryInformationFile")

const fileProcessIdsUsingFileInformation = 47

// Users lists the programs (PIDs) that have the file open right now, other
// than through this guard. It's what Explorer's "file is open in…" uses. A
// program paused inside its open isn't listed yet; one whose open already
// returned is.
func (g *Guard) Users() []uint32 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.h == 0 {
		return nil
	}
	buf := make([]byte, 8+8*64)
	for try := 0; try < 3; try++ {
		var iosb windows.IO_STATUS_BLOCK
		r, _, _ := procNtQueryInformationFile.Call(uintptr(g.h), uintptr(unsafe.Pointer(&iosb)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fileProcessIdsUsingFileInformation)
		const statusInfoLengthMismatch, statusBufferOverflow = 0xC0000004, 0x80000005
		if uint32(r) == statusInfoLengthMismatch || uint32(r) == statusBufferOverflow {
			buf = make([]byte, len(buf)*8)
			continue
		}
		if r != 0 {
			return nil
		}
		n := int(le32(buf, 0))
		var out []uint32
		for i := 0; i < n && 8+8*(i+1) <= len(buf); i++ {
			out = append(out, uint32(le64(buf, 8+8*i)))
		}
		return out
	}
	return nil
}

// NewUsers are the programs holding the file open now that weren't when the
// guard was armed, leaving out self (ABA).
func (g *Guard) NewUsers(self uint32) []uint32 {
	return newOf(g.Users(), g.before, self)
}

// newOf: those of pids that aren't self, the system, or in before.
func newOf(pids []uint32, before map[uint32]bool, self uint32) []uint32 {
	var out []uint32
	for _, pid := range pids {
		if pid != self && pid > 4 && !before[pid] {
			out = append(out, pid)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Event is signalled when another program opens the file.
func (g *Guard) Event() windows.Handle { return g.event }

// Release lets go: the paused opener's open completes. It may be called
// more than once, from any goroutine.
func (g *Guard) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deadline != nil {
		g.deadline.Stop()
		g.deadline = nil
	}
	g.close()
}

// close lets go of the oplock and the event. Call with mu held.
func (g *Guard) close() {
	if g.h != 0 {
		windows.CloseHandle(g.h)
		g.h = 0
	}
	if g.event != 0 {
		windows.CloseHandle(g.event)
		g.event = 0
	}
}

// capFired is what the hold cap saw when it let go of an opener.
type capFired struct {
	// before, after: the threads in a wait just before it let go and just
	// after (nil when listing them took over capLook): who woke, see capBlame.
	before, after []Thread
	intent        Intent
	lookOnly      bool
	held          time.Duration // how long the opener had been held
	graced        bool          // the cap came late and gave the guard capGrace first
}

// holdAtMost lets go of the guard's paused opener after d, if nothing has
// by then, and calls late with what it saw. The cap takes its turn with the
// other guards for that (letGoMu, at most capTurn), as letGo does. A cap that
// comes late (ABA, or the PC, didn't run when it was due) first gives the
// guard capGrace to let go itself, once, and tells onGrace (see
// capgrace.go). (Release stops it.)
func (g *Guard) holdAtMost(d time.Duration, onGrace func(late time.Duration), late func(capFired)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.h == 0 {
		return
	}
	var hc *holdCap
	hc = startCap(theCapClock, d, onGrace, func(held time.Duration, graced bool) {
		mine := func() bool { return g.deadline == hc && g.h != 0 }
		g.mu.Lock()
		ok := mine()
		g.mu.Unlock()
		if !ok {
			return // let go meanwhile
		}
		turn := lockWithin(&letGoMu, capTurn)
		before := stuckWithin(capLook)
		g.mu.Lock()
		if !mine() {
			g.mu.Unlock()
			if turn {
				letGoMu.Unlock()
			}
			return
		}
		g.deadline, g.capped = nil, true
		g.close()
		intent, look := g.intent, g.lookOnly
		g.mu.Unlock()
		var after []Thread
		if before != nil {
			time.Sleep(3 * time.Millisecond) // (as letGo's Woke)
			after = stuckWithin(capLook)
		}
		if turn {
			letGoMu.Unlock()
		}
		late(capFired{before: before, after: after, intent: intent, lookOnly: look, held: held, graced: graced})
	})
	g.deadline = hc
}

// capTurn, capLook: how long the cap waits for its turn among the guards,
// and for Windows to list the threads, before letting go regardless (a
// stall in either is what the cap is there for).
const (
	capTurn = 500 * time.Millisecond
	capLook = 500 * time.Millisecond
	// passLook: a Pass whose look at who's paused takes longer than this
	// says so in the log (it waits for the answer all the same: see wave.go).
	passLook = time.Second
)

// lockWithin takes mu if it comes free within d.
func lockWithin(mu *sync.Mutex, d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if mu.TryLock() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// stuckWithin is StuckThreads(0), or nil when it takes longer than d.
func stuckWithin(d time.Duration) []Thread {
	c := make(chan []Thread, 1)
	go func() {
		ts, err := StuckThreads(0)
		if err != nil || ts == nil {
			ts = []Thread{}
		}
		c <- ts
	}()
	select {
	case ts := <-c:
		return ts
	case <-time.After(d):
		return nil
	}
}

// maxHold is the longest a guard keeps an opener paused inside its open.
// Normally it lets go within a few hundred ms (a burst's last opener, or a
// known suspect decided while it's paused: a few seconds on a slow PC). But
// what it does meanwhile (finding who's paused, asking Windows who has the
// file, the engine's decision about a suspect: signature checks, hashing,
// waiting for that program's other open to be decided) has no limit of its
// own, and nothing else lets the opener go: a stall there held a program in
// its open for minutes (PC round 4: 12.6 s and 994 s; round 3: 158 s), and a
// program held that long can hold up others behind it. Past maxHold the
// opener goes on; what was being decided still is, and the event log still
// reports the read. (Linux's fanotify verdict has the same kind of limit.)
var maxHold = 10 * time.Second

// ---- finding the opener ----

// found is what findStuck found.
type found struct{ stuck, late []Thread }

// testLookDelay (tests) makes every list of the threads take this long
// more, as on a PC so busy that Windows answers slowly (round 6).
var testLookDelay time.Duration

var ntdll = windows.NewLazySystemDLL("ntdll.dll")

// StuckThreads lists threads in an Executive wait, excluding PIDs 0, 4 and skip.
func StuckThreads(skip uint32) ([]Thread, error) { return stuckThreads(skip, nil) }

// listSum is what one list of the threads says besides who's stuck: how
// many threads the PC runs, and each program's processor time so far.
type listSum struct {
	threads int
	cpu     map[uint32]procCPU
}

type procCPU struct {
	cpu     time.Duration
	threads int
}

// testLookStarved (tests): testLookDelay is time ABA spent waiting for the
// processor (a PC other programs keep busy), not time it ran.
var testLookStarved bool

func stuckThreads(skip uint32, sum *listSum) ([]Thread, error) {
	if testLookDelay > 0 {
		time.Sleep(testLookDelay) // (tests: Windows slow to answer)
	}
	ps, err := procinfo.SystemProcesses(func(pid uint32) bool { return pid > 4 && pid != skip })
	if err != nil {
		return nil, err
	}
	if sum != nil {
		sum.cpu = make(map[uint32]procCPU, len(ps))
	}
	var out []Thread
	var storm Storm
	for _, p := range ps {
		if sum != nil {
			var t int64
			for _, th := range p.Threads {
				t += th.KernelTime + th.UserTime
			}
			sum.threads += len(p.Threads)
			sum.cpu[p.PID] = procCPU{cpu: time.Duration(t) * 100, threads: len(p.Threads)}
		}
		if p.Minimal() {
			// (Memory Compression's threads wait in the kernel all the
			// time, and one waking with the opener made the open "all
			// woke": the stealer went unfrozen until the event log said.)
			continue
		}
		if len(p.Threads) > stormThreads && len(p.Threads) > storm.Threads {
			storm = Storm{PID: p.PID, Threads: len(p.Threads)}
		}
		for _, t := range p.Threads {
			if t.State == procinfo.ThreadWaiting && t.WaitReason == procinfo.WaitExecutive {
				out = append(out, Thread{PID: t.PID, TID: t.TID, WaitTime: t.WaitTime, CtxSwitches: t.CtxSwitches})
			}
		}
	}
	lastStorm.Store(&stormSeen{Storm: storm, at: time.Now()})
	return out, nil
}

// lastStorm is what the last look at the threads found (see Storm).
var lastStorm atomic.Pointer[stormSeen]

type stormSeen struct {
	Storm
	at time.Time
}

// storming is the program running more than stormThreads threads at the
// last look at the threads, within the last few seconds (zero: none).
func storming() Storm {
	if s := lastStorm.Load(); s != nil && time.Since(s.at) < 10*time.Second {
		return s.Storm
	}
	return Storm{}
}

// answer tells the wave how long finding who's paused took (d): a program
// making it slow (storming) is named to OnStorm instead of counting.
// lk is what the look found about the PC meanwhile (see Look): only ABA's
// own slow work counts towards shedding.
func (w *Watcher) answer(d time.Duration, lk lookStats) {
	if w.Wave == nil {
		return
	}
	st := storming()
	if testStorm.PID != 0 {
		st = testStorm
	}
	l := Look{Took: d, Work: lk.work, Storm: st, Threads: lk.threads}
	for _, b := range lk.busy {
		if b.PID != w.Self {
			l.Busy = append(l.Busy, b)
		}
	}
	if len(l.Busy) > 3 {
		l.Busy = l.Busy[:3]
	}
	if _, named := w.Wave.answerLook(l); named && w.OnStorm != nil {
		w.OnStorm(st.PID, st.Threads)
	}
}

// lookStats is how a look at who's paused went (findStuck): how long ABA
// itself ran during it, how many threads the PC runs, and the programs that
// ran most on the processor between its two lists (most first).
type lookStats struct {
	work    time.Duration
	threads int
	busy    []Busy
}

// ownCPU is how much processor time ABA's service has used so far.
func ownCPU() time.Duration {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &c, &e, &k, &u) != nil {
		return 0
	}
	return time.Duration(int64(k.HighDateTime)<<32|int64(k.LowDateTime)+(int64(u.HighDateTime)<<32|int64(u.LowDateTime))) * 100
}

// busiest: the programs that ran most between two lists.
func busiest(a, b listSum) []Busy {
	var out []Busy
	for pid, x := range b.cpu {
		was, ok := a.cpu[pid]
		if !ok || x.cpu <= was.cpu {
			continue
		}
		out = append(out, Busy{PID: pid, CPU: x.cpu - was.cpu, Threads: x.threads})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CPU > out[j].CPU })
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

// testStorm stands in for storming (tests).
var testStorm Storm

func le32(b []byte, off int) uint32 { return *(*uint32)(unsafe.Pointer(&b[off])) }
func le64(b []byte, off int) uint64 { return *(*uint64)(unsafe.Pointer(&b[off])) }

var sharedTickAddr = uintptr(0x7FFE0320) // KUSER_SHARED_DATA.TickCount (low part), same clock as WaitTime

// Tick returns the kernel tick count (~15.6 ms per tick).
func Tick() uint32 { return **(**uint32)(unsafe.Pointer(&sharedTickAddr)) }

// FindStuck returns threads that got stuck at tick0 (the break) and are still
// stuck after settle. The opener is always among them, but so may be an
// innocent thread that happened to start a long wait (e.g. a pipe read) at the
// same moment, which is why Woke is used to tell them apart.
func FindStuck(tick0 uint32, skip uint32, settle time.Duration) []Thread {
	stuck, _, _ := findStuck(tick0, tick0, skip, settle)
	return stuck
}

// findStuck is FindStuck (stuck), plus the threads that got stuck earlier
// than that and are still in that same wait (late): since armed (an open
// can't break the guard before it was set) and at most lookBack ticks before
// tick0. tick0 is when the guard woke, and a busy PC can wake it later than
// the three ticks stuck allows: its opener is then in late, not in stuck.
func findStuck(tick0, armed uint32, skip uint32, settle time.Duration) (stuck, late []Thread, lk lookStats) {
	cpu0 := ownCPU()
	time.Sleep(settle / 3)
	var a, b listSum
	s1, err := stuckThreads(skip, &a)
	if err != nil {
		return nil, nil, lk
	}
	time.Sleep(settle - settle/3)
	s2, err := stuckThreads(skip, &b)
	if err != nil {
		return nil, nil, lk
	}
	lk = lookStats{work: ownCPU() - cpu0, threads: b.threads, busy: busiest(a, b)}
	if testLookDelay > 0 && !testLookStarved {
		lk.work += 2 * testLookDelay // (tests: the delay stands for ABA's own work)
	}
	if lk.work <= 0 {
		lk.work = time.Nanosecond // (measured, and nothing: still starved, not "unknown")
	}
	later := map[[2]uint32]Thread{}
	for _, t := range s2 {
		later[[2]uint32{t.PID, t.TID}] = t
	}
	for _, t := range s1 {
		d := int32(t.WaitTime - tick0)
		if d > 2 {
			continue // started waiting after the open
		}
		if t2, ok := later[[2]uint32{t.PID, t.TID}]; !ok || t2.WaitTime != t.WaitTime || t2.CtxSwitches != t.CtxSwitches {
			continue // not still stuck in the very same wait
		}
		switch {
		case d >= -3:
			stuck = append(stuck, t)
		case d >= -lookBack && int32(t.WaitTime-armed) >= 0:
			late = append(late, t)
		}
	}
	return stuck, late, lk
}

// Woke returns the PIDs of stuck threads that left their wait right after we
// released the oplock: the opener wakes at that exact moment, while innocent
// threads stuck on something else keep waiting.
func Woke(stuck []Thread, skip uint32, after time.Duration) []uint32 {
	if len(stuck) == 0 {
		return nil
	}
	time.Sleep(after)
	now, err := StuckThreads(skip)
	if err != nil {
		return nil
	}
	still := map[[2]uint32]Thread{}
	for _, t := range now {
		still[[2]uint32{t.PID, t.TID}] = t
	}
	pids := map[uint32]bool{}
	for _, t := range stuck {
		if n, ok := still[[2]uint32{t.PID, t.TID}]; ok && n.WaitTime == t.WaitTime && n.CtxSwitches == t.CtxSwitches {
			continue // still in the same wait: not the opener
		}
		pids[t.PID] = true
	}
	var out []uint32
	for p := range pids {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// withLate is stuck and late together (a new slice).
func withLate(stuck, late []Thread) []Thread {
	return append(append([]Thread(nil), stuck...), late...)
}

// othersIn: a thread of some program other than self is in ts.
func othersIn(ts []Thread, self uint32) bool {
	for _, t := range ts {
		if t.PID != self {
			return true
		}
	}
	return false
}

// wokeFrom: one of pids has a thread in late and none in stuck (it woke
// from a wait that began before the guard woke).
func wokeFrom(pids []uint32, late, stuck []Thread) bool {
	for _, p := range pids {
		if hasPID(stuckPIDs(late), p) && !hasPID(stuckPIDs(stuck), p) {
			return true
		}
	}
	return false
}

// countIn is how many of ts are also in of (same thread, same wait).
func countIn(ts, of []Thread) int {
	n := 0
	for _, t := range ts {
		for _, o := range of {
			if t == o {
				n++
				break
			}
		}
	}
	return n
}

func selfIn(stuck []Thread, self uint32) bool {
	for _, t := range stuck {
		if self != 0 && t.PID == self {
			return true
		}
	}
	return false
}

// ---- watcher over all baits ----

// Watcher keeps a guard on every bait and reports openers while they're paused.
type Watcher struct {
	// InspectAudit asks for enough access to inspect the file audit rule
	// through the existing guard. Set before Sync, only in the service.
	InspectAudit bool
	// OnOpen gets the program(s) that opened the bait, identified by waking up
	// exactly when ABA let go. It runs a few ms after the open.
	// intent is what the open asked for (see Intent).
	OnOpen func(path string, at time.Time, intent Intent, pids []uint32)
	// Loopback names the programs on this PC that opened path through the
	// PC's own file share around at: the bait's opener is then the file
	// server (the System process), which is never among the paused. Asked
	// while the open is still held, so a program named is judged before
	// the server hands it a byte; it may wait up to wait for the report
	// (only when nobody else was found in the open). nil: never asked.
	Loopback func(path string, at time.Time, wait time.Duration) []uint32
	// OnGhost gets the program(s) that opened the bait without letting Windows
	// pause them (see the package comment): found by who holds the file, not by
	// who woke. When ahead is true it runs before ABA lets go, so they haven't
	// read through that handle yet.
	OnGhost func(path string, at time.Time, intent Intent, pids []uint32, ahead bool)
	// OnOther runs for opens that neither read the contents nor change or
	// delete the file (security checks, attributes).
	OnOther func(path string, access uint32)
	// OnLook (optional) gets the program that made such an open, found the
	// way OnOpen's are, when exactly one woke: it may be about to read (see
	// the package comment). It runs on its own, after the opener was let go.
	OnLook func(path string, at time.Time, pids []uint32)
	// OnBlocked runs when a bait can't be guarded because some program keeps it
	// open (pids), which switches instant freeze off for that file.
	OnBlocked func(path string, pids []uint32)
	// OnHeld (optional) is asked, once each time a bait has had no guard
	// for heldAfter, about the programs keeping it open (pids, 4: the file
	// server, for a program reading it through a share): a program ABA
	// froze for that bait still has it open, which would keep its guard
	// off for as long as it stays frozen. Remember a share across the
	// bounded retries, even if only the client's cached handle remains.
	// True requests a quick retry. Only successful Arm establishes recovery.
	OnHeld func(path string, pids []uint32, shareSeen bool) bool
	// OnUnguarded (optional) is told when a bait has had no guard for
	// heldAfter (down true: something keeps it open; the indexer, a frozen
	// reader whose handle wouldn't close, the file server), and when its
	// guard is on again (down false): the service has the fast watch cover
	// the bait meanwhile. Always told in pairs (the second when the guard
	// stops, too).
	OnUnguarded func(path string, down bool)
	// Suspect (optional) picks, among programs paused inside an open, one
	// already known to be a suspect (sweeping, or a browser created suspended):
	// it's reported before the open is let go.
	Suspect func(path string, pids []uint32) uint32
	Logf    func(format string, args ...any)
	Self    uint32
	Settle  time.Duration
	// Wave (optional) decides how each open is handled when many come at
	// once (see wave.go); nil handles every open in full.
	Wave *Wave
	// OnDone (optional) is told how each open was handled, after it was let
	// go (and after OnOpen): the service's one log line per open.
	OnDone func(Done)
	// OnGone (optional) gets a reader the guard named that had exited by
	// the time it was handed over, with who it was, read while it was
	// paused (see readerhold.go). Without it, OnOpen gets it as any reader.
	OnGone func(Gone)
	// OnLateWake (optional) is told of each guard that woke late (see
	// latewake.go), and how late: counted with the stalls.
	OnLateWake func(path string, late time.Duration)
	// OnCapped (optional) is told of each opener the hold cap let go before
	// the guard had judged it (security review 2026-12-14, U01 round 2:
	// ABA starved of the processor): shown, and the read judged after the
	// fact, strictly. pids: who woke then (nil: not known).
	OnCapped func(path string, at time.Time, held time.Duration, pids []uint32)
	// OnStorm (optional) is told of a program running so many threads that
	// finding who opened a bait is slow (see Storm): its slowness is never
	// taken for a slow PC's.
	OnStorm func(pid uint32, threads int)

	wakeLate time.Duration // tests: the guard wakes this long after the open

	mu     sync.Mutex
	active map[string]windows.Handle // path -> stop event
	armed  map[string]*Guard         // paths whose oplock is held right now
	own    map[string]int            // paths ABA itself is opening now (see Own)
	wg     sync.WaitGroup
}

// Own announces that ABA itself is about to open path (its health check
// looking at a bait's tripwire): the guard it breaks lets it go at once,
// without the full job (finding who's paused, and so on: see wave.go).
// Call the func it returns once ABA's open is done. An open by another
// program in that moment goes through unpaused too, and the event log
// still reports and judges it.
func (w *Watcher) Own(path string) (done func()) {
	k := strings.ToLower(path)
	w.mu.Lock()
	if w.own == nil {
		w.own = map[string]int{}
	}
	w.own[k]++
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		if w.own[k]--; w.own[k] <= 0 {
			delete(w.own, k)
		}
		w.mu.Unlock()
	}
}

func (w *Watcher) owning(path string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.own[strings.ToLower(path)] > 0
}

func (w *Watcher) done(d Done) {
	if w.OnDone == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			w.logf("instant open log panicked: %v", p)
		}
	}()
	w.OnDone(d)
}

// letGoNow lets go of g's opener at once, without looking who woke (ABA's
// own look, a reader passed, an open shed). It waits for its turn among the
// guards that do look (see release) only briefly: an opener woken while
// another guard looks makes that one name nobody, and the event log has it.
func (w *Watcher) letGoNow(path string, g *Guard) {
	turn := lockWithin(&letGoMu, quickTurn)
	if turn {
		if w.releaseWithin(path, g, letGoMu.Unlock) {
			letGoMu.Unlock()
		}
		return
	}
	g.Release()
}

// quickTurn: how long letGoNow waits for its turn; maxTurn: how long a
// guard that looks who woke waits for its turn before letting go without
// looking (round 6 saw turns of 25 s when each guard's look took seconds).
const (
	quickTurn = 50 * time.Millisecond
	maxTurn   = 2 * time.Second
)

// pausedReaders: the processes with a thread in stuck, with their start
// times (for Wave.Passable).
func pausedReaders(stuck []Thread) []Reader {
	var out []Reader
	for _, pid := range stuckPIDs(stuck) {
		ct, _ := procinfo.CreateTime(pid)
		out = append(out, Reader{PID: pid, Created: ct})
	}
	return out
}

// Sync guards exactly the given paths (arming new ones, releasing removed ones).
func (w *Watcher) Sync(paths []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active == nil {
		w.active = map[string]windows.Handle{}
	}
	want := map[string]bool{}
	for _, p := range paths {
		want[p] = true
		if _, ok := w.active[p]; !ok {
			stop, err := windows.CreateEvent(nil, 1, 0, nil)
			if err != nil {
				continue
			}
			w.active[p] = stop
			w.wg.Add(1)
			go w.guard(p, stop)
		}
	}
	for p, stop := range w.active {
		if !want[p] {
			windows.SetEvent(stop)
			delete(w.active, p)
		}
	}
}

// Release lets go of the given paths right away (e.g. before deleting them).
func (w *Watcher) Release(paths []string) {
	w.mu.Lock()
	for _, p := range paths {
		if stop, ok := w.active[p]; ok {
			windows.SetEvent(stop)
			delete(w.active, p)
		}
	}
	w.mu.Unlock()
}

// Stop releases every guard and waits for them to finish.
func (w *Watcher) Stop() {
	w.Sync(nil)
	w.wg.Wait()
}

// Count of paths that should be guarded.
func (w *Watcher) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.active)
}

// Armed is how many of them are actually held right now. (A guard is briefly
// down after each open; one that stays down means something keeps the file
// open, see OnBlocked.)
func (w *Watcher) Armed() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for p := range w.active {
		if w.armed[p] != nil {
			n++
		}
	}
	return n
}

// Inspect lends the handle for a short metadata query only. Never hold
// the watcher lock across a system call or keep the handle after fn.
// A guard already breaking must be left to its reader.
func (w *Watcher) Inspect(path string, fn func(windows.Handle) bool) bool {
	w.mu.Lock()
	g := w.armed[path]
	_, active := w.active[path]
	w.mu.Unlock()
	if !active || g == nil || !g.mu.TryLock() {
		return false
	}
	defer g.mu.Unlock()
	if g.h == 0 || g.event == 0 {
		return false
	}
	if r, err := windows.WaitForSingleObject(g.event, 0); err != nil || r != uint32(windows.WAIT_TIMEOUT) {
		return false
	}
	return fn(g.h)
}

func (w *Watcher) setArmed(path string, g *Guard, on bool) {
	w.mu.Lock()
	if w.armed == nil {
		w.armed = map[string]*Guard{}
	}
	if on {
		w.armed[path] = g
	} else if w.armed[path] == g {
		delete(w.armed, path)
	}
	w.mu.Unlock()
}

// Holders lists the programs that have path open, without disturbing them
// (the open asks only for attributes, which breaks no oplock and reads nothing).
func Holders(path string) []uint32 {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	return (&Guard{h: h}).Users()
}

// unguardedSay: a guard that can't be put back on its bait for this long says so.
const unguardedSay = 2 * time.Second

// blockedAfter is how many seconds a bait must stay un-guardable before OnBlocked.
var blockedAfter = 10

// heldAsks is how many times OnHeld is asked, a second apart, while a bait
// stays un-guardable.
const heldAsks = 5

func (w *Watcher) logf(f string, a ...any) {
	if w.Logf != nil {
		w.Logf(f, a...)
	}
}

func (w *Watcher) guard(path string, stop windows.Handle) {
	defer w.wg.Done()
	defer windows.CloseHandle(stop)
	settle := w.Settle
	if settle == 0 {
		settle = 60 * time.Millisecond
	}
	stopped := func(d time.Duration) bool {
		r, _ := windows.WaitForSingleObject(stop, uint32(d.Milliseconds()))
		return r == windows.WAIT_OBJECT_0
	}
	fails := 0
	var busySince, quickUntil time.Time
	reported, told := false, false
	asks, lastAsk := 0, time.Time{}
	shareSeen := false
	covered := false
	defer func() {
		if covered {
			w.OnUnguarded(path, false)
		}
	}()
	for {
		var g *Guard
		var err error
		if w.InspectAudit {
			g, err = arm(path, windows.GENERIC_READ|windows.READ_CONTROL|windows.ACCESS_SYSTEM_SECURITY)
		}
		// An account or volume that refuses the extra access must still
		// get a guard. Health checks use the original path in that case.
		if g == nil {
			g, err = Arm(path)
		}
		if err != nil {
			if fails++; fails == 1 {
				busySince, reported, told, asks = time.Now(), false, false, 0
			}
			// No guard for a while: the fast watch covers the bait until
			// the guard is back.
			// (At once right after a look: see lookgap.go.)
			if !covered && w.OnUnguarded != nil && errors.Is(err, ErrNotGranted) && coverNow(time.Now(), busySince, quickUntil) {
				covered = true
				w.OnUnguarded(path, true)
			}
			// Held open by a program ABA froze for this bait, or by the file
			// server for one (a read through \\localhost\C$): taken back, so
			// a second reader is paused like the first.
			// (asked again a few times: the freeze may not be on record yet)
			if asks < heldAsks && time.Since(busySince) >= heldAfter && time.Since(lastAsk) >= time.Second && errors.Is(err, ErrNotGranted) && w.OnHeld != nil {
				asks, lastAsk = asks+1, time.Now()
				var pids []uint32
				for _, p := range Holders(path) {
					if p != w.Self {
						pids = append(pids, p)
						shareSeen = shareSeen || p == 4
					}
				}
				if (len(pids) > 0 || shareSeen) && w.OnHeld(path, pids, shareSeen) {
					w.logf("instant: %s after closing handles (holders %v): retrying the guard", path, pids)
					quickUntil = time.Now().Add(quickRearm)
				}
			}
			// An open of this bait isn't paused while the guard is down: say
			// so when that lasts (test run 3 saw baits of a burst read with no
			// guard on them, and nothing said why).
			if !told && time.Since(busySince) >= unguardedSay {
				told = true
				w.logf("instant: %s has had no guard for %d ms: %v", path, time.Since(busySince).Milliseconds(), err)
			}
			// Busy or missing: retry quietly. But a bait that stays busy is one
			// some program is holding open, which keeps the guard off it.
			if !reported && time.Since(busySince) >= time.Duration(blockedAfter)*time.Second && errors.Is(err, ErrNotGranted) && w.OnBlocked != nil {
				reported = true
				var pids []uint32
				for _, p := range Holders(path) {
					if p != w.Self {
						pids = append(pids, p)
					}
				}
				if len(pids) > 0 {
					w.logf("instant: %s can't be guarded: held open by %v", path, pids)
				} else {
					// (no program's handle on it: Windows itself or a driver
					// has it open. A view mapped into a program's memory
					// doesn't keep the guard off: the real-Windows test saw
					// it go on with one.)
					w.logf("instant: %s can't be guarded, and no program has it open by a handle", path)
				}
				w.OnBlocked(path, pids)
			}
			// Whoever has it open usually lets go within moments (a reader that
			// was just let through, or just killed), and until the guard is back
			// an open of this bait isn't paused: look again quickly at first.
			wait := time.Second
			switch {
			case time.Now().Before(quickUntil):
				// Right after a look (see OnLook): the read that may follow
				// is what the guard should be back for.
				wait = 2 * time.Millisecond
			case time.Since(busySince) < 5*time.Second:
				wait = 100 * time.Millisecond
			}
			if stopped(wait) {
				return
			}
			continue
		}
		if asks > 0 {
			w.logf("instant: %s guarded again after %d ms", path, time.Since(busySince).Milliseconds())
			asks, shareSeen = 0, false
		}
		fails = 0
		if covered {
			covered = false
			w.OnUnguarded(path, false)
		}
		armed := Tick()
		w.setArmed(path, g, true)
		r, _ := windows.WaitForMultipleObjects([]windows.Handle{g.Event(), stop}, false, windows.INFINITE)
		w.setArmed(path, g, false)
		if r != windows.WAIT_OBJECT_0 {
			g.Release()
			return
		}
		broke, brokeAt := Tick(), time.Now()
		// How the oplock request ended: 0 when an open broke it (said when
		// the guard woke late: see latewake.go).
		status := uint32(g.ov.Internal)
		if w.owning(path) {
			// ABA's own look (see Own): nothing to find out.
			w.letGoNow(path, g)
			w.done(Done{Path: path, PIDs: []uint32{w.Self}, How: "ABA itself", Held: time.Since(brokeAt)})
			quickUntil = time.Now().Add(quickRearm)
			continue
		}
		mode := Full
		if w.Wave != nil {
			mode = w.Wave.Mode()
		}
		if mode == Shed {
			// The guards' answers are too slow to wait for (see wave.go):
			// let go at once; the event log reports and judges the read.
			w.letGoNow(path, g)
			w.done(Done{Path: path, Mode: mode, How: "shed", Held: time.Since(brokeAt)})
			if stopped(150 * time.Millisecond) {
				return
			}
			continue
		}
		g.setIntent(Read, false) // (unknown until OpenerAccess says: a possible read)
		g.holdAtMost(maxHold, func(late time.Duration) {
			w.logf("instant: %s: the hold cap came %d ms late (ABA, or the PC, didn't run when it was due): the guard gets %d s more to judge the opener before it's let go", path, late.Milliseconds(), int(capGrace/time.Second))
		}, func(c capFired) {
			pids := capBlame(c.before, c.after, broke, armed, w.Self)
			if c.graced {
				w.logf("instant: %s: its opener was held %d ms, and the guard hadn't let it go %d s after the hold cap came late; let go now (anything still being decided about it goes on); woke then: %v", path, c.held.Milliseconds(), int(capGrace/time.Second), pids)
			} else {
				w.logf("instant: %s: its opener was held %d s without being let go; let go now (anything still being decided about it goes on); woke then: %v", path, int(maxHold/time.Second), pids)
			}
			if !c.lookOnly && len(pids) == 1 {
				// (the guard's own look, later, names nobody: Capped)
				w.report(path, brokeAt, c.intent, pids)
			}
			if w.OnCapped != nil && !c.lookOnly {
				w.OnCapped(path, brokeAt, c.held, pids)
			}
		})
		if w.wakeLate > 0 {
			time.Sleep(w.wakeLate)
		}
		tick0, at := Tick(), time.Now()
		// Only opens that can read the contents, change them or delete the
		// file count. Windows reports the requested access for some opens
		// (e.g. delete) but not for plain reads, so "unknown" is treated as a
		// possible read.
		access, known := g.OpenerAccess()
		intent := intentOf(access, known)
		g.setIntent(intent, known && !WantsContents(access) && !WantsChange(access))
		if known && !WantsContents(access) && !WantsChange(access) {
			if w.OnOther != nil {
				w.OnOther(path, access)
			}
			if w.OnLook == nil {
				w.release(path, g)
				if stopped(150 * time.Millisecond) {
					return
				}
				continue
			}
			// Who looked: it may be about to read (see OnLook).
			// (Those paused since before the guard woke too, as below.)
			stuck, late, _ := findStuck(tick0, armed, 0, settle)
			pids, _, _, _ := w.letGo(path, g, withLate(stuck, late), false)
			own := hasPID(pids, w.Self) || (len(pids) == 0 && selfIn(stuck, w.Self))
			if !own && len(pids) == 1 && !g.Capped() {
				w.logf("instant: %s looked at by pid %d (access 0x%x)", path, pids[0], access)
				go w.look(path, at, pids)
			}
			if own {
				pids = []uint32{w.Self}
			}
			w.done(Done{Path: path, PIDs: pids, Mode: mode, How: "look", Held: time.Since(brokeAt)})
			quickUntil = time.Now().Add(quickRearm)
			continue
		}
		var pre *found // a Pass's look, reused by the full job
		if mode == Pass {
			// A reader judged harmless is busy (see wave.go): one look at
			// who's paused; when it's only readers judged harmless (or ABA),
			// let go at once. The open is still decided afterwards (OnOpen):
			// a reader that has turned into a sweep across apps is frozen then.
			start := time.Now()
			// Only an answer lets an open go: a look that's slow is waited
			// for (the hold cap still bounds it), and counts for the time it
			// really took. (Letting go when it's late would let anyone who can
			// make Windows slow have opens go unjudged.)
			stuck, late, lk := findStuck(tick0, armed, 0, settle)
			f := found{stuck, late}
			paused := append(append([]Thread(nil), f.stuck...), f.late...)
			pre = &f
			if time.Since(start) > passLook {
				w.logf("instant: %s: finding who's paused took %d ms", path, time.Since(start).Milliseconds())
			}
			w.answer(time.Since(start), lk)
			if readers := pausedReaders(paused); w.Wave.Passable(readers, w.Self) {
				w.letGoNow(path, g)
				d := Done{Path: path, Mode: mode, How: "passed", Held: time.Since(brokeAt), Find: time.Since(start)}
				for _, r := range readers {
					d.PIDs = append(d.PIDs, r.PID)
				}
				if len(readers) == 1 && readers[0].PID == w.Self {
					d.How = "ABA itself"
				} else if len(readers) == 1 {
					w.report(path, at, intent, d.PIDs)
				}
				w.done(d)
				if stopped(150 * time.Millisecond) {
					return
				}
				continue
			}
			// Someone else is paused too: the full job.
		}
		// Whoever holds the bait open at this instant, and didn't before: only a
		// program that asked not to be paused has a handle already. (Asking
		// Windows takes tens of ms, so it runs alongside the wait below, on a
		// handle of its own: see holdersWait.)
		hc := make(chan []uint32, 1)
		go func(before map[uint32]bool) { hc <- newUsers(path, before, w.Self) }(g.before)
		// (How long each part takes, said when it all took long: see slowGuard.)
		var took [4]time.Duration
		mark := time.Now()
		lap := func(i int) {
			took[i] = time.Since(mark)
			mark = time.Now()
		}
		// ABA's own threads are included on purpose: when ABA itself reads a
		// bait (health check, repair), its stuck thread is the opener. Leaving it
		// out made any program that happened to wake at that instant look like
		// the opener, and get frozen for a read it never made.
		var stuck, late []Thread
		var lk lookStats
		if pre != nil {
			stuck, late = pre.stuck, pre.late
		} else {
			stuck, late, lk = findStuck(tick0, armed, 0, settle)
		}
		lap(0)
		if pre == nil {
			w.answer(took[0], lk) // (a Pass's look was counted already)
		}
		var holders []uint32
		select {
		case holders = <-hc:
		case <-time.After(holdersWait):
			if took[0] > slowGuard {
				w.logf("instant: finding who's paused in %s took Windows %d ms, and it hadn't said who has the file open by then; going on without that", path, took[0].Milliseconds())
			}
		}
		lap(1)
		dn := Done{Path: path, Mode: mode, Find: took[0], Holders: took[1]}
		lookedBack := false
		if len(stuck) == 0 && len(holders) == 0 && len(late) > 0 {
			// Nobody got stuck at the moment this guard woke, and nobody has
			// the bait open: its opener is still paused in an open made before
			// that, because the guard woke late (a busy PC; issue #149's
			// stealers all opening at once is one). Look back to the open:
			// who wakes when ABA lets go still decides, as below.
			stuck, late, lookedBack = late, nil, true
		}
		own := selfIn(stuck, w.Self)
		if own && len(holders) == 0 && len(stuckPIDs(stuck)) == 1 && !othersIn(late, w.Self) {
			// Only ABA itself is paused in it (a look not announced with
			// Own): nobody else to find, so no turn and no look who woke.
			w.letGoNow(path, g)
			dn.PIDs, dn.How, dn.Held = []uint32{w.Self}, "ABA itself", time.Since(brokeAt)
			w.done(dn)
			if stopped(150 * time.Millisecond) {
				return
			}
			continue
		}
		// A ghost open is certain when nobody is paused at all, or when the one
		// program holding the bait is itself stuck (in its read: the open already
		// returned). Reported before letting go, so it hasn't read yet.
		if !own && len(holders) > 0 && (len(stuck) == 0 || (len(holders) == 1 && hasPID(stuckPIDs(stuck), holders[0]))) {
			w.logf("instant: %s opened by %v without being paused (ghost open)", path, holders)
			w.ghost(path, at, intent, holders, true)
			w.release(path, g)
			dn.PIDs, dn.How, dn.Held = holders, "ghost", time.Since(brokeAt)
			w.done(dn)
			if stopped(150 * time.Millisecond) {
				return
			}
			continue
		}
		// A program already known to be a suspect (sweeping other apps' data, a
		// browser created suspended going through a fake profile) is decided
		// while the open is still paused, so it never gets this file.
		// (When several baits are opened at once, the suspect may be paused
		// in another one's open: whoever wakes when this one is let go is
		// still looked for below, and reported too.)
		var suspect uint32
		if w.Suspect != nil && !own {
			// Only those still paused: an opener of another bait let go since
			// is running again, and isn't in this one's open. (Named anyway,
			// it held this bait's real opener while its own decision was made.)
			paused := withLate(stuck, late)
			if now, err := StuckThreads(0); err == nil {
				paused = stillStuck(paused, now)
			}
			if p := w.Suspect(path, stuckPIDs(paused)); p != 0 {
				w.logf("instant: %s opened while pid %d (a known suspect) was paused in it", path, p)
				w.report(path, at, intent, []uint32{p})
				suspect = p
			}
		}
		lap(2)
		if w.Loopback != nil && !own && suspect == 0 {
			// Through this PC's own share (\\localhost\C$\…): judged while held.
			wait := time.Duration(0)
			if len(holders) == 0 && len(stuckPIDs(withLate(stuck, late))) == 0 {
				wait = loopbackWait
			}
			if lp := w.Loopback(path, at, wait); len(lp) > 0 {
				w.logf("instant: %s opened through this PC's own share by %v (the file server's open, held %d ms)", path, lp, time.Since(at).Milliseconds())
				w.report(path, at, intent, lp)
			}
		}
		// The threads paused since before the guard woke are candidates too,
		// beside those paused at the moment it woke (test 2026-12-10: in a
		// burst on a slow VM, one guard woke more than three ticks after its
		// open while other baits' openers had just been paused: only those
		// were candidates, none of them woke, since their own guards held
		// them, and nobody was named; the event log had the read). Who
		// wakes when ABA lets go still decides: the openers of the other
		// baits are held by their guards meanwhile, and more than one
		// program waking names nobody.
		pids, candidates, turn, kept := w.letGo(path, g, withLate(stuck, late), true)
		lap(3)
		// The opener's thread, when held, stays stopped until the decision
		// about it is made (OnOpen, below), at most until the cap.
		stopCap := w.capReader(path, kept, brokeAt)
		letReaderGo := func() {
			stopCap()
			kept.done()
		}
		// (The threads waiting since before the guard woke.)
		before := late
		if lookedBack {
			before = stuck
		}
		if lookedBack || wokeFrom(pids, late, stuck) {
			// The guard woke late: say so, with who woke (see latewake.go).
			// (Not when the cap let go first, or no turn came: whoever
			// woke then isn't known to be this bait's opener.)
			lateOf := before
			opener := uint32(0)
			if len(pids) == 1 && turn && !g.Capped() {
				opener = pids[0]
			}
			w.logf("%s", lateWakeLine(path, tick0, lateOf, imageOf, status, opener))
			if opener != 0 && opener != w.Self && w.OnLateWake != nil {
				w.OnLateWake(path, lateBy(tick0, lateOf))
			}
		}
		dn.Held = time.Since(brokeAt)
		if !turn {
			// No turn in time (see maxTurn): let go without looking.
			letReaderGo()
			dn.How = "no turn"
			if suspect != 0 {
				dn.PIDs = []uint32{suspect}
			}
			w.done(dn)
			if stopped(150 * time.Millisecond) {
				return
			}
			continue
		}
		if d := time.Since(at); d > slowGuard {
			w.logf("instant: %s took %d ms to let its opener go: finding who's paused %d ms, who has it open %d ms more, a known suspect %d ms, its turn and letting go %d ms",
				path, d.Milliseconds(), took[0].Milliseconds(), took[1].Milliseconds(), took[2].Milliseconds(), took[3].Milliseconds())
		}
		if g.Capped() {
			// The cap let the opener go long before this, and named who woke
			// then (holdAtMost): whoever wakes now isn't this bait's opener.
			letReaderGo()
			dn.How = "capped"
			w.done(dn)
			if stopped(150 * time.Millisecond) {
				return
			}
			continue
		}
		if suspect != 0 {
			// Others who woke are named only when the suspect is shown to be
			// in another bait's open: still paused, in the same wait, after
			// this one was let go. If it woke (it was this bait's opener) or
			// can't be told apart (its wait changed before), anyone else
			// waking in that moment is a coincidence, as below.
			if !hasPID(stuckPIDs(candidates), suspect) || hasPID(pids, suspect) {
				pids = nil
			}
			if len(pids) == 0 {
				letReaderGo() // (the suspect was decided while paused)
				dn.PIDs, dn.How = []uint32{suspect}, "suspect"
				w.done(dn)
				if stopped(150 * time.Millisecond) {
					return
				}
				continue
			}
		}
		dn.How, dn.PIDs = "judged", pids
		switch {
		case hasPID(pids, w.Self) || (own && len(pids) == 0):
			// Our own read: ABA's thread woke when it was let go (or, with
			// nobody waking, was among those paused). One of ABA's threads
			// merely paused in some other wait at that moment, while another
			// program woke, doesn't make the open ABA's.
			pids = nil
			dn.How, dn.PIDs = "ABA itself", []uint32{w.Self}
		case len(pids) == 0 && len(holders) == 0:
			dn.How = "nobody woke"
			if len(candidates) > 0 {
				// Someone was paused, but none of them woke when the guard let
				// go: say how many, and from when (a reader lost this way is
				// what the test's burst test failed on).
				w.logf("instant: %s opened, but none of the %d threads paused in it (%d of them since before the guard woke) woke when it let go; leaving it to the event log",
					path, len(candidates), countIn(candidates, before))
			}
		case len(pids) > 1:
			dn.How = "all woke"
			// More than one program woke at that instant: don't guess. The
			// event-log path still catches whichever one actually reads.
			w.logf("instant: %s opened, but %v all woke at once; leaving it to the event log", path, pids)
			pids = nil
		case len(pids) == 1 && !hasPID(holders, pids[0]):
			how := "its thread held while ABA decides"
			if !kept.held() {
				how = "not held while ABA decides"
				if kept != nil && kept.moved > 0 {
					how += ": the hold reached it in its wait, so it was let go again"
				}
			}
			w.logf("instant: %s opened by pid %d (paused %d ms; %s)", path, pids[0], time.Since(at).Milliseconds(), how)
			if testHandOverDelay > 0 {
				time.Sleep(testHandOverDelay) // (tests: a slow PC)
			}
			if id := kept.gone(pids[0]); id != nil && w.OnGone != nil {
				// It quit before it was handed over: who it was, read while it
				// was paused, goes on as a reader that quit (never "unknown").
				w.logf("instant: pid %d (%s) read %s and had exited before ABA decided: handed on as a reader that quit", pids[0], id.Image, path)
				w.gone(Gone{Path: path, At: at, Intent: intent, Identity: *id})
				pids = nil
				dn.How = "gone"
			}
		case len(holders) > 0:
			// Either the program that woke already held the bait (its open had
			// returned; it was waiting in a read), or threads were stuck but none
			// woke when ABA let go, so none was the opener: it's whoever holds the file.
			w.logf("instant: %s opened by %v without being paused (ghost open)", path, holders)
			w.ghost(path, at, intent, holders, false)
			pids = nil
			dn.How, dn.PIDs = "ghost", holders
		}
		w.report(path, at, intent, pids)
		// Decided (frozen, or let through): the opener's thread goes on.
		letReaderGo()
		w.done(dn)
		// Give the opener time to finish before re-arming (a trusted reader may
		// still hold the file; Arm just retries until it's free).
		if stopped(150 * time.Millisecond) {
			return
		}
	}
}

// imageOf is pid's program file, or "".
func imageOf(pid uint32) string {
	p, _ := procinfo.ImagePath(pid)
	return p
}

// loopbackWait: how long a held open whose opener is nobody ABA can see
// (the file server) waits for the report of a program's open through this
// PC's own share (the fast watch hands them over every 100 ms).
const loopbackWait = 300 * time.Millisecond

func (w *Watcher) report(path string, at time.Time, intent Intent, pids []uint32) {
	if w.OnOpen == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			w.logf("instant freeze handler panicked: %v", p)
		}
	}()
	w.OnOpen(path, at, intent, pids)
}

func (w *Watcher) look(path string, at time.Time, pids []uint32) {
	defer func() {
		if p := recover(); p != nil {
			w.logf("instant freeze handler panicked: %v", p)
		}
	}()
	w.OnLook(path, at, pids)
}

func (w *Watcher) gone(g Gone) {
	defer func() {
		if p := recover(); p != nil {
			w.logf("instant freeze handler panicked: %v", p)
		}
	}()
	w.OnGone(g)
}

func (w *Watcher) ghost(path string, at time.Time, intent Intent, pids []uint32, ahead bool) {
	if w.OnGhost == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			w.logf("instant freeze handler panicked: %v", p)
		}
	}()
	w.OnGhost(path, at, intent, pids, ahead)
}

// letGoMu: one guard at a time lets its opener go and looks who woke.
//
// When several baits are opened at once (issue #149: fifteen programs, each
// reading a different bait), every opener is paused inside its own open at
// about the same tick, so each guard's stuck threads are all of them. If two
// guards let go together, both openers wake, and neither guard can tell
// which one opened its bait: each said "all woke at once", left it to the
// event log, and every reader was caught seconds later, most after they had
// read and exited. Taken in turn, the openers of the other baits are still
// held by their guards while this one lets go: only this bait's opener can
// wake. Each turn takes a few ms (two looks at the system's threads and
// Woke's wait), so the last of n openers waits n turns inside its open,
// reading nothing meanwhile.
var letGoMu sync.Mutex

// slowGuard: a guard that takes longer than this from the open to letting
// its opener go says where the time went (normally 80-250 ms). Test run 3
// (B15) once saw every opener of a burst held 2.8-3.0 s while the service
// used no CPU: one guard waiting on Windows, the others on their turn.
const slowGuard = time.Second

// holdersWait is how much longer than finding who's paused a guard waits for
// Windows to say who has its bait open (normally it's done by then). Test run
// 3's e2e saw three guards of a burst wait 2.4 s there, each holding its
// opener, while Defender was busy scanning the burst's new programs. Without
// the answer only a ghost open (see the package comment) goes unseen by the
// guard, and the event log still has it. The question is asked on a handle
// of its own, not the guard's: a second handle on the guard's file would keep
// the oplock held after the guard let go, until Windows answered.
const holdersWait = 100 * time.Millisecond

// newUsers is Guard.NewUsers asked on a handle of its own (see Holders).
func newUsers(path string, before map[uint32]bool, self uint32) []uint32 {
	return newOf(Holders(path), before, self)
}

// slowRelease: letting an opener go (closing ABA's handle on the bait) takes
// well under a millisecond. When Windows takes longer than this, the other
// guards don't wait their turn behind it any longer.
const slowRelease = 100 * time.Millisecond

// letGo releases g's oplock and returns the PIDs of stuck threads that woke
// because of it (see Woke), and the candidates: those of stuck still in
// the same wait just before.
//
// keepReader: the candidates' threads are suspended before letting go, so
// the opener stops as its open ends, before it reads (see readerhold.go),
// and who each candidate's program is gets read while it's paused; kept
// has that, and keeps the opener's thread stopped until kept.done.
//
// turn is false when the other guards kept it waiting longer than maxTurn:
// then it lets go without looking, and the event log has the read.
func (w *Watcher) letGo(path string, g *Guard, stuck []Thread, keepReader bool) (woke []uint32, candidates []Thread, turn bool, kept *readerKept) {
	if len(stuck) == 0 {
		w.release(path, g)
		return nil, nil, true, nil
	}
	if !lockWithin(&letGoMu, maxTurn) {
		g.Release()
		return nil, nil, false, nil
	}
	// Openers of other baits whose guards let go since FindStuck have woken
	// already: they weren't this bait's, so they're no longer candidates.
	candidates = stuck
	if now, err := StuckThreads(0); err == nil {
		candidates = stillStuck(stuck, now)
	}
	if keepReader && len(candidates) > 0 {
		kept = &readerKept{refs: identify(candidates, w.Self)}
		if !testNoReaderHold {
			kept.hold, candidates, kept.moved = holdCandidates(candidates, w.Self)
		}
	}
	gaveUp := !w.releaseWithin(path, g, letGoMu.Unlock)
	// (When its turn is over, whoever wakes now may be another bait's
	// opener too, and then Woke names more than one and nobody is guessed.)
	woke = Woke(candidates, 0, 3*time.Millisecond)
	if kept != nil {
		kept.hold.afterWoke(woke, w.Self)
	}
	if !gaveUp {
		letGoMu.Unlock()
	}
	return woke, candidates, true, kept
}

// testNoReaderHold, testHandOverDelay (tests): no hold of the opener's
// thread (who it is is still read while it's paused); a pause before the
// opener is handed over.
var (
	testNoReaderHold  bool
	testHandOverDelay time.Duration
)

// readerKept is what letGo kept of the opener for the decision about it.
type readerKept struct {
	hold  *readerHold
	refs  map[uint32]*procRef
	moved int // candidates the hold reached in their wait (let go again at once)
}

// done lets go of the opener's thread, if it's still held, and of the rest.
// Safe more than once.
func (k *readerKept) done() {
	if k == nil {
		return
	}
	k.hold.release()
	closeRefs(k.refs)
	k.refs = nil
}

// held reports whether the opener's thread is held.
func (k *readerKept) held() bool { return k != nil && k.hold.holding() }

// gone is pid's identity, read while it was paused, when its program has
// exited since (nil: it hasn't, or it wasn't read).
func (k *readerKept) gone(pid uint32) *Identity {
	if k == nil || k.refs[pid] == nil || !k.refs[pid].exited() {
		return nil
	}
	id := k.refs[pid].id
	return &id
}

// capReader lets go of the opener's held thread when the hold cap (maxHold
// since the open broke the guard) is reached before the decision is: the
// decision has no limit of its own (see maxHold). The func it returns
// stops that.
func (w *Watcher) capReader(path string, k *readerKept, brokeAt time.Time) (stop func()) {
	if !k.held() {
		return func() {}
	}
	t := time.AfterFunc(maxHold-time.Since(brokeAt), func() {
		if k.hold.release() {
			w.logf("instant: %s: its opener was held %d s while ABA decided about it; let go now (the decision goes on)", path, int(maxHold/time.Second))
		}
	})
	return func() { t.Stop() }
}

// release lets go of g's opener without looking who woke (an open that
// can't read, a ghost open, ABA's own read), in turn with the guards that
// do look: an opener woken now, while another guard is looking, would be
// one more program waking in its moment, and that guard would name nobody.
func (w *Watcher) release(path string, g *Guard) {
	letGoMu.Lock()
	if w.releaseWithin(path, g, letGoMu.Unlock) {
		letGoMu.Unlock()
	}
}

// releaseWithin closes g's handle. When Windows takes longer than
// slowRelease to close it, it calls giveUp (so the other guards go on),
// waits for the close, and reports false.
func (w *Watcher) releaseWithin(path string, g *Guard, giveUp func()) bool {
	done := make(chan struct{})
	start := time.Now()
	go func() {
		g.Release()
		close(done)
	}()
	t := time.NewTimer(slowRelease)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
	}
	giveUp()
	<-done
	w.logf("instant: letting go of %s took Windows %d ms; the other guards didn't wait for it", path, time.Since(start).Milliseconds())
	return false
}

const outFlagModesProvided = 0x2

// OpenerAccess returns the access the opener asked for, when Windows says.
func (g *Guard) OpenerAccess() (uint32, bool) {
	if g.out.Flags&outFlagModesProvided == 0 {
		return 0, false
	}
	return g.out.AccessMode, true
}

// Intent is what an open of a bait asked for.
type Intent int

const (
	// Read: it can read the contents (or Windows didn't say what it asked
	// for, which is how plain reads arrive).
	Read Intent = iota
	// Write: it can change the contents and can't read them: an overwrite.
	Write
	// Delete: it can only delete or rename the file.
	Delete
)

func (i Intent) String() string { return [...]string{"read", "write", "delete"}[i] }

func intentOf(access uint32, known bool) Intent {
	switch {
	case !known || WantsContents(access):
		return Read
	case access&(fileWriteData|fileAppendData|genericWrite) != 0:
		return Write
	case access&accessDelete != 0:
		return Delete
	}
	return Read
}

const (
	fileWriteData  = 0x00000002
	fileAppendData = 0x00000004
	accessDelete   = 0x00010000
	genericWrite   = 0x40000000
)

// WantsChange reports whether an access mask can change the file's data or
// delete the file: what ransomware and wipers ask for. (Changing attributes
// or permissions doesn't count: backup and sync tools do that all day.)
func WantsChange(access uint32) bool {
	return access&(fileWriteData|fileAppendData|accessDelete|genericWrite) != 0
}

// WantsContents reports whether an access mask can read the file's data.
func WantsContents(access uint32) bool {
	const (
		fileReadData   = 0x00000001
		fileExecute    = 0x00000020
		maximumAllowed = 0x02000000
		genericAll     = 0x10000000
		genericExecute = 0x20000000
		genericRead    = 0x80000000
	)
	return access&(fileReadData|fileExecute|maximumAllowed|genericAll|genericExecute|genericRead) != 0
}
