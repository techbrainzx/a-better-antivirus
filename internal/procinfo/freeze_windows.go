package procinfo

import (
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A catch's freeze, on Windows (docs/test-runs/2026-12-10-freeze-holds.md).
//
// NtSuspendProcess alone stops only the threads the process has at that
// moment, and only until one resume: a thread Windows starts in it later
// (its thread pool's, as work for it arrives) runs, and any program of the
// same user can resume it. A real stealer, frozen that way, kept opening new
// connections for 16 seconds (test 2026-12-10, run 0428). So a catch's freeze
// is three steps, at once:
//
//  1. the plain suspension (fast, and what everything else here counts on);
//  2. the job freeze (see Hold): the process in a job of its own, frozen.
//     Windows freezes every thread of a frozen job, the ones it starts
//     later too, and only the job's handle (the service's) thaws it; no
//     resume from outside undoes it;
//  3. a check that no thread of it is left able to run; one that is, is
//     suspended on its own, and the freeze reported as partial if even that
//     fails.
//
// Then a watch, for as long as it's held, re-freezes anything that runs again
// and keeps a note of it (RanAfterFreeze), so the alert never says "frozen"
// about a program that wasn't.

// ErrPartialFreeze: some thread of the process could still run after the
// freeze, and couldn't be stopped.
var ErrPartialFreeze = errors.New("some of it kept running")

var (
	procSuspendThread        = windows.NewLazySystemDLL("kernel32.dll").NewProc("SuspendThread")
	procGetProcessIdOfThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread")
	procGetThreadTimes       = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetThreadTimes")

	runMu   sync.Mutex
	ranLate = map[string]*ranAfter{}     // HoldName -> what it did after its freeze
	extra   = map[string][]extraThread{} // HoldName -> threads suspended on their own (Resume undoes)
)

// extraThread is a thread suspended on its own (refreeze): its number and
// when it started, so that Resume never resumes another thread that got
// the number since.
type extraThread struct {
	tid     uint32
	created int64
}

// openThreadOf opens thread tid for access, but only when it is still the
// thread the list showed: in process pid, started at created (0: not
// known, then the process alone is checked). Thread numbers are reused, as
// process numbers are, and quickly: between the look at pid's threads and
// the open, a thread of pid may end and its number go to a new thread of
// any process, ABA's own service among them (see Protected). Never a thread
// of a protected process, whatever the list said.
func openThreadOf(pid, tid uint32, created int64, access uint32) (windows.Handle, bool) {
	if Protected(pid) {
		return 0, false
	}
	h, err := windows.OpenThread(access|windows.THREAD_QUERY_LIMITED_INFORMATION, false, tid)
	if err != nil {
		return 0, false
	}
	if !threadIs(h, pid, created) {
		windows.CloseHandle(h)
		return 0, false
	}
	return h, true
}

// threadIs reports whether the thread h is in process pid (not a protected
// one) and, when created isn't 0, started at created.
func threadIs(h windows.Handle, pid uint32, created int64) bool {
	owner, _, _ := procGetProcessIdOfThread.Call(uintptr(h))
	if owner == 0 || uint32(owner) != pid || Protected(uint32(owner)) {
		return false
	}
	if created == 0 {
		return true
	}
	var c, e, k, u windows.Filetime
	if r, _, _ := procGetThreadTimes.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&e)),
		uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u))); r == 0 {
		return false
	}
	return int64(c.HighDateTime)<<32|int64(c.LowDateTime) == created
}

type ranAfter struct {
	frozenAt time.Time
	first    time.Time
	last     time.Time
	times    int
}

// Freeze stops pid for a catch, sticky (see above). The process stays
// frozen until Resume (or the hold is let go). It fails when nothing of it
// could be stopped; ErrPartialFreeze when part of it couldn't (it's frozen as
// far as Windows let ABA, and that's to be said, not "frozen").
func Freeze(pid uint32) error {
	if WindowsCore(pid) {
		return ErrCritical
	}
	if Protected(pid) {
		return ErrProtected
	}
	ct, _ := CreateTime(pid)
	serr := ntCall(procNtSuspendProc, pid)
	jerr := errors.New("its start time is unknown")
	if ct != 0 {
		name := HoldName(pid, ct)
		holdMu.Lock()
		if _, ok := holds[name]; ok {
			jerr = nil
		} else if jerr = holdLocked(pid, ct, name); jerr == nil {
			early[name] = true
		}
		holdMu.Unlock()
	}
	if serr != nil && jerr != nil {
		return serr
	}
	running := settle(pid, ct, 60*time.Millisecond)
	if ct != 0 {
		// (Frozen again, by a second catch or a detached-worker sweep: the
		// watch and what it noted so far stay as they are.)
		runMu.Lock()
		r, watched := ranLate[HoldName(pid, ct)]
		if !watched {
			r = &ranAfter{frozenAt: time.Now()}
			ranLate[HoldName(pid, ct)] = r
		}
		if running > 0 {
			if r.times == 0 {
				r.first = time.Now()
			}
			r.last, r.times = time.Now(), r.times+1
		}
		runMu.Unlock()
		if !watched {
			go watchFrozen(pid, ct)
		}
	}
	if running > 0 {
		return fmt.Errorf("freeze pid %d: %d thread(s): %w", pid, running, ErrPartialFreeze)
	}
	return nil
}

// runnable lists pid's threads that can run user code now: any that isn't
// waiting (a suspended or frozen thread waits, reason Suspended; one stuck in
// a wait of its own is stopped by its suspension the moment the wait ends,
// before it gets back to its code).
//
// ct is the process's start time (0: not known): a process that has the
// number now and started at another time is someone else (the frozen one
// ended, killed or by itself, and Windows gave its number out again), and
// counts as gone. Before that check, the re-freeze watch went on
// suspending whatever program got a killed catch's number next.
func runnable(pid uint32, ct int64) ([]SysThread, []SysThread, error) {
	ps, err := SystemProcesses(func(p uint32) bool { return p == pid })
	if err != nil || len(ps) == 0 {
		return nil, nil, err
	}
	if ct != 0 && ps[0].CreateTime != ct {
		return nil, nil, nil // someone else's number now
	}
	var run []SysThread
	for _, t := range ps[0].Threads {
		if t.State != ThreadWaiting && t.State != threadTerminated {
			run = append(run, t)
		}
	}
	return run, ps[0].Threads, nil
}

const threadTerminated = 4

// settle waits up to within for every thread of pid to stop (a thread that
// was running on another processor stops a moment after the call), then
// stops what still runs on its own. Returns how many threads still run.
func settle(pid uint32, ct int64, within time.Duration) int {
	deadline := time.Now().Add(within)
	for {
		run, _, err := runnable(pid, ct)
		if err != nil || len(run) == 0 {
			return 0
		}
		if time.Now().After(deadline) {
			refreeze(pid, ct, run)
			run, _, _ = runnable(pid, ct)
			return len(run)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// refreeze stops threads of pid that run although it's frozen: the job is
// frozen again (a no-op if it still is), and each thread is suspended on its
// own (noted, so Resume undoes exactly that).
func refreeze(pid uint32, ct int64, run []SysThread) {
	name := HoldName(pid, ct)
	holdMu.Lock()
	if job, ok := holds[name]; ok {
		setFrozen(job, true)
	}
	holdMu.Unlock()
	for _, t := range run {
		// (By number, checked: see openThreadOf.)
		h, ok := openThreadOf(pid, t.TID, t.CreateTime, windows.THREAD_SUSPEND_RESUME)
		if !ok {
			continue
		}
		if r, _, _ := procSuspendThread.Call(uintptr(h)); r != 0xFFFFFFFF {
			runMu.Lock()
			extra[name] = append(extra[name], extraThread{t.TID, t.CreateTime})
			runMu.Unlock()
		}
		windows.CloseHandle(h)
	}
}

// watchFrozen keeps pid frozen while this process holds it: often for the
// first minute (when a stealer's helpers act), then every few seconds.
// Anything of it that ran (user time grew, a thread is up) is stopped again
// and noted.
func watchFrozen(pid uint32, ct int64) {
	name := HoldName(pid, ct)
	start := time.Now()
	user := map[uint32]int64{}
	if _, all, err := runnable(pid, ct); err == nil {
		for _, t := range all {
			user[t.TID] = t.UserTime
		}
	}
	for {
		every := 100 * time.Millisecond
		if time.Since(start) > time.Minute {
			every = 2 * time.Second
		}
		time.Sleep(every)
		holdMu.Lock()
		_, held := holds[name]
		holdMu.Unlock()
		if !held {
			runMu.Lock()
			if r := ranLate[name]; r != nil && r.times == 0 {
				delete(ranLate, name)
			}
			runMu.Unlock()
			return
		}
		run, all, err := runnable(pid, ct)
		if err != nil || len(all) == 0 {
			return // gone
		}
		ran := len(run) > 0
		for _, t := range all {
			if was, ok := user[t.TID]; ok && t.UserTime > was {
				ran = true
			} else if !ok && t.UserTime > 0 {
				ran = true // a thread that wasn't there at the freeze, and has run its code
			}
			user[t.TID] = t.UserTime
		}
		if !ran {
			continue
		}
		refreeze(pid, ct, run)
		now := time.Now()
		runMu.Lock()
		r := ranLate[name]
		if r == nil {
			r = &ranAfter{frozenAt: start}
			ranLate[name] = r
		}
		if r.times == 0 {
			r.first = now
		}
		r.last, r.times = now, r.times+1
		runMu.Unlock()
	}
}

// RanAfterFreeze reports whether ABA saw pid run code again after its
// freeze (and stopped it again): when first, when last, how often.
func RanAfterFreeze(pid uint32, createTime int64) (first, last time.Time, times int) {
	runMu.Lock()
	defer runMu.Unlock()
	if r := ranLate[HoldName(pid, createTime)]; r != nil {
		return r.first, r.last, r.times
	}
	return
}

// unfreeze undoes Freeze's own parts for pid (the hold, threads suspended
// on their own); Resume then lifts the plain suspension.
func unfreeze(pid uint32) {
	ct, err := CreateTime(pid)
	if err != nil {
		return
	}
	name := HoldName(pid, ct)
	Unhold(pid, ct)
	runMu.Lock()
	threads := extra[name]
	delete(extra, name)
	delete(ranLate, name)
	runMu.Unlock()
	for _, t := range threads {
		if h, ok := openThreadOf(pid, t.tid, t.created, windows.THREAD_SUSPEND_RESUME); ok {
			windows.ResumeThread(h)
			windows.CloseHandle(h)
		}
	}
}

// SettleHold lets go of Freeze's hold on pid if nothing took it on (Hold)
// meanwhile: what the catch decided not to keep frozen goes back to a plain
// suspension, which whoever froze it lifts the usual way.
func SettleHold(pid uint32) {
	ct, err := CreateTime(pid)
	if err != nil {
		return
	}
	name := HoldName(pid, ct)
	holdMu.Lock()
	pending := early[name]
	holdMu.Unlock()
	if pending {
		Unhold(pid, ct)
	}
}
