package instant

// Holding the reader across the decision: the Windows calls (see
// readerhold.go).

import (
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procSuspendThread        = kernel32.NewProc("SuspendThread")
	procGetProcessIdOfThread = kernel32.NewProc("GetProcessIdOfThread")
	procGetThreadTimes       = kernel32.NewProc("GetThreadTimes")
)

// threadStart is when thread h started (with its number, it names that
// thread: a number is used again once a thread has ended), or 0.
func threadStart(h windows.Handle) int64 {
	var c, e, k, u windows.Filetime
	if r, _, _ := procGetThreadTimes.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&e)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u))); r == 0 {
		return 0
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime)
}

// ---- the record of held threads ----
//
// A thread ABA suspends stays suspended if ABA's service dies before it
// lets it go (an oplock it held is let go by Windows then; a suspension
// isn't). So every held thread is on record, in HeldRecord, while it's
// held, and a service that starts lets go of what is still on it
// (ResumeLeftHeld). Each line: pid, thread id, the thread's start time.

// HeldRecord is the file the held threads are written to ("": none).
var HeldRecord string

var (
	heldMu  sync.Mutex
	heldNow = map[[2]uint32]int64{} // pid, tid -> the thread's start time
)

func noteHeld(k [2]uint32, start int64, on bool) {
	heldMu.Lock()
	if on {
		heldNow[k] = start
	} else {
		delete(heldNow, k)
	}
	heldMu.Unlock()
}

// writeHeld writes the record as it is now (removed when nothing is held),
// through a temporary file and a rename: the record on disk is always a
// whole one.
func writeHeld() {
	if HeldRecord == "" {
		return
	}
	heldMu.Lock()
	defer heldMu.Unlock()
	var ls []heldLine
	for k, start := range heldNow {
		ls = append(ls, heldLine{PID: k[0], TID: k[1], Start: start})
	}
	if len(ls) == 0 {
		os.Remove(HeldRecord)
		return
	}
	tmp := HeldRecord + ".tmp"
	if err := os.WriteFile(tmp, []byte(formatHeld(ls)), 0o600); err != nil {
		return
	}
	if os.Rename(tmp, HeldRecord) != nil {
		os.Remove(tmp)
	}
}

// ResumeLeftHeld lets go of the threads a service that stopped (or died)
// left held, as its record says: only the very thread (its process and its
// start time match). It says how many, and removes the record. A record
// that isn't whole (cut short, damaged) lets go of nothing: err says so.
func ResumeLeftHeld(record string) (n int, err error) {
	os.Remove(record + ".tmp") // (a write that never got renamed)
	b, err := os.ReadFile(record)
	if err != nil {
		return 0, nil
	}
	defer os.Remove(record)
	ls, err := parseHeld(string(b))
	if err != nil {
		return 0, err
	}
	for _, l := range ls {
		h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, l.TID)
		if err != nil {
			continue
		}
		if r, _, _ := procGetProcessIdOfThread.Call(uintptr(h)); uint32(r) == l.PID && l.Start != 0 && threadStart(h) == l.Start {
			windows.ResumeThread(h)
			n++
		}
		windows.CloseHandle(h)
	}
	return n, nil
}

// readerHold is the candidate threads a guard suspended before letting go.
type readerHold struct {
	mu      sync.Mutex
	threads map[[2]uint32]windows.Handle
	keep    []Thread // what stays held after who woke is known
}

// openThread opens thread k (pid, tid) to suspend it, and puts it on
// record (see HeldRecord) with its start time. A thread whose start can't
// be read isn't held: it couldn't be told apart on the record.
func openThread(k [2]uint32) (windows.Handle, bool) {
	h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, k[1])
	if err != nil {
		return 0, false
	}
	start := threadStart(h)
	if r, _, _ := procGetProcessIdOfThread.Call(uintptr(h)); start == 0 || uint32(r) != k[0] {
		windows.CloseHandle(h)
		return 0, false
	}
	noteHeld(k, start, true)
	return h, true
}

// holdable: a process whose paused thread may be held: never ABA itself,
// the system, Windows' core, or what procinfo keeps off (a helper of ABA's;
// in tests the installed ABA).
func holdable(pid, self uint32) bool {
	return pid > 4 && pid != self && !procinfo.WindowsCore(pid) && !procinfo.Protected(pid)
}

// holdCandidates suspends the threads of cands that may be held, and
// returns the candidates to look at when letting go: those still in the
// very same wait (their suspension comes as their open ends), and those the
// suspension reached in their wait, let go again at once and taken again
// as they are back in it (moved). Nothing is held when listing the threads
// fails: then cands as they are.
func holdCandidates(cands []Thread, self uint32) (h *readerHold, look []Thread, moved int) {
	h = &readerHold{threads: map[[2]uint32]windows.Handle{}}
	ok := map[uint32]bool{}
	held := map[[2]uint32]bool{}
	for _, t := range cands {
		may, seen := ok[t.PID]
		if !seen {
			may = holdable(t.PID, self)
			ok[t.PID] = may
		}
		if !may {
			continue
		}
		k := [2]uint32{t.PID, t.TID}
		if th, done := openThread(k); done {
			h.threads[k] = th
		}
	}
	if len(h.threads) == 0 {
		return nil, cands, 0
	}
	// On record before any is suspended (a service that dies in between
	// leaves nothing held that a restart wouldn't let go).
	writeHeld()
	for k, th := range h.threads {
		if r, _, _ := procSuspendThread.Call(uintptr(th)); r == 0xFFFFFFFF {
			delete(h.threads, k)
			windows.CloseHandle(th)
			noteHeld(k, 0, false)
			continue
		}
		held[k] = true
	}
	if len(held) == 0 {
		writeHeld()
		return nil, cands, 0
	}
	now, err := StuckThreads(0)
	if err != nil {
		h.release()
		return nil, cands, 0
	}
	kept, mv := heldSplit(cands, held, now)
	if len(mv) == 0 {
		return h, kept, 0
	}
	// Reached in their wait: let go again, and taken as they are once back
	// in it (a new wait: its start and switches change).
	back := map[[2]uint32]bool{}
	for _, t := range mv {
		k := [2]uint32{t.PID, t.TID}
		h.resume(k)
		back[k] = true
	}
	writeHeld()
	for end := time.Now().Add(20 * time.Millisecond); ; time.Sleep(2 * time.Millisecond) {
		again, err := StuckThreads(0)
		if err == nil {
			found := 0
			var add []Thread
			for _, t := range again {
				if back[[2]uint32{t.PID, t.TID}] {
					found++
					add = append(add, t)
				}
			}
			if found == len(back) || time.Now().After(end) {
				kept = append(kept, add...)
				break
			}
		} else if time.Now().After(end) {
			break
		}
	}
	return h, kept, len(mv)
}

// afterWoke keeps held the threads of the one program that woke (the
// opener), and lets every other go again.
func (h *readerHold) afterWoke(woke []uint32, self uint32) {
	if h == nil {
		return
	}
	h.mu.Lock()
	var held []Thread
	for k := range h.threads {
		held = append(held, Thread{PID: k[0], TID: k[1]})
	}
	h.mu.Unlock()
	keep, resume := keepHeld(held, woke, self)
	for _, t := range resume {
		h.resume([2]uint32{t.PID, t.TID})
	}
	h.mu.Lock()
	h.keep = keep
	h.mu.Unlock()
	if len(resume) > 0 {
		writeHeld()
	}
}

// holding reports whether h still holds a thread (of the opener).
func (h *readerHold) holding() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.threads) > 0
}

func (h *readerHold) resume(k [2]uint32) {
	h.mu.Lock()
	th, ok := h.threads[k]
	delete(h.threads, k)
	h.mu.Unlock()
	if ok {
		windows.ResumeThread(th)
		windows.CloseHandle(th)
		noteHeld(k, 0, false)
	}
}

// release lets go of every thread still held; true when there was one.
// Safe more than once, and from two goroutines (the cap's timer).
func (h *readerHold) release() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	ths := h.threads
	h.threads = map[[2]uint32]windows.Handle{}
	h.mu.Unlock()
	for k, th := range ths {
		windows.ResumeThread(th)
		windows.CloseHandle(th)
		noteHeld(k, 0, false)
	}
	if len(ths) > 0 {
		writeHeld()
	}
	return len(ths) > 0
}

// identify reads who each candidate's program is while it's paused (see
// Identity), keeping a handle on it to tell later whether it has exited.
func identify(cands []Thread, self uint32) map[uint32]*procRef {
	out := map[uint32]*procRef{}
	for _, pid := range stuckPIDs(cands) {
		if pid <= 4 || pid == self {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			continue
		}
		r := &procRef{h: h, id: Identity{PID: pid}}
		var c, e, k, u windows.Filetime
		if windows.GetProcessTimes(h, &c, &e, &k, &u) == nil {
			r.id.Created = int64(c.HighDateTime)<<32 | int64(c.LowDateTime)
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			r.id.Image = windows.UTF16ToString(buf[:n])
		}
		remember(r.id)
		out[pid] = r
	}
	return out
}

// procRef is a candidate's program, read while it was paused.
type procRef struct {
	h  windows.Handle
	id Identity
}

// exited reports whether the program has exited (or is exiting: its
// process is signalled once its last thread is gone).
func (r *procRef) exited() bool {
	if ev, err := windows.WaitForSingleObject(r.h, 0); err == nil && ev == windows.WAIT_OBJECT_0 {
		return true
	}
	var code uint32
	return windows.GetExitCodeProcess(r.h, &code) == nil && code != 259 // STILL_ACTIVE
}

func closeRefs(refs map[uint32]*procRef) {
	for _, r := range refs {
		windows.CloseHandle(r.h)
	}
}

// Gone is a reader the guard named that had exited by the time it was handed
// over (see Watcher.OnGone): who it was, read while it was paused.
type Gone struct {
	Path   string
	At     time.Time // the open
	Intent Intent
	Identity
}
