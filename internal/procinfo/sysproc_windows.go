package procinfo

// Every process and thread on the system as the kernel lists them
// (NtQuerySystemInformation, SystemProcessInformation): one call, no handle
// to any process needed. Package instant reads it to find who is stuck inside
// an open of a bait; Browser reads it to tell whether a browser was created
// suspended and never ran.

import (
	"errors"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SysThread is one thread as the kernel lists it.
type SysThread struct {
	PID, TID    uint32
	KernelTime  int64  // 100 ns units
	UserTime    int64  // 100 ns units: time spent running its own (user-mode) code
	CreateTime  int64  // FILETIME
	WaitTime    uint32 // tick count when its current wait began
	CtxSwitches uint32
	State       uint32 // ThreadState: 5 = waiting
	WaitReason  uint32 // KWAIT_REASON: 0 = Executive, 5 = Suspended
}

// SysProcess is one process as the kernel lists it, with its threads.
type SysProcess struct {
	PID, PPID  uint32
	CreateTime int64
	Name       string // the kernel's image name ("chrome.exe", "Registry")
	Threads    []SysThread
}

// Minimal: one of the kernel's own processes that run no program (Registry,
// Memory Compression, Secure System): started by the kernel (System, pid 4),
// with no program file. Their threads wait in the kernel all the time; none
// of them ever opens a file the way a program does.
func (p SysProcess) Minimal() bool {
	if p.PPID != 4 {
		return false
	}
	switch p.Name {
	case "Registry", "Memory Compression", "MemCompression", "Secure System":
		return true
	}
	return false
}

// Thread states and wait reasons (KTHREAD_STATE, KWAIT_REASON).
const (
	ThreadWaiting     = 5
	WaitExecutive     = 0
	WaitSuspended     = 5
	statusInfoLenMism = 0xC0000004
	systemProcessInfo = 5

	// x64 / arm64 layouts of SYSTEM_PROCESS_INFORMATION / SYSTEM_THREAD_INFORMATION.
	spiSize       = 0x100
	spiThreads    = 0x04
	spiCreateTime = 0x20
	spiImageLen   = 0x38 // ImageName: a UNICODE_STRING (length in bytes, then its buffer at 0x40)
	spiImageBuf   = 0x40
	spiPID        = 0x50
	spiPPID       = 0x58
	stiSize       = 0x50
	stiKernelTime = 0x00
	stiUserTime   = 0x08
	stiCreateTime = 0x10
	stiWaitTime   = 0x18
	stiTID        = 0x30
	stiCtxSwitch  = 0x40
	stiState      = 0x44
	stiWaitReason = 0x48
)

// SystemProcesses lists the processes keep accepts (nil: all), with their
// threads, in the order the kernel keeps them: a process's first thread
// first.
func SystemProcesses(keep func(pid uint32) bool) ([]SysProcess, error) {
	buf, err := systemProcessInfoBuf()
	if err != nil {
		return nil, err
	}
	defer infoBufs.Put(&buf)
	var out []SysProcess
	for off := 0; off+spiSize <= len(buf); {
		base := buf[off:]
		next := le32(base, 0)
		pid := uint32(le64(base, spiPID))
		if keep == nil || keep(pid) {
			p := SysProcess{PID: pid, PPID: uint32(le64(base, spiPPID)), CreateTime: int64(le64(base, spiCreateTime)), Name: imageName(buf, base)}
			n := int(le32(base, spiThreads))
			for i := 0; i < n && spiSize+(i+1)*stiSize <= len(base); i++ {
				t := base[spiSize+i*stiSize:]
				p.Threads = append(p.Threads, SysThread{PID: pid, TID: uint32(le64(t, stiTID)),
					KernelTime: int64(le64(t, stiKernelTime)), UserTime: int64(le64(t, stiUserTime)), CreateTime: int64(le64(t, stiCreateTime)),
					WaitTime: le32(t, stiWaitTime), CtxSwitches: le32(t, stiCtxSwitch), State: le32(t, stiState), WaitReason: le32(t, stiWaitReason)})
			}
			out = append(out, p)
		}
		if next == 0 {
			break
		}
		off += int(next)
	}
	return out, nil
}

// imageName reads a process's ImageName (a UNICODE_STRING whose text the
// kernel put in the same buffer), or "" when it points anywhere else.
func imageName(buf, base []byte) string {
	n := int(*(*uint16)(unsafe.Pointer(&base[spiImageLen])))
	ptr := uintptr(le64(base, spiImageBuf))
	start := uintptr(unsafe.Pointer(&buf[0]))
	if n == 0 || n%2 != 0 || ptr < start || ptr-start+uintptr(n) > uintptr(len(buf)) {
		return ""
	}
	off := int(ptr - start)
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = uint16(buf[off+2*i]) | uint16(buf[off+2*i+1])<<8
	}
	return windows.UTF16ToString(u)
}

// infoBufs keeps the buffers the kernel's lists are read into: a megabyte
// or more each, asked for several times per bait open (who's paused, who
// woke, what started it), and with many opens at once the garbage collector
// was busy making new ones.
var infoBufs = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}

// systemProcessInfoBuf is the kernel's list of processes and threads, as
// it hands it over, in a buffer from infoBufs (put it back when done).
func systemProcessInfoBuf() ([]byte, error) {
	buf := *infoBufs.Get().(*[]byte)
	for i := 0; ; i++ {
		var ret uint32
		r, _, _ := procNtQuerySystemInformation.Call(systemProcessInfo, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&ret)))
		if r == 0 {
			return buf, nil
		}
		if uint32(r) != statusInfoLenMism || i > 6 {
			infoBufs.Put(&buf)
			return nil, errors.New("NtQuerySystemInformation failed")
		}
		size := 2 * len(buf)
		if int(ret) > size {
			size = int(ret) + 64<<10
		}
		buf = make([]byte, size)
	}
}

// Snapshot lists all processes: each one's number, its parent's, its
// program's file name and when it started, from one call to the kernel.
// (It was a Toolhelp snapshot plus a handle opened to every process for its
// start time: a hundred and more system calls each time, ~130 ms apiece
// with ten stealers being decided at once (B7, test run 3), four of them per
// decision. Processes ABA can't open now have their start time too.)
func Snapshot() (map[uint32]Entry, error) {
	buf, err := systemProcessInfoBuf()
	if err != nil {
		return nil, err
	}
	defer infoBufs.Put(&buf)
	out := map[uint32]Entry{}
	base0 := uintptr(unsafe.Pointer(&buf[0]))
	for off := 0; off+spiSize <= len(buf); {
		base := buf[off:]
		next := le32(base, 0)
		e := Entry{PID: uint32(le64(base, spiPID)), PPID: uint32(le64(base, spiPPID)), CreateTime: int64(le64(base, spiCreateTime))}
		// (The name's characters are in buf too: the kernel copies them
		// there. Taken only from within buf.)
		if n, at := int(*(*uint16)(unsafe.Pointer(&base[spiImageLen]))), uintptr(le64(base, spiImageBuf)); n > 0 && at >= base0 {
			if from := int(at - base0); from+n <= len(buf) && n%2 == 0 {
				e.Exe = windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[from])), n/2))
			}
		}
		if e.PID == 0 {
			e.Exe = "[System Process]" // (what Toolhelp called it)
		}
		out[e.PID] = e
		if next == 0 {
			break
		}
		off += int(next)
	}
	if len(out) == 0 {
		return nil, errors.New("NtQuerySystemInformation listed no process")
	}
	dropClockedBackParents(out, nowFiletime())
	return out, nil
}

// dropClockedBackParents forgets the parent of each process that started
// before the clock was put back (it says it started after now) when that
// "parent" started after it was: it can't be the real one, whose number it
// has reused. Start times only say what's older while the clock never went
// back: the test clone's went back 8 hours after it had started, and csrss
// and winlogon (their smss long gone) passed for the children of a hidden
// Edge that got smss's old number, and were frozen with it. (A PC that
// also runs Linux, or whose clock is set right after it starts, does the
// same.)
func dropClockedBackParents(snap map[uint32]Entry, now int64) {
	for pid, e := range snap {
		if e.CreateTime <= now || e.PPID == pid {
			continue
		}
		if p, ok := snap[e.PPID]; ok && p.CreateTime != 0 && p.CreateTime <= now {
			e.PPID = 0
			snap[pid] = e
		}
	}
}

func nowFiletime() int64 {
	ft := windows.NsecToFiletime(time.Now().UnixNano())
	return int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
}

func le32(b []byte, off int) uint32 { return *(*uint32)(unsafe.Pointer(&b[off])) }
func le64(b []byte, off int) uint64 { return *(*uint64)(unsafe.Pointer(&b[off])) }

// FirstThread is the thread a process was created with: the oldest one (the
// kernel lists threads oldest first, which settles a tie).
func (p SysProcess) FirstThread() (SysThread, bool) {
	if len(p.Threads) == 0 {
		return SysThread{}, false
	}
	first := p.Threads[0]
	for _, t := range p.Threads[1:] {
		if t.CreateTime < first.CreateTime {
			first = t
		}
	}
	return first, true
}

// NeverRan reports whether t looks suspended without ever having run code of
// its own: it waits because it's suspended, and the kernel never counted any
// time running its program's code. (That count goes by clock ticks, so a
// thread that ran only a few milliseconds before being suspended can show
// none either: CreatedSuspended also looks at where the thread is.)
func (t SysThread) NeverRan() bool {
	return t.State == ThreadWaiting && t.WaitReason == WaitSuspended && t.UserTime == 0
}

// CreatedSuspended reports whether pid's first thread was created suspended
// and has never run: it's suspended (see NeverRan) and still sits where every
// thread starts, with the context Windows gave it when it was created. A
// process ABA (or anything else) suspended after it had run is somewhere in
// its own code by then.
func CreatedSuspended(pid uint32) (bool, error) {
	ps, err := SystemProcesses(func(p uint32) bool { return p == pid })
	if err != nil {
		return false, err
	}
	if len(ps) == 0 {
		return false, ErrGone
	}
	t, ok := ps[0].FirstThread()
	if !ok || !t.NeverRan() {
		return false, nil
	}
	if at, known := atThreadStart(t.TID); known {
		return at, nil
	}
	return true, nil
}
