package netrec

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// ExecSeen records what the process pid, running at at, was as it started
// running its program (Linux: read the moment its exec is reported, right
// after Execed): its program file, the folder it was started in and, for
// the few programs whose command line says what they run, that command
// line (see procinfo.Exec). What it shows of itself later is only
// evidence: see ExecOf.
func (r *Record) ExecSeen(pid uint32, at time.Time, e procinfo.Exec) {
	if e.Image == "" {
		return
	}
	n := 0
	for i, a := range e.Args {
		if n += len(a) + 1; n > maxCmdline {
			e.Args = e.Args[:i] // (as Execed: a command line can be megabytes)
			e.HasArgs = false
			break
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.find(pid, at, time.Time{}); p != nil {
		p.started = &e
	}
}

// ExecOf is what the record saw of the process pid that started at start
// as it started running its program (see ExecSeen); ok false where it saw
// nothing (it was running before the record began, its report was
// dropped, it ended before it could be looked at).
func (r *Record) ExecOf(pid uint32, start time.Time) (e procinfo.Exec, ok bool) {
	if r == nil || start.IsZero() {
		return e, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) && p.started != nil {
			return *p.started, true
		}
	}
	return e, false
}

// LateLook is how long after the kernel reported a start ABA may first look
// at the process and still take what it sees as what it started as. Later
// than that, the record keeps no Exec for it (as if never seen: the careful
// side, see ExecOf). Measured on 2026-12-14 (re-check 3): ABA reads a
// report in about 11 µs, so when it keeps up a look comes within tens of
// microseconds; a Python program needs 3.4 ms at the least (5 ms usually)
// to rewrite its command line and change folder, so 1 ms leaves it no room,
// with a margin of three. A native program can re-point its file in 0.2 ms;
// a limit under that would sit inside the ordinary wake-up delay of a busy
// desktop and leave honest starts without a record, so for the program file
// the record is one of two signs (with ExeChanged's look at what the
// process has loaded), not the only one.
const LateLook = time.Millisecond

// execHandler takes the exec reports of WatchStartsSeen in order.
type execHandler struct {
	r          *Record
	look       func(pid uint32) (image, cmdline string)
	seen       func(pid uint32) procinfo.Exec
	name       func(pid uint32) string // its short name once it has ended
	atName     func(pid uint32)        // a late look: note only whether it's at its name (procinfo.NoteAtName)
	now        func() time.Time        // the record's clock, as the reports' times
	logf       func(string, ...any)
	lateLogged bool
	late       int
}

// exec: process pid started running a program at at (the kernel's time).
func (h *execHandler) exec(pid uint32, at time.Time) {
	if h.look == nil {
		return
	}
	var e procinfo.Exec
	onTime := true
	if h.seen != nil {
		if lag := h.now().Sub(at); lag > LateLook {
			// Behind the kernel's reports (a burst of starts): what it shows
			// now may already be changed. No record of it, and said once.
			onTime = false
			if h.atName != nil {
				h.atName(pid) // (for the deleted-name rule only)
			}
			if h.late++; !h.lateLogged && h.logf != nil {
				h.lateLogged = true
				h.logf("start record: reading process starts %v after the kernel reported them (a burst of starts); those read later than %v are kept without what they started as, so ABA is careful with them", lag.Round(time.Microsecond), LateLook)
			}
		} else {
			e = h.seen(pid) // (first: the sooner, the less it can have changed)
		}
	}
	if img, cl := h.look(pid); img != "" {
		h.r.Execed(pid, at, img, cl)
		if onTime {
			h.r.ExecSeen(pid, at, e)
		}
	} else {
		// It had ended already: never taken to run what it ran before (see
		// ExecUnseen; WatchExecFiles names it).
		name := ""
		if h.name != nil {
			name = h.name(pid)
		}
		h.r.ExecUnseen(pid, at, name)
	}
}
