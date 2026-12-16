package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A reader that had exited by the time ABA looked.
//
// A program that has a system tool read a bait for it usually keeps
// running, and keeps the tool's process open: on Windows, CreateProcess
// hands the caller a handle to what it started, and the process's books
// stay until that's closed. The tool (findstr, certutil) is done in
// milliseconds, so when ABA looks it has exited but is still there: its
// start can still be read, its program not the
// usual way. It used to look alive and unreadable ("can't see its
// executable"), so it was never judged as a reader that had exited, the
// freeze failed (0xc000010a: it was terminating) and the program that
// started it ran on, unnamed (test beta.19). The engine's CreateTime (the
// service's: procinfo.LiveCreateTime) now says it has exited, as Linux and
// macOS say of a zombie, so it's judged as a reader that had exited: the
// instant path says so ("it had exited"), and the guard's hand-over of a
// reader that quit (its start and program, read while it was paused in
// the open) and the event log's line join one alert. What started it comes
// from ABA's record of process starts alone (never the parent a program
// claims). Where the record has no line for it, its start and program are
// read off what's left of it while it's still there (procinfo.ExitedInfo,
// here), so the event log's line still finds the same process.

// exitedInfos is an Ops that can say what's left of a process that has
// exited but is still on the system's books (the service's:
// procinfo.ExitedInfo).
type exitedInfos interface {
	ExitedInfo(pid uint32) (procinfo.ExitedProcess, bool)
}

// goneNote is what was read off an exited reader while it was still
// there (under e.mu).
type goneNote struct {
	ct    int64
	image string
	at    time.Time
}

// goneKeep is how long that's kept: the event log's word of the read
// comes seconds after it.
const goneKeep = 2 * time.Minute

// goneOf is what's left of pid, an exited reader (started at ct, 0 not
// known): as noted before, or read now while it's still there.
func (e *Engine) goneOf(pid uint32, ct int64) (goneNote, bool) {
	now := time.Now()
	e.mu.Lock()
	n, ok := e.gone[pid]
	e.mu.Unlock()
	if ok && now.Sub(n.at) < goneKeep && (ct == 0 || n.ct == ct) {
		return n, true
	}
	x, can := e.Ops.(exitedInfos)
	if !can {
		return goneNote{}, false
	}
	info, ok := x.ExitedInfo(pid)
	if !ok || info.CreateTime == 0 || (ct != 0 && info.CreateTime != ct) {
		return goneNote{}, false
	}
	n = goneNote{ct: info.CreateTime, image: info.Image, at: now}
	e.mu.Lock()
	if e.gone == nil || len(e.gone) > 256 {
		e.gone = map[uint32]goneNote{}
	}
	e.gone[pid] = n
	e.mu.Unlock()
	return n, true
}
