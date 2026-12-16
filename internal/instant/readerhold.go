package instant

// Holding the reader across the decision (Windows' guard, instant_windows.go
// and readerhold_windows.go; the choices kept apart, with no Windows calls,
// so their tests run anywhere).
//
// The guard names an opener by letting it go and seeing who wakes. Until
// 2026-12-10 the opener then ran while ABA decided about it: findstr.exe,
// started by an unsigned program from Downloads, read a one-line bait and
// exited in the ~30 ms before the decision, so it couldn't be frozen, the
// program that started it ran on, and certutil.exe's read ended as a nameless
// warning (test, beta.19). Now, before letting go, the guard suspends each
// thread paused in the open (the candidates). Inside an open, a thread is in
// the file system's no-interrupt section, so the suspension lands only as
// its open finishes, before it runs anything of its own: when the guard
// lets go, the opener still leaves its wait (it is still named by who
// woke), and then stops. Every other candidate is let go again at once; the
// opener stays stopped until the decision about it is made (OnOpen returns),
// at most until the hold cap. A thread the suspension reaches inside its
// wait (it wasn't in such a section) leaves the wait then and there: it's
// let go again at once and looked at as before.
//
// Only the opener's paused thread is stopped, not its whole program: a
// harmless reader's other threads (its window) go on.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// heldSplit is, of the candidates, those still in the very same wait now
// that their threads are suspended (kept: the suspension comes as the open
// ends), and those of held (suspended) that left it then (moved: it reached
// them in their wait).
func heldSplit(cands []Thread, held map[[2]uint32]bool, now []Thread) (kept, moved []Thread) {
	kept = stillStuck(cands, now)
	in := map[[2]uint32]bool{}
	for _, t := range kept {
		in[[2]uint32{t.PID, t.TID}] = true
	}
	for _, t := range cands {
		k := [2]uint32{t.PID, t.TID}
		if held[k] && !in[k] {
			moved = append(moved, t)
		}
	}
	return kept, moved
}

// keepHeld: once the guard let go and saw who woke, the held threads that
// stay suspended (keep: those of the one program that woke, never ABA's) and
// those let go again (resume: all the others; all of them when nobody, or
// more than one program, woke).
func keepHeld(held []Thread, woke []uint32, self uint32) (keep, resume []Thread) {
	opener := uint32(0)
	if len(woke) == 1 && woke[0] != self {
		opener = woke[0]
	}
	for _, t := range held {
		if opener != 0 && t.PID == opener {
			keep = append(keep, t)
		} else {
			resume = append(resume, t)
		}
	}
	return keep, resume
}

// Identity is who a paused opener was, read while it was paused (its
// program can't have exited then): for a reader that exits right after.
type Identity struct {
	PID     uint32
	Created int64 // its start time (Windows FILETIME)
	Image   string
	At      time.Time // when it was read
}

const (
	// seenFor: how long an identity read from a paused opener is kept.
	seenFor = 2 * time.Minute
	// seenMax bounds how many are kept.
	seenMax = 512
)

var (
	seenMu  sync.Mutex
	seen    = map[uint32]Identity{}
	seenNow = time.Now // (tests)
)

// remember keeps id (see SeenImage).
func remember(id Identity) {
	if id.PID == 0 || id.Image == "" {
		return
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	now := seenNow()
	id.At = now
	if len(seen) >= seenMax {
		for p, o := range seen {
			if now.Sub(o.At) >= seenFor {
				delete(seen, p)
			}
		}
		if len(seen) >= seenMax {
			return
		}
	}
	seen[id.PID] = id
}

// SeenImage is the program file of pid as read while it was paused in a
// bait's open in the last two minutes, if it was (created: its start time,
// 0 for any; a number used again by a later program doesn't match).
func SeenImage(pid uint32, created int64) (string, bool) {
	seenMu.Lock()
	defer seenMu.Unlock()
	id, ok := seen[pid]
	if !ok || seenNow().Sub(id.At) >= seenFor || (created != 0 && id.Created != 0 && id.Created != created) {
		return "", false
	}
	return id.Image, true
}

// stillStuck is those of stuck that are still in the very same wait in now.
func stillStuck(stuck, now []Thread) []Thread {
	still := map[[2]uint32]Thread{}
	for _, t := range now {
		still[[2]uint32{t.PID, t.TID}] = t
	}
	var out []Thread
	for _, t := range stuck {
		if n, ok := still[[2]uint32{t.PID, t.TID}]; ok && n.WaitTime == t.WaitTime && n.CtxSwitches == t.CtxSwitches {
			out = append(out, t)
		}
	}
	return out
}

func hasPID(pids []uint32, pid uint32) bool {
	for _, p := range pids {
		if p == pid {
			return true
		}
	}
	return false
}

// heldLine is one held thread on record: its process, its number, its start.
type heldLine struct {
	PID, TID uint32
	Start    int64
}

// The record's first and last lines: a record without both, or whose count
// doesn't match its lines, isn't whole.
const (
	heldHead = "aba held threads v1"
	heldEnd  = "end"
)

// formatHeld is the record of ls.
func formatHeld(ls []heldLine) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d\n", heldHead, len(ls))
	for _, l := range ls {
		fmt.Fprintf(&b, "%d %d %d\n", l.PID, l.TID, l.Start)
	}
	b.WriteString(heldEnd + "\n")
	return b.String()
}

// errHeldDamaged: a record of held threads that isn't whole.
var errHeldDamaged = errors.New("the record of held threads isn't whole (cut short or damaged): nothing let go from it")

// parseHeld reads a record (formatHeld): all of it, or nothing.
func parseHeld(s string) ([]heldLine, error) {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) < 2 || lines[len(lines)-1] != heldEnd || !strings.HasPrefix(lines[0], heldHead+" ") {
		return nil, errHeldDamaged
	}
	n, err := strconv.Atoi(strings.TrimPrefix(lines[0], heldHead+" "))
	body := lines[1 : len(lines)-1]
	if err != nil || n != len(body) {
		return nil, errHeldDamaged
	}
	var out []heldLine
	for _, l := range body {
		f := strings.Fields(l)
		if len(f) != 3 {
			return nil, errHeldDamaged
		}
		pid, e1 := strconv.ParseUint(f[0], 10, 32)
		tid, e2 := strconv.ParseUint(f[1], 10, 32)
		start, e3 := strconv.ParseInt(f[2], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil || pid == 0 || tid == 0 || start <= 0 {
			return nil, errHeldDamaged
		}
		out = append(out, heldLine{PID: uint32(pid), TID: uint32(tid), Start: start})
	}
	return out, nil
}
