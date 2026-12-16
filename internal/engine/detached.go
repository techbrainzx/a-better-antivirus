package engine

// What a caught program started that ran on without it.
//
// A catch freezes the program and what it started: its tree, as the
// running processes say. But a stealer can leave a worker behind that is no
// longer in that tree: its parent exited, it double-forked, ran setsid or
// nohup, or Windows' `start`. That worker keeps running (and for bash or
// python, keeps its internet: only the caught processes are cut, see
// sharedcut.go). ABA's own record of process starts (netrec: ETW on
// Windows, the kernel's process connector on Linux, eslogger on macOS)
// still knows who started it: what it says is frozen with the catch here.
//
// Where the line is (see docs/freeze-detached.md):
//   - Only what the record is sure of: the process that started it is
//     known by PID AND start time, so a later process that got a PID used
//     before is never taken for it (netrec.Record.Offspring); a running
//     one's live start must match the record's (Ops.Offspring).
//   - Only what started at most detachedWindow before the catch, at most
//     DetachedDepth generations down, at most detachedFreezeMax processes.
//   - On Windows, where the record comes from an event stream another
//     program could add to, only what the kernel's own process starts say
//     the caught program made is frozen; what only the record says is
//     named as not confirmed (detached_live.go).
//   - Followed only through processes that exited or are frozen: never
//     through one left running (what your browser or editor starts is
//     theirs, not the stealer's).
//   - Frozen: what would be critical reading a bait itself (an unsigned
//     program, one in your folders that nothing vouches for), and the
//     shells, script runtimes and system tools (bash, python, node,
//     powershell, osascript, curl, rundll32…): they run whoever's code
//     they're told to, here the caught program's.
//   - Left running and named on the catch: signed programs installed on
//     this computer (a browser a script opened, a text editor), a trusted
//     coding agent, anything your own rules let read.
//   - Never touched: ABA itself, the system's critical processes, other
//     people's or administrators' processes, the terminal a typed command
//     came from, and anything already frozen for another catch.
//   - A command typed at a terminal (or a coding agent's) has only its own
//     processes followed, never the terminal's or the agent's.

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Offspring is one process ABA's record of process starts says the process
// asked about started, directly or further down (see Ops.Offspring).
type Offspring struct {
	PID  uint32
	PPID uint32 // what started it, as the record saw it
	// NamedPPID: the parent its start event named, where the record took
	// the event's creator as PPID instead (netrec.Offspring.NamedPPID).
	NamedPPID uint32
	Image     string // as the record has it (may be the file name only)
	// Started is when it started, as the time of day (the catch's clock: what
	// started within detachedWindow before it). Ops converts the record's own.
	Started time.Time
	// Exited: it has exited, or isn't the process the record saw any more.
	// What it started is still followed; nothing is done to its PID.
	Exited bool
	// CreateTime is its live creation time (Ops.CreateTime's units) where
	// it runs and is the one the record saw; 0 otherwise.
	CreateTime int64
	Depth      int
}

const (
	// DetachedDepth and DetachedMax bound what the record lists per
	// process asked about (generations, processes). DetachedMax is well
	// above detachedFreezeMax: each worker usually comes with the process
	// that started it and exited (a double fork), and a list cut short
	// would leave workers out without a word (a full list says so: More).
	DetachedDepth = 6
	DetachedMax   = 256
	// detachedFreezeMax is how many such processes one catch freezes at
	// most (each with what it started, as running now).
	detachedFreezeMax = 32
	// detachedWindow: only what started at most this long before the catch.
	detachedWindow = time.Hour
)

// detachedRoot is a process whose offspring are looked for: the reader, or
// one frozen with it.
type detachedRoot struct {
	pid uint32
	ct  int64
}

// detachedAct is what is done with one running process found.
type detachedAct int

const (
	detachedNever  detachedAct = iota // not touched, not named
	detachedFreeze                    // frozen with the catch
	detachedLeave                     // left running, named on the catch
)

// detachedRoots are the processes whose offspring a critical catch freezes:
// the reader (by its creation time, even when it has exited), and what was
// frozen with it, but never the interactive shell or coding agent a typed
// command came from (Verdict.Session), nor a helper the system ran for it.
// A typed command, or a coding agent's, has only its own followed.
func (e *Engine) detachedRoots(v classify.Verdict, reader uint32, readerCT int64, frozen, helpers []uint32, skip func(pid uint32) bool) []detachedRoot {
	sess := v.Session.PID
	var out []detachedRoot
	if reader != 0 && readerCT != 0 && reader != sess {
		out = append(out, detachedRoot{reader, readerCT})
	}
	if v.Typed || v.Agent != "" {
		return out
	}
	for _, p := range frozen {
		if p == reader || p == sess || hasPID(helpers, p) || (skip != nil && skip(p)) {
			continue
		}
		if ct := e.Ops.CreateTime(p); ct != 0 {
			out = append(out, detachedRoot{p, ct})
		}
	}
	return out
}

// detachedResult is what freezeDetached did.
type detachedResult struct {
	frozen []uint32 // every process frozen (the found ones and what they started)
	names  []string // the found ones, for the action's words: "python3 (pid 202)"
	info   *alerts.Detached
	// pending takes what was frozen off the pending record (see
	// pendingHold): the caller runs it once the alert has them on record
	// as frozen.
	pending []func()
}

// freezeDetached freezes the running processes the record says roots
// started, that aren't frozen already (frozen: this catch's), as judge
// says, and lists those it leaves running. now is the catch.
func (e *Engine) freezeDetached(roots []detachedRoot, frozen []uint32, now time.Time, judge func(o Offspring, image string) detachedAct) detachedResult {
	var res detachedResult
	info := &alerts.Detached{}
	type key struct {
		pid uint32
		at  time.Time
	}
	done := map[uint32]bool{}
	isFrozen := func(p uint32) bool { return hasPID(frozen, p) || hasPID(res.frozen, p) }
	for _, r := range roots {
		list := e.Ops.Offspring(r.pid, r.ct)
		var hints []Offspring
		if k, ok := e.Ops.(KernelStarts); ok {
			// Windows: the record's reports only say where to look; what
			// the kernel says it made is what's acted on (detached_live.go).
			var checked bool
			hints = list
			if list, checked = k.KernelOffspring(r.pid, r.ct); !checked {
				info.Unchecked = true
			}
		}
		if len(list) >= DetachedMax {
			// Cut short: there may be more it started than the record listed.
			// Said on the catch (at least one more), never left out quietly.
			info.More++
			e.Ops.Logf("pid %d started at least %d processes: only the first %d were looked at", r.pid, len(list), DetachedMax)
		}
		// What may be followed further down: the root, and each process found
		// that exited or is frozen. Keyed by PID: the record lists parents
		// before their children, and a PID used again by a later process in
		// the same list is only followed if that one is followed itself.
		through := map[uint32]bool{r.pid: true}
		for _, o := range list {
			if !through[o.PPID] {
				through[o.PID] = false
				continue
			}
			if o.Exited || o.CreateTime == 0 {
				through[o.PID] = true // gone: what it started may still run
				continue
			}
			if isFrozen(o.PID) && e.Ops.CreateTime(o.PID) == o.CreateTime {
				through[o.PID] = true // in the tree frozen already
				continue
			}
			through[o.PID] = false
			if done[o.PID] || now.Sub(o.Started) > detachedWindow || o.Started.After(now.Add(time.Minute)) {
				continue
			}
			done[o.PID] = true
			img, err := e.Ops.ImagePath(o.PID)
			if err != nil || img == "" || e.Ops.CreateTime(o.PID) != o.CreateTime {
				continue // gone meanwhile, or someone else's by now
			}
			switch judge(o, img) {
			case detachedLeave:
				if len(info.Left) < detachedFreezeMax {
					info.Left = append(info.Left, alerts.DetachedProc{PID: o.PID, Image: img, Start: o.Started})
				}
				continue
			case detachedNever:
				continue
			}
			if len(info.Frozen) >= detachedFreezeMax {
				// Over the limit: left running, and counted, so the catch says
				// how many more are still running (never left out quietly).
				info.More++
				e.Ops.Logf("%s (pid %d): started by the caught program, but %d of those are frozen already: left running", filepath.Base(img), o.PID, detachedFreezeMax)
				continue
			}
			// On record as pending before it's frozen: a service that stops
			// before the alert is saved lets it go when it starts again
			// (resumePending), never leaving it frozen with nobody to know.
			res.pending = append(res.pending, e.pendingHold([]uint32{o.PID}, img))
			more := e.Ops.SuspendMore(o.PID, append(append([]uint32(nil), frozen...), res.frozen...))
			if len(more) > 0 && e.Ops.CreateTime(o.PID) != o.CreateTime {
				// It ended between the look and the freeze and its PID went
				// to another program: let that one go at once.
				e.Ops.Resume(more)
				more = nil
			}
			if kids := withoutPID(more, o.PID); len(kids) > 0 {
				// What it started, frozen with it: on record as pending too.
				res.pending = append(res.pending, e.pendingHold(kids, img))
			}
			if len(more) == 0 {
				continue
			}
			through[o.PID] = true
			res.frozen = append(res.frozen, more...)
			res.names = append(res.names, fmt.Sprintf("%s (pid %d)", filepath.Base(img), o.PID))
			info.Frozen = append(info.Frozen, alerts.DetachedProc{PID: o.PID, Image: img, Start: o.Started})
			e.Ops.Logf("%s (pid %d), started at %s by pid %d (%d generations below what was caught), had left its tree: frozen with it",
				filepath.Base(img), o.PID, o.Started.Format("15:04:05"), o.PPID, o.Depth)
		}
		e.nameUnconfirmed(info, hints, list, r, now, judge, isFrozen, done)
	}
	if len(info.Frozen) > 0 || len(info.Left) > 0 || len(info.Unconfirmed) > 0 || info.More > 0 {
		if len(info.Unconfirmed) == 0 {
			info.Unchecked = false // (nothing it says it couldn't check)
		}
		res.info = info
	}
	return res
}

// nameUnconfirmed names on the catch (info.Unconfirmed) the running
// processes only the record's start reports (hints) say root started, that
// the kernel's own starts (confirmed) don't: nothing is done to them.
func (e *Engine) nameUnconfirmed(info *alerts.Detached, hints, confirmed []Offspring, r detachedRoot, now time.Time, judge func(o Offspring, image string) detachedAct, isFrozen func(uint32) bool, done map[uint32]bool) {
	if len(hints) == 0 {
		return
	}
	sure := map[uint32]int64{}
	for _, c := range confirmed {
		if c.CreateTime != 0 {
			sure[c.PID] = c.CreateTime
		}
	}
	for _, o := range hints {
		if o.Exited || o.CreateTime == 0 || done[o.PID] || sure[o.PID] == o.CreateTime || isFrozen(o.PID) {
			continue
		}
		if o.CreateTime < r.ct || now.Sub(o.Started) > detachedWindow || o.Started.After(now.Add(time.Minute)) {
			continue // (older than the caught program: not its own)
		}
		img, err := e.Ops.ImagePath(o.PID)
		if err != nil || img == "" || e.Ops.CreateTime(o.PID) != o.CreateTime {
			continue
		}
		if judge(o, img) == detachedNever {
			continue
		}
		done[o.PID] = true
		if len(info.Unconfirmed) >= detachedFreezeMax {
			continue
		}
		info.Unconfirmed = append(info.Unconfirmed, alerts.DetachedProc{PID: o.PID, Image: img, Start: o.Started})
		e.Ops.Logf("%s (pid %d): the record of process starts says the caught program started it, but the system's own process events don't confirm it: named on the catch, left alone", filepath.Base(img), o.PID)
	}
}

// detachedJudge is the line for one running process a critical catch's
// program started that left its tree (see the top of this file).
func (e *Engine) detachedJudge(cls *classify.Classifier, v classify.Verdict) func(o Offspring, image string) detachedAct {
	return func(o Offspring, image string) detachedAct {
		if !e.touchable(o.PID, image) || e.ownPID(o.PID) || o.PID == v.Session.PID {
			return detachedNever
		}
		if !e.Ops.UserSession(o.PID) {
			return detachedNever // a service's, or another session's
		}
		if e.Ops.Elevated(o.PID) && !e.trickedImage(cls, o.PID, image) {
			return detachedNever // an administrator's (a way around the prompt is caught by its own rule)
		}
		if e.isFrozen(o.PID, o.CreateTime) {
			return detachedNever // frozen for another catch: a second freeze would outlast one let-go
		}
		sig := e.verifyRunning(o.PID, image)
		fv := cls.Final(image, o.PID, classify.Bait{}, sig)
		if fv.Ignored || fv.NoStop || fv.KeepRunning {
			return detachedLeave // your rule, a trusted coding agent, the browser you're using
		}
		if fv.Tier == config.TierCritical {
			return detachedFreeze
		}
		if classify.ScriptHost(image) {
			return detachedFreeze // a shell, runtime or tool, running what the caught program told it to
		}
		if !sig.Valid && !sig.NotItsDoing() && cls.UserWritable(image) {
			return detachedFreeze
		}
		if sig.Unchecked == provenance.UncheckedSlow && cls.UserWritable(image) {
			return detachedFreeze // couldn't be checked in time, and anyone could have put it there
		}
		return detachedLeave
	}
}

func withoutPID(pids []uint32, pid uint32) []uint32 {
	var out []uint32
	for _, p := range pids {
		if p != pid {
			out = append(out, p)
		}
	}
	return out
}
