package netrec

import (
	"strings"
	"time"
)

// What started when macOS dropped events.
//
// macOS's fork reports name the new process by its parent's program (a
// shell's child is the shell until it runs what was typed); its exec report
// then names what it runs (Ran). When macOS drops events (eslogger's
// numbering skips), an exec may be among them: the process would stay named
// as its parent's program. A process heard only as it was forked around then
// is marked unseen instead (as Linux's ExecUnseen does), never named as what
// it was forked from.

// Forked is Started for a process heard as it was forked, with its parent's
// program image (macOS's fork reports): it runs that program until an exec
// report says otherwise (Ran, Started with another program).
func (r *Record) Forked(pid, ppid uint32, start time.Time, image string) {
	r.Started(pid, ppid, start, image)
	if image == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) && p.image == baseName(image) {
			p.forked = true
		}
	}
}

// ForksUnseenSince marks every process heard only as it was forked (Forked:
// no exec heard for it since) that started at since or later as unseen: it
// may have run a program whose report macOS dropped. It reports how many.
func (r *Record) ForksUnseenSince(since time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ps := range r.procs {
		for _, p := range ps {
			if !p.forked || p.unseen || p.start.Before(since) {
				continue
			}
			p.image, p.path, p.forked, p.cmdline = "", "", false, ""
			p.unseen, p.comm, p.prev = true, "", ""
			p.heard, p.script, p.mixed = 0, false, false // (as ExecUnseen: linux-night e80326cb)
			n++
		}
	}
	return n
}

// RecheckLiving looks again at every process the record has as running (no
// exit heard), through look: the program it runs now (its full path) and
// when it started; ok false when it couldn't be looked at (it has ended).
// One whose start is the record's and whose program isn't what the record
// has is corrected, named by what it runs now (its command line, kept for
// another program it ran before, dropped): macOS may have dropped a second exec of a
// process that was already named (ForksUnseenSince only sees forks), and a
// fork marked unseen that still runs is named again. It reports how many it
// looked at and how many it corrected. look is called without the record's
// lock held; an exec heard meanwhile wins. examples are up to 3 of the
// corrections, "was → now" (for the log).
func (r *Record) RecheckLiving(look func(pid uint32) (path string, start time.Time, ok bool)) (checked, fixed int, examples []string) {
	type had struct {
		pid         uint32
		start       time.Time
		image, path string
		unseen      bool
	}
	var list []had
	r.mu.Lock()
	for pid, ps := range r.procs {
		for _, p := range ps {
			if p.exit.IsZero() && !p.start.IsZero() {
				list = append(list, had{pid, p.start, p.image, p.path, p.unseen})
			}
		}
	}
	r.mu.Unlock()
	for _, h := range list {
		now, start, ok := look(h.pid)
		if !ok || now == "" || !near(start, h.start) {
			continue // (ended, or the number is another process's now: its exit will come)
		}
		checked++
		if !h.unseen && (h.path == now || h.path == "" && h.image == baseName(now)) {
			continue
		}
		if !h.unseen && h.path == "" && shortNameOf(h.image, now) {
			// (Known only by the short name it gave itself, cut at 16
			// characters, as in the look at what ran when the record
			// began: the same program, its path filled in.)
			r.mu.Lock()
			for _, p := range r.procs[h.pid] {
				if p.exit.IsZero() && p.start.Equal(h.start) && p.image == h.image && p.path == "" && !p.unseen {
					p.image, p.path = baseName(now), now
				}
			}
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		for _, p := range r.procs[h.pid] {
			if p.exit.IsZero() && p.start.Equal(h.start) && p.image == h.image && p.path == h.path && p.unseen == h.unseen {
				if p.image != baseName(now) {
					p.cmdline = "" // (another program: the command line was the one before's)
				}
				if len(examples) < 3 {
					was := h.path
					if was == "" {
						was = h.image
					}
					if h.unseen {
						was = "(unseen)"
					}
					examples = append(examples, was+" → "+now)
				}
				p.image, p.path = baseName(now), now
				p.forked, p.unseen, p.comm, p.prev = false, false, "", ""
				fixed++
			}
		}
		r.mu.Unlock()
	}
	return checked, fixed, examples
}

// shortNameOf reports whether name is the short name a process running the
// file path gives itself, cut at 16 characters (MAXCOMLEN) by the system.
func shortNameOf(name, path string) bool {
	return len(name) >= 15 && strings.HasPrefix(baseName(path), name)
}
