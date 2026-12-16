package netrec

import (
	"sort"
	"time"
)

// Offspring is one process the record saw started, directly or further
// down, by the process Offspring was asked about.
type Offspring struct {
	PID  uint32
	PPID uint32 // the process that started it, as the record saw it
	// NamedPPID: the parent the start event itself named, where that isn't
	// PPID (the record took the event's creator instead: a parent given
	// to the system on purpose). 0 when it's PPID.
	NamedPPID uint32
	Image     string // its program's full path; the file name alone if the record wasn't told the path
	Start     time.Time
	Exit      time.Time // zero: still running, as far as the record knows (Running says for sure)
	// Running: the record would have heard it exit (it has run unbroken
	// since it saw it start), and it didn't.
	Running bool
	Depth   int // 1: started by the process asked about; 2: by one of those…
}

// OffspringLimits bound what Offspring lists: how many generations down,
// and how many processes.
type OffspringLimits struct {
	Depth int
	Max   int
}

// Offspring lists what the process pid that started at start started, and
// what those started, as the record saw them start: the ones that have
// exited since and the ones still running, whoever their parent is now. It
// is what finds the worker a stealer started and left behind (its parent
// exited, or it double-forked, or ran setsid or nohup): the running
// processes no longer say, the record still does.
//
// It never guesses, as Lineage doesn't: a process is listed only where the
// record is sure who started it (see parentOf), so a later process that got
// the PID of one that exited is never taken for its child. Parents come
// before their children. Nil where the record doesn't have the process.
func (r *Record) Offspring(pid uint32, start time.Time, lim OffspringLimits) []Offspring {
	if start.IsZero() || lim.Depth <= 0 || lim.Max <= 0 {
		return nil
	}
	// (Like Lineage: what started a moment ago may still be on its way.)
	r.mu.Lock()
	now := r.now()
	r.mu.Unlock()
	r.caughtUpThrough(now, lineageWait)
	r.mu.Lock()
	defer r.mu.Unlock()
	var root *proc
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			if root != nil {
				return nil
			} // overlapping PID identities are inconclusive
			root = p
		}
	}
	if root == nil {
		return nil
	}
	// Every process the record has, by the PID that started it.
	byParent := map[uint32][]*proc{}
	for _, list := range r.procs {
		for _, p := range list {
			if p.start.IsZero() {
				continue
			}
			// A reported creator may supersede the named parent. Index both,
			// then require the same attribution as the ancestry check below.
			if p.creator != 0 && p.creator != p.ppid && p.creator != p.pid {
				byParent[p.creator] = append(byParent[p.creator], p)
			}
			if p.ppid != 0 && p.ppid != p.pid {
				byParent[p.ppid] = append(byParent[p.ppid], p)
			}
		}
	}
	type step struct {
		p     *proc
		depth int
	}
	var out []Offspring
	seen := map[*proc]bool{root: true}
	queue := []step{{root, 0}}
	for len(queue) > 0 && len(out) < lim.Max {
		s := queue[0]
		queue = queue[1:]
		if s.depth >= lim.Depth {
			continue
		}
		kids := byParent[s.p.pid]
		sort.Slice(kids, func(i, j int) bool { return kids[i].start.Before(kids[j].start) })
		for _, c := range kids {
			if seen[c] || c.start.Before(s.p.start.Add(-sameStart)) {
				continue
			}
			if !s.p.exit.IsZero() && c.start.After(s.p.exit.Add(sameStart)) && !(c.parentSeq != 0 && c.parentSeq == s.p.seq) {
				// (started after it had exited: another process's PID. Not
				// where Windows' own numbers tie it to this one: a stop
				// report is evidence, and one another program wrote must
				// not cut what it started off from it.)
				continue
			}
			if r.creators && c.creator == 0 {
				continue
			}
			if maker, _, different := r.realStarter(c); different {
				if maker != s.p {
					continue
				} // includes an unknown or ambiguous creator
			} else if r.parentOf(c) != s.p {
				continue
			}
			seen[c] = true
			running := c.exit.IsZero() && r.heardThrough(c, now)
			img := c.path
			if img == "" {
				img = c.image
			}
			o := Offspring{PID: c.pid, PPID: s.p.pid, Image: img, Start: c.start, Exit: c.exit, Running: running, Depth: s.depth + 1}
			if c.ppid != 0 && c.ppid != s.p.pid {
				o.NamedPPID = c.ppid
			}
			out = append(out, o)
			if len(out) >= lim.Max {
				break
			}
			queue = append(queue, step{c, s.depth + 1})
		}
	}
	return out
}

// NewWithClock is New with the record's own clock: the times it is given
// (Started, Exited, Began) are on that clock, not necessarily the time of
// day (Linux's start record keeps time since the machine started, which
// no clock change moves).
func NewWithClock(now func() time.Time) *Record {
	r := New()
	r.now = now
	return r
}
