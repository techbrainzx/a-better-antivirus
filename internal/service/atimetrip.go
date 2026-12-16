package service

import (
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"time"
)

// atimeTrip: the baits' own file times as a second, cheap tripwire for when
// the event source dropped events (security review 2026-12-14, U02; round
// 2 after the re-check).
//
// What ABA keeps is its own record, in the service's memory (nothing on the
// bait): each bait's last-read and last-status-change times (atime, ctime)
// as of the last look. A bait whose last-read time moved since, or whose
// status changed (its times put back by hand, a second name made for it:
// both change ctime, which no program can set), with no open of it seen
// since and no work of ABA's own on it, was read or tampered with unseen.
// Noticed late, not never.
//
// The baits look like any used file. Nothing is stamped on them at each
// look; only a bait that was read (by anyone) since its last write, and so
// would no longer record the next read (macOS and Linux record a read only
// when the last one is older than the last write, or a day old), is made
// sensitive again (round 4): a few seconds to two minutes after the read,
// and every such bait at once when the watch goes partly blind, by a
// write-touch: last written (and so changed) now, last read a little
// before, which is what an app's file looks like after the app read it
// and saved it. Each bait on its own: nothing lines up across baits.
//
// (APFS writes a read's last-read time as late as the next look at the
// file, and the time it writes is that look's: so a read and a seen open
// are told apart by order, not by the time; during a blind spell the baits
// are looked at every second.)
type atimeTrip struct {
	mu    sync.Mutex
	files []string
	base  map[string]baseTimes
	seen  map[string]time.Time // bait file -> its last open the watch saw
	// openers: bait file -> the processes the watch saw open it (the last
	// few). Kept when a re-arm forgets seen: a program frozen while it held
	// a bait open reads on through that open once it's let go, with no new
	// open to see (released).
	openers map[string][]uint32
	own     int // ABA's own work on the baits under way
	// ownDone: the baits ABA changed during its own work (ownChange while
	// own > 0), taken as they are at its end (ownLook).
	ownDone   map[string]bool
	noAtime   []string // baits on a disk that records no reads
	stat      func(string) (fileStamp, error)
	set       func(path string, atime, mtime time.Time) error
	now       func() time.Time
	rnd       func(n int64) int64
	report    func([]atimeHit) // hits found at an own look's start, or a re-arm
	noRecords func(path string) bool
	// processedTo (nil: the watch has no lag, Linux's) is how far the
	// watch has got with the system's events (macOS: eslogger's).
	processedTo func() time.Time
	pending     map[string]pendingHit
	strict      bool // the watch is partly blind: see duePending
	// touched (optional): ABA wrote f's times itself (a re-arm): its
	// record of the bait's last write follows, or the health check would
	// take it for a changed bait.
	touched func(f string, written time.Time)
	// toTell are the write-touches made under mu, told (touched) only once
	// mu is let go: touched takes the state's lock, and ABA's own changes
	// to the baits take mu while holding that lock (hide and show,
	// planting: ownChange). Told under mu, the two wait for each other for
	// good, and the watch stops (round 5).
	toTell []touchNote
	// wrote: when ABA last wrote each bait's times itself (a re-arm).
	wrote map[string]time.Time
	// quiet: when each bait was last read by a program ABA ignores
	// (QuietRead): it's made sensitive again only much later (round 5).
	quiet map[string]time.Time
	// later (optional) asks for one more check after d: a read waiting for
	// the watch is judged then at the latest, not at the next health check.
	later func(d time.Duration)
}

// ownWriteQuiet: a bait ABA wrote less than this ago isn't blamed on a
// flood when a read of it turns up (FloodReadFound): Spotlight, iCloud or a
// backup reads a file that was just written.
const ownWriteQuiet = 10 * time.Minute

// wroteLately reports whether ABA wrote bait f's times itself within d.
func (t *atimeTrip) wroteLately(f string, d time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	w, ok := t.wrote[f]
	return ok && t.now().Sub(w) < d
}

// touchNote is a write-touch to tell (atimeTrip.toTell).
type touchNote struct {
	f       string
	written time.Time
}

// takeTell takes the write-touches to tell, with mu held; tellTouched tells
// them, with mu let go.
func (t *atimeTrip) takeTell() (notes []touchNote, tell func(string, time.Time)) {
	notes, t.toTell = t.toTell, nil
	return notes, t.touched
}

func tellTouched(notes []touchNote, tell func(string, time.Time)) {
	if tell == nil {
		return
	}
	for _, n := range notes {
		tell(n.f, n.written)
	}
}

// setStrict: the watch is partly blind (or whole again).
func (t *atimeTrip) setStrict(on bool) {
	t.mu.Lock()
	t.strict = on
	t.mu.Unlock()
}

// fileStamp is what a non-administrator can see of a file's times.
type fileStamp struct {
	atime, mtime, ctime, birth time.Time
	links                      uint64 // its names (0: not known)
}

// baseTimes is a bait's times as of ABA's last look.
type baseTimes struct {
	atime, mtime, ctime time.Time
	at                  time.Time // when ABA looked
	rearmAt             time.Time // made sensitive again then (zero: it is)
}

// atimeHit is a bait read (or tampered with) that the watch didn't see,
// between After and By.
type atimeHit struct {
	Path      string
	After, By time.Time
	Changed   bool // its times or names were changed, not (only) read
	// Seen: the watch saw an open of it too, while it was partly blind: that
	// open may be the read, or cover for one before it (strict).
	Seen bool
}

const (
	atimeSlack = 2 * time.Second
	// rearm a read bait between rearmMin and rearmMax later (round 4: a
	// long wait let a harmless seen open put every bait to sleep before a
	// flood), with a last-read time between readBackMin and readBackMax
	// before the write-touch.
	rearmMin    = 5 * time.Second
	rearmMax    = 2 * time.Minute
	readBackMin = 2 * time.Second
	readBackMax = 5 * time.Minute
	// After a read by a program ABA ignores (Spotlight, Quick Look,
	// iCloud, a backup), a bait is left as it is until the next blind
	// spell starts, or for quietRearmMin to quietRearmMax (round 5): a
	// re-arm right after it would tell anyone who can have such a reader
	// open a file which files are baits, and would have the indexer or the
	// sync tool read the rewritten file again and again.
	quietRearmMin = 6 * time.Hour
	quietRearmMax = 48 * time.Hour
	// quietFor: how long such a read decides the next re-arm.
	quietFor = 10 * time.Minute
)

func (t *atimeTrip) init() {
	if t.base == nil {
		t.base, t.seen = map[string]baseTimes{}, map[string]time.Time{}
	}
	if t.stat == nil {
		t.stat = fileStamps
	}
	if t.set == nil {
		t.set = os.Chtimes
	}
	if t.now == nil {
		t.now = time.Now
	}
	if t.rnd == nil {
		t.rnd = func(n int64) int64 { return rand.Int64N(n) }
	}
	if t.noRecords == nil {
		t.noRecords = recordsNoReads
	}
}

// arm keeps files as the baits: what was found on the old ones is reported
// first, then each is looked at as it is now.
func (t *atimeTrip) arm(files []string) {
	t.mu.Lock()
	t.init()
	hits := t.checkLocked()
	t.files = append(t.files[:0:0], files...)
	old := t.base
	t.base = map[string]baseTimes{}
	t.noAtime = nil
	for _, f := range t.files {
		if b, ok := old[f]; ok {
			t.base[f] = b
			continue
		}
		t.baseline(f, true)
		if t.noRecords(f) {
			t.noAtime = append(t.noAtime, f)
		}
	}
	rep := t.report
	notes, tell := t.takeTell()
	t.mu.Unlock()
	tellTouched(notes, tell)
	if len(hits) > 0 && rep != nil {
		rep(hits)
	}
}

// baseline notes f's times as of now; spent (read since its last write)
// gets a moment to be made sensitive again.
func (t *atimeTrip) baseline(f string, fresh bool) {
	st, err := t.stat(f)
	if err != nil || st.mtime.IsZero() {
		delete(t.base, f)
		return
	}
	b := baseTimes{atime: st.atime, mtime: st.mtime, ctime: st.ctime, at: t.now()}
	if old, ok := t.base[f]; ok && !fresh {
		b.rearmAt = old.rearmAt
	}
	if spent(st) && b.rearmAt.IsZero() {
		if q, ok := t.quiet[f]; ok && b.at.Sub(q) < quietFor {
			b.rearmAt = b.at.Add(quietRearmMin + time.Duration(t.rnd(int64(quietRearmMax-quietRearmMin))))
		} else {
			d := rearmMin + time.Duration(t.rnd(int64(rearmMax-rearmMin)))
			b.rearmAt = b.at.Add(d)
			if t.later != nil {
				t.later(d + time.Second)
			}
		}
	}
	if !spent(st) {
		b.rearmAt = time.Time{}
	}
	t.base[f] = b
}

// spent: f no longer records its next read (macOS records one only while
// the last-read time is before the last change; Linux also then, or when
// it's a day old).
func spent(st fileStamp) bool { return !st.atime.Before(st.mtime) }

// rearm makes a read bait record the next read again (see atimeTrip): a
// write-touch, last written now and last read a little before. ABA's own
// record of the bait's last write follows (touched).
func (t *atimeTrip) rearm(f string) {
	st, err := t.stat(f)
	if err != nil || !spent(st) {
		t.baseline(f, true)
		return
	}
	now := t.now()
	read := now.Add(-(readBackMin + time.Duration(t.rnd(int64(readBackMax-readBackMin)))))
	if read.Before(st.atime) && st.atime.Before(now) {
		// (Never a last read before the one it had: between it and now.)
		read = st.atime.Add(time.Duration(t.rnd(int64(now.Sub(st.atime)))))
	}
	if t.set(f, read, now) != nil {
		return
	}
	// (The opens seen before are accounted for: only one seen after this
	// explains the next read.)
	delete(t.seen, f)
	delete(t.quiet, f)
	if t.wrote == nil {
		t.wrote = map[string]time.Time{}
	}
	t.wrote[f] = now
	if st2, err := t.stat(f); err == nil {
		t.toTell = append(t.toTell, touchNote{f, st2.mtime}) // (told once mu is let go)
	}
	t.baseline(f, true)
}

// rearmSpent judges every bait, then makes each that no longer records a
// read sensitive again at once: when the watch goes partly blind, before
// its first check (round 4). What it found is returned.
func (t *atimeTrip) rearmSpent() []atimeHit {
	t.mu.Lock()
	hits := t.rearmSpentLocked()
	notes, tell := t.takeTell()
	t.mu.Unlock()
	tellTouched(notes, tell)
	return hits
}

func (t *atimeTrip) rearmSpentLocked() []atimeHit {
	t.init()
	if t.own > 0 {
		return nil
	}
	now := t.now()
	var hits []atimeHit
	for _, f := range t.files {
		was, ok := t.base[f]
		if !ok {
			continue
		}
		st, err := t.stat(f)
		if err != nil {
			continue
		}
		if h, ok := t.checkOne(f, was, st, now); ok {
			hits = append(hits, h)
		}
		if _, waits := t.pending[f]; waits {
			continue // (re-armed once it's judged)
		}
		if st, err := t.stat(f); err == nil && spent(st) {
			// At once, all of them: one spread over the spell's first
			// seconds left a read in those seconds without a trace (the
			// fifth re-check proved it; round 6).
			t.rearm(f)
		}
	}
	return append(hits, t.duePending(now)...)
}

// quietRead: bait f was read by a program ABA ignores (the engine's
// QuietRead). It isn't made sensitive again soon (see quietRearmMin).
func (t *atimeTrip) quietRead(f string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	if t.quiet == nil {
		t.quiet = map[string]time.Time{}
	}
	now := t.now()
	t.quiet[f] = now
	if b, ok := t.base[f]; ok && !b.rearmAt.IsZero() && b.rearmAt.Sub(now) < quietRearmMin {
		b.rearmAt = now.Add(quietRearmMin + time.Duration(t.rnd(int64(quietRearmMax-quietRearmMin))))
		t.base[f] = b
	}
}

// saw notes an open of a bait the watch saw (it needs no second look), by
// process pid (0: not known).
func (t *atimeTrip) saw(path string, at time.Time, pid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	if len(t.seen) > 4096 {
		clear(t.seen)
	}
	if pid != 0 {
		if t.openers == nil || len(t.openers) > 4096 {
			t.openers = map[string][]uint32{}
		}
		if ps := t.openers[path]; !slices.Contains(ps, pid) {
			if len(ps) >= 8 {
				ps = ps[1:]
			}
			t.openers[path] = append(ps, pid)
		}
	}
	if now := t.now(); at.IsZero() || at.After(now) {
		at = now
	}
	if at.After(t.seen[path]) {
		t.seen[path] = at
	}
}

// released: ABA let go of the frozen processes pids (It's mine, Unfreeze,
// a trust, or ended them). A bait one of them was seen opening counts as
// seen opened again now: a program frozen while it held the bait open reads
// on through that same open once it runs again, and nothing new is opened
// for the watch to see (final test phase, Linux line 3b: VS Code, answered
// "It's mine", gave a "read without ABA's watch seeing who read it" notice
// for the very bait it was caught opening, re-armed while it was frozen).
// Only those baits, and only from now: the next read of any other bait is
// judged as before.
func (t *atimeTrip) released(pids []uint32) {
	if len(pids) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	now := t.now()
	for f, ps := range t.openers {
		for _, p := range ps {
			if slices.Contains(pids, p) {
				if now.After(t.seen[f]) {
					t.seen[f] = now
				}
				break
			}
		}
	}
}

// ownLook notes that ABA itself is about to work on the baits (a health
// check, a repair). What was found before it is reported first. The func it
// returns ends it: every bait whose last-write time ABA didn't change
// meanwhile is judged then as at any check (a read during ABA's own work is
// no less a read: security review 2026-12-14, U02 round 3); only a bait ABA
// rewrote is taken as it is now. Nothing is stamped on the baits.
func (t *atimeTrip) ownLook() (done func()) {
	t.mu.Lock()
	t.init()
	var hits []atimeHit
	if t.own == 0 {
		hits = t.checkLocked()
	}
	t.own++
	rep := t.report
	notes, tell := t.takeTell()
	t.mu.Unlock()
	tellTouched(notes, tell)
	if len(hits) > 0 && rep != nil {
		rep(hits)
	}
	return func() {
		t.mu.Lock()
		var hits []atimeHit
		if t.own--; t.own == 0 {
			now := t.now()
			for _, f := range t.files {
				was, ok := t.base[f]
				st, err := t.stat(f)
				if !ok || err != nil || !st.mtime.Equal(was.mtime) || t.ownDone[f] {
					t.baseline(f, true) // (rewritten or changed by ABA, or new)
					continue
				}
				if h, ok := t.checkOne(f, was, st, now); ok {
					hits = append(hits, h)
				}
			}
			t.ownDone = nil
			hits = append(hits, t.duePending(now)...)
		}
		rep := t.report
		t.mu.Unlock()
		if len(hits) > 0 && rep != nil {
			rep(hits)
		}
	}
}

// ownChange: ABA itself is about to change bait f's attributes, times or
// contents (baits.OwnChange: hide and show, Blend, an app file's rewrite).
// f is judged now, as it is before the change; the func it returns takes
// the file as it is after it as its new normal. That file only: a read of
// any other bait meanwhile is still judged (round 4, N1).
func (t *atimeTrip) ownChange(f string) (done func()) {
	t.mu.Lock()
	t.init()
	if t.own > 0 {
		// Within ABA's own look (a decoys refresh planting again, a
		// health check's repair): f is ABA's, taken as it is at the look's
		// end. Judged now it would be the new file against the old decoy's
		// times (final Linux smoke on 4k: a "read without the watch seeing
		// who" per refreshed decoy).
		if t.ownDone == nil {
			t.ownDone = map[string]bool{}
		}
		t.ownDone[f] = true
		t.mu.Unlock()
		return func() {}
	}
	var hits []atimeHit
	if was, ok := t.base[f]; ok {
		if st, err := t.stat(f); err == nil {
			if h, ok := t.checkOne(f, was, st, t.now()); ok {
				hits = append(hits, h)
			}
		}
	}
	rep := t.report
	t.mu.Unlock()
	if len(hits) > 0 && rep != nil {
		rep(hits)
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if _, ok := t.base[f]; ok {
			t.baseline(f, false)
		}
	}
}

// check looks at every bait: a read or change since ABA last looked that
// the watch didn't see is returned (each once). Read baits due are made
// sensitive again. While ABA itself is working on the baits it judges none
// (its end does: ownLook).
func (t *atimeTrip) check() []atimeHit {
	t.mu.Lock()
	t.init()
	hits := t.checkLocked()
	notes, tell := t.takeTell()
	t.mu.Unlock()
	tellTouched(notes, tell)
	return hits
}

func (t *atimeTrip) checkLocked() []atimeHit {
	if t.own > 0 {
		return nil
	}
	now := t.now()
	var hits []atimeHit
	for _, f := range t.files {
		was, ok := t.base[f]
		if !ok {
			t.baseline(f, true)
			continue
		}
		st, err := t.stat(f)
		if err != nil {
			continue // (missing: the health check's)
		}
		if h, ok := t.checkOne(f, was, st, now); ok {
			hits = append(hits, h)
			continue
		}
		if _, waits := t.pending[f]; !waits && !was.rearmAt.IsZero() && !now.Before(was.rearmAt) {
			t.rearm(f) // (never while a read of it waits to be judged)
		}
	}
	return append(hits, t.duePending(now)...)
}

// checkOne judges f, as it is now (st), against ABA's last look (was): a
// hit now, or none (a read waits in pending while the watch may still be
// catching up with its event).
func (t *atimeTrip) checkOne(f string, was baseTimes, st fileStamp, now time.Time) (atimeHit, bool) {
	read := st.atime.After(was.atime)
	changed := !st.ctime.Equal(was.ctime)
	if !read && !changed {
		return atimeHit{}, false
	}
	t.baseline(f, false)
	// A status change that kept the last-write time: times put back by
	// hand, or a second name made, which hides a read; nothing seen
	// explains that, and it's said at once. But macOS itself notes a
	// document's opening on the file (Finder, Launch Services and Spotlight
	// set its "last opened" attribute: the status time changes, the last
	// write doesn't; final test phase, Mac line 1+: TextEdit opening
	// pass.txt from Finder was warned about as times put back). So when
	// nothing can have been hidden, it waits for the watch like a read, and
	// an open the watch saw explains it: the file has one name, and either
	// its last-read time moved on (the read shows: nothing was put back) or
	// it recorded no reads already at ABA's last look (spent: a read leaves
	// no time to put back). Never while the watch is partly blind.
	hidden := changed && st.mtime.Equal(was.mtime)
	if hidden {
		oneName := st.links <= 1
		readShows := st.atime.After(was.atime)
		wasSpent := !was.atime.Before(was.mtime)
		if t.strict || !oneName || !(readShows || wasSpent) {
			return atimeHit{Path: f, After: was.at, By: now, Changed: true}, true
		}
	}
	// A read (or a write): judged once the watch has caught up with the
	// events of that moment (pending), not before: eslogger lags in a
	// flood, and a trusted reader's event may still be on its way.
	if t.pending == nil {
		t.pending = map[string]pendingHit{}
	}
	if p, dup := t.pending[f]; !dup {
		t.pending[f] = pendingHit{after: was.at, found: now, strict: t.strict, changed: hidden}
		if t.later != nil {
			t.later(caughtUpWait + time.Second) // (judged then at the latest)
		}
	} else if hidden && !p.changed {
		p.changed = true
		t.pending[f] = p
	}
	return atimeHit{}, false
}

// pendingHit is a read found that waits for the watch to catch up.
type pendingHit struct {
	after, found time.Time
	// strict: the watch was partly blind when the read was found; it's
	// judged so whenever it's due (round 4, N2).
	strict bool
	// changed: its times were put back, or it was given a second name
	// (atimeHit.Changed).
	changed bool
}

// caughtUpWait: the longest a found read waits for the watch's events of
// its moment; caughtUpMargin: how far past it the watch must be.
const (
	caughtUpWait   = 30 * time.Second
	caughtUpMargin = time.Second
)

// duePending judges the reads that waited long enough: one with no open of
// it seen since ABA's look before it is a hit; one with an open seen is a
// hit too while the watch is partly blind (strict: a seen open then doesn't
// rule out an unseen read before it), marked Seen.
func (t *atimeTrip) duePending(now time.Time) []atimeHit {
	var hits []atimeHit
	for f, p := range t.pending {
		caught := t.processedTo == nil || !t.processedTo().Before(p.found.Add(caughtUpMargin))
		if !caught && now.Sub(p.found) < caughtUpWait {
			continue
		}
		delete(t.pending, f)
		s, seen := t.seen[f]
		seen = seen && !s.Before(p.after.Add(-atimeSlack))
		switch {
		case !seen:
			hits = append(hits, atimeHit{Path: f, After: p.after, By: p.found, Changed: p.changed})
		case p.changed && (p.strict || t.strict):
			// (Times put back while the watch was partly blind: as before,
			// a seen open doesn't explain that.)
			hits = append(hits, atimeHit{Path: f, After: p.after, By: p.found, Changed: true})
		case p.strict || t.strict:
			hits = append(hits, atimeHit{Path: f, After: p.after, By: p.found, Seen: true})
		}
	}
	return hits
}

// unrecorded is the baits on a disk that keeps no last-read times (noatime):
// the tripwire can't work for those.
func (t *atimeTrip) unrecorded() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.noAtime...)
}
