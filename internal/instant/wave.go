package instant

// How a guard handles a wave of bait opens (kept apart from the Windows
// calls, so its tests run anywhere).
//
// Round 6 on the emulated PC (2026-12-09): ABA's own 5-minute health check
// looks at every bait's tripwire, and each look broke that bait's guard.
// Every guard then did the full job: two lists of every thread on the PC
// (finding who's paused), a question to Windows about who has the file
// open, another list for a known suspect, and a turn behind every other
// guard to let go and list the threads twice more. On a busy PC each list
// took longer, the turns queued behind each other, and the opener (ABA's
// own health check, which the main loop waits for) was held 1 s, then 44 s.
// A search indexer, a backup or an antivirus walking the baits gets the
// same treatment. So:
//
//   - ABA's own looks are announced (Watcher.Own) and let go at once.
//   - A reader already judged harmless in full (same process, same start)
//     is passed after one look at who's paused: Pass.
//   - When the guards' own answers come slowly, they stop asking: every
//     open is let go at once for a while, and judged afterwards from the
//     event log, like an open while a guard is down: Shed.
//
// Shedding is for a PC that is slow, never for a program that makes it so:
// an answer slow because one program runs more threads than any program
// needs (stormThreads: Windows' list of threads grows with them) doesn't
// count (AnswerBy), and that program is named instead (Storm). A Pass's
// look counts only for the time it really took, and a Pass never lets an
// open go before its look has answered.
//
// Security review 2026-12-14 (U01): any program can make the PC look slow
// without running one huge process: by keeping every core busy, so ABA
// waits for its turn to run, or by spreading threads over many processes.
// So only ABA's own work counts (Look): an answer that was slow because
// ABA got little of the processor while it waited (Work far below Took:
// starved), or because the PC as a whole runs more threads than any PC
// needs (crowdThreads), never sheds: the guards go on holding and judging
// every open (the hold cap still lets each go in time), and the programs
// that were busiest meanwhile are named in the log. When the guards do
// shed, it is said (OnShed: the service puts it on Home and in its log),
// a program that was among the busiest at two sheds is named (Repeat), and
// opens during a shed are still judged from the event log at once, more
// strictly than usual (the service marks the window: see the engine's
// NoteGuardsDegraded).
//
// A stealer's first open is always judged in full, and the event log still
// reports every read, so a stealer is caught either way.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Mode is how a guard handles the open it was just woken for.
type Mode int

const (
	// Full: find who's paused, ask who has it open, let go in turn and see
	// who wakes (the package comment).
	Full Mode = iota
	// Pass: a reader judged harmless is busy: one look at who's paused, and
	// when it's only that reader (or readers like it), let go at once.
	Pass
	// Shed: the guards' answers are too slow to wait for: let go at once,
	// and leave the judging to the event log.
	Shed
)

func (m Mode) String() string { return [...]string{"full", "pass", "shed"}[m] }

// Reader is one process: its number and when it started (a number can be
// reused once it has ended).
type Reader struct {
	PID     uint32
	Created int64
}

const (
	// passFor is how long a reader judged harmless passes its next bait
	// opens without the full job (each pass renews it).
	passFor = 2 * time.Minute
	// slowAnswer: finding who's paused normally takes 60-250 ms (1-2 s on
	// the emulated PC). Two answers this slow within slowWindow, or one
	// past verySlow, and the guards shed for shedFor.
	slowAnswer = 3 * time.Second
	verySlow   = 8 * time.Second
	slowWindow = time.Minute
	shedFor    = 45 * time.Second
	// maxPassers bounds the list of harmless readers.
	maxPassers = 256
	// stormThreads: a program running more threads than this is making
	// Windows' list of threads (and with it the guards' answers) slow on
	// purpose. The busiest real programs run a few hundred to a couple of
	// thousand.
	stormThreads = 5000
	// crowdThreads: the whole PC running more threads than this (a busy
	// desktop runs 2,000-6,000) makes the list slow for everyone; a slow
	// answer then isn't taken for a slow PC either.
	crowdThreads = 30000
	// starvedPart: a slow answer during which ABA itself ran for less than
	// this part of the time is a PC whose processor something else keeps
	// busy, not ABA's look being slow: it doesn't count.
	starvedPart = 3
	// repeatWindow: a program among the busiest at two sheds within this
	// long is named (Repeat).
	repeatWindow = 15 * time.Minute
	maxShedLog   = 16
)

// Look is how one look at who's paused went: how long it took (Took), how
// much of that ABA itself spent running (Work: zero when not measured, then
// all of it counts), a program running more than stormThreads threads
// (Storm), how many threads the PC ran in all (Threads: zero when not
// known), and the programs busiest on the processor meanwhile (Busy, most
// first).
type Look struct {
	Took, Work time.Duration
	Storm      Storm
	Threads    int
	Busy       []Busy
}

// Busy is a program that ran on the processor during a look, and how long.
type Busy struct {
	PID     uint32
	CPU     time.Duration
	Threads int
}

// Slowness is what a slow look was taken for (AnswerLook).
type Slowness int

const (
	NotSlow  Slowness = iota // under slowAnswer
	Counted                  // ABA's own look was slow: counts towards shedding
	Storming                 // one program's threads (Storm): named, not counted
	Crowded                  // the PC runs more threads than any needs: not counted
	Starved                  // ABA hardly ran while it waited: not counted
)

// ShedEvent is a shed beginning (Wave.OnShed): the look that started it,
// the programs busiest during it, and those of them that were also among
// the busiest at an earlier shed within repeatWindow (Repeat).
type ShedEvent struct {
	At     time.Time
	For    time.Duration
	Look   Look
	Repeat []Busy
}

// Storm is a program running more than stormThreads threads, as the
// guards' last look at the threads found it.
type Storm struct {
	PID     uint32
	Threads int
}

// Wave keeps what decides a guard's Mode: the readers judged harmless
// lately, and how long the guards' own answers have been taking. It's safe
// for concurrent use; the zero value is ready.
type Wave struct {
	Now  func() time.Time // (tests)
	Logf func(format string, args ...any)
	// OnShed (optional) is told when the guards begin to shed, and OnShedEnd
	// when they're back to judging in full (n: opens let go meanwhile).
	// Called without the Wave's lock held.
	OnShed    func(ShedEvent)
	OnShedEnd func(n int, lasted time.Duration)

	mu        sync.Mutex
	passers   map[Reader]time.Time // judged harmless: passes until
	slow      []time.Time          // slow answers, within slowWindow
	shedUntil time.Time
	shed      int                  // opens shed since shedding began
	shedAt    time.Time            // when shedding began
	storms    map[uint32]time.Time // programs said to make answers slow, when
	quiet     map[Slowness]time.Time
	sheds     []shedSeen // the last sheds' busiest programs (Repeat)
}

type shedSeen struct {
	at   time.Time
	busy []uint32
}

func (v *Wave) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Wave) logf(f string, a ...any) {
	if v.Logf != nil {
		v.Logf(f, a...)
	}
}

// Harmless notes that r's bait open was judged in full and let through
// with nothing against it: its next opens pass (see Pass) for passFor.
func (v *Wave) Harmless(r Reader) {
	if r.PID == 0 {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if v.passers == nil {
		v.passers = map[Reader]time.Time{}
	}
	if len(v.passers) >= maxPassers {
		for k, until := range v.passers {
			if !now.Before(until) {
				delete(v.passers, k)
			}
		}
		if len(v.passers) >= maxPassers {
			return // a full list passes nobody new: the full job is still right
		}
	}
	v.passers[r] = now.Add(passFor)
}

// Suspect takes r off the list: something about it is no longer harmless
// (a freeze, a sweep across apps, a warning).
func (v *Wave) Suspect(r Reader) {
	v.mu.Lock()
	delete(v.passers, r)
	v.mu.Unlock()
}

// Passes reports whether r was judged harmless lately (and renews it).
func (v *Wave) Passes(r Reader) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	until, ok := v.passers[r]
	now := v.now()
	if !ok || !now.Before(until) {
		delete(v.passers, r)
		return false
	}
	v.passers[r] = now.Add(passFor)
	return true
}

// Answer records how long a guard took to find who's paused in its open.
func (v *Wave) Answer(d time.Duration) { v.AnswerBy(d, Storm{}) }

// AnswerBy is Answer, knowing whether a program was running more than
// stormThreads threads at that look (storm; zero: none). A slow answer
// then is that program's doing, not a slow PC's: it doesn't count towards
// shedding, and storming reports it (once a minute per program).
func (v *Wave) AnswerBy(d time.Duration, storm Storm) (storming bool) {
	_, named := v.answerLook(Look{Took: d, Storm: storm})
	return named
}

// AnswerLook records one look at who's paused (see Look and Slowness), and
// what it was taken for. Only a slow look of ABA's own (Counted) counts
// towards shedding.
func (v *Wave) AnswerLook(l Look) Slowness {
	k, _ := v.answerLook(l)
	return k
}

// answerLook is AnswerLook, and whether a storming program was named now.
func (v *Wave) answerLook(l Look) (Slowness, bool) {
	if l.Took < slowAnswer {
		return NotSlow, false
	}
	v.mu.Lock()
	now := v.now()
	if storm := l.Storm; storm.PID != 0 {
		defer v.mu.Unlock()
		if v.storms == nil {
			v.storms = map[uint32]time.Time{}
		}
		if last, ok := v.storms[storm.PID]; ok && now.Sub(last) < slowWindow {
			return Storming, false
		}
		if len(v.storms) >= maxPassers {
			clear(v.storms)
		}
		v.storms[storm.PID] = now
		v.logf("instant: finding who opened a bait took %d ms because pid %d runs %d threads: not taken for a slow PC, bait opens are still judged in full",
			l.Took.Milliseconds(), storm.PID, storm.Threads)
		return Storming, true
	}
	if l.Threads > crowdThreads {
		defer v.mu.Unlock()
		if v.sayOnce(Crowded, now) {
			v.logf("instant: finding who opened a bait took %d ms, with %d threads running on the PC (busiest: %s): not taken for a slow PC, bait opens are still held and judged in full",
				l.Took.Milliseconds(), l.Threads, busyWords(l.Busy))
		}
		return Crowded, false
	}
	if l.Work > 0 && l.Work*starvedPart < l.Took {
		defer v.mu.Unlock()
		if v.sayOnce(Starved, now) {
			v.logf("instant: finding who opened a bait took %d ms, but ABA itself ran for only %d ms of it: other programs kept the processor busy (busiest: %s); not taken for a slow PC, bait opens are still held and judged in full",
				l.Took.Milliseconds(), l.Work.Milliseconds(), busyWords(l.Busy))
		}
		return Starved, false
	}
	keep := v.slow[:0]
	for _, t := range v.slow {
		if now.Sub(t) < slowWindow {
			keep = append(keep, t)
		}
	}
	v.slow = append(keep, now)
	var ev *ShedEvent
	if (len(v.slow) >= 2 || l.Took >= verySlow) && !now.Before(v.shedUntil) {
		v.shedUntil, v.shed, v.shedAt = now.Add(shedFor), 0, now
		v.slow = nil
		ev = &ShedEvent{At: now, For: shedFor, Look: l, Repeat: v.repeats(now, l.Busy)}
		v.logf("instant: finding who opened a bait took %d ms (ABA's own work: %d ms; Windows is slow to answer): letting bait opens go at once for %d s; the event log still reports every read, and judges it at once (busiest: %s)",
			l.Took.Milliseconds(), l.Work.Milliseconds(), int(shedFor/time.Second), busyWords(l.Busy))
		if len(ev.Repeat) > 0 {
			v.logf("instant: %s was among the busiest programs at an earlier time the guards let opens go too", busyWords(ev.Repeat))
		}
	}
	v.mu.Unlock()
	if ev != nil && v.OnShed != nil {
		v.OnShed(*ev)
	}
	return Counted, false
}

// sayOnce: a kind of slow look not counted is said once a minute.
func (v *Wave) sayOnce(k Slowness, now time.Time) bool {
	if v.quiet == nil {
		v.quiet = map[Slowness]time.Time{}
	}
	if last, ok := v.quiet[k]; ok && now.Sub(last) < slowWindow {
		return false
	}
	v.quiet[k] = now
	return true
}

// repeats notes this shed's busiest programs, and returns those that were
// among the busiest at an earlier shed within repeatWindow.
func (v *Wave) repeats(now time.Time, busy []Busy) []Busy {
	keep := v.sheds[:0]
	for _, s := range v.sheds {
		if now.Sub(s.at) < repeatWindow {
			keep = append(keep, s)
		}
	}
	v.sheds = keep
	var out []Busy
	var pids []uint32
	for _, b := range busy {
		pids = append(pids, b.PID)
		for _, s := range v.sheds {
			if hasPID(s.busy, b.PID) {
				out = append(out, b)
				break
			}
		}
	}
	if len(v.sheds) >= maxShedLog {
		v.sheds = v.sheds[1:]
	}
	v.sheds = append(v.sheds, shedSeen{at: now, busy: pids})
	return out
}

// busyWords names the busiest programs of a look, for the log.
func busyWords(b []Busy) string {
	if len(b) == 0 {
		return "not known"
	}
	var parts []string
	for _, x := range b {
		parts = append(parts, fmt.Sprintf("pid %d, %d ms on the processor, %d threads", x.PID, x.CPU.Milliseconds(), x.Threads))
	}
	return strings.Join(parts, "; ")
}

// Shedding reports whether the guards are letting opens go at once now,
// and since when.
func (v *Wave) Shedding() (bool, time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.now().Before(v.shedUntil) {
		return true, v.shedAt
	}
	return false, time.Time{}
}

// Mode is how the next open is handled: Pass only while some reader judged
// harmless is on the list (its look is wasted otherwise).
func (v *Wave) Mode() Mode {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if now.Before(v.shedUntil) {
		v.shed++
		return Shed
	}
	if !v.shedUntil.IsZero() {
		v.logf("instant: back to judging every bait open in full (%d let go at once meanwhile)", v.shed)
		n, lasted := v.shed, v.shedUntil.Sub(v.shedAt)
		v.shedUntil, v.shed, v.shedAt = time.Time{}, 0, time.Time{}
		if v.OnShedEnd != nil {
			defer func(f func(int, time.Duration)) { go f(n, lasted) }(v.OnShedEnd)
		}
	}
	for r, until := range v.passers {
		if now.Before(until) {
			return Pass
		}
		delete(v.passers, r)
	}
	return Full
}

// Passable reports whether the readers paused in an open (paused: their
// threads that began waiting at the open) may all pass: every one judged
// harmless lately, or ABA itself. Nobody paused isn't passable (the full
// job looks back for a guard that woke late).
func (v *Wave) Passable(paused []Reader, self uint32) bool {
	if len(paused) == 0 {
		return false
	}
	for _, r := range paused {
		if self != 0 && r.PID == self {
			continue
		}
		if !v.Passes(r) {
			return false
		}
	}
	return true
}

// Done says how one open of a bait was handled: what the service's
// one-line-per-open log says (Watcher.OnDone).
type Done struct {
	Path string
	// PIDs: who opened it, when the guard knows (woke when let go, a ghost
	// open, a known suspect, or the harmless reader passed).
	PIDs []uint32
	Mode Mode
	// How it ended: "judged" (found who woke), "passed", "shed", "ABA
	// itself", "ghost", "suspect", "all woke", "nobody woke", "capped",
	// "look", "no turn".
	How string
	// Held: from the guard waking to its opener let go. Find: finding
	// who's paused (Windows' list of threads); Holders: waiting for who
	// has it open, beyond that.
	Held, Find, Holders time.Duration
}
