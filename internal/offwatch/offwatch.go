// Package offwatch records gaps in protection for review.
package offwatch

import (
	"sort"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

const (
	// grace: a stop shorter than this is a restart (a repair, a moment
	// between an update's two steps), not worth a word.
	grace = 90 * time.Second
	// expectFor: ABA's own stops noted before they promised a time
	// (config.OffExpect.Within) are over well within this.
	expectFor = 5 * time.Minute
	// clockSlack: the wall clock and the system's own clock may drift
	// this far apart over a stop before it counts as the date and time
	// having been changed.
	clockSlack = time.Minute
	// expectBind: ABA notes its own stop right before it stops the service
	// (svcctl.StopFor), so the stop follows within moments. A note this old
	// when the service stops was for some other stop: it doesn't cover this
	// one (a program that had ABA note a stop, and stopped it some other way
	// later, is told about).
	expectBind = 2 * time.Minute
	// bootSlack: how far two looks at when the computer started may differ
	// and still be the same start (the clock moves under them).
	bootSlack = 2 * time.Minute
	// bootGrace: after the computer starts, the service has this long to
	// start too.
	bootGrace = 5 * time.Minute
	// quietFor: never more than one message in this while, whatever
	// happens (a service ended over and over is one message).
	quietFor = 10 * time.Minute
	// shutdownFor: a computer that said it was shutting down and is still
	// up this much later didn't (the shutdown was called off).
	shutdownFor = 30 * time.Minute
	// keepFor and keepGaps: how long and how many times off are kept.
	keepFor  = 30 * 24 * time.Hour
	keepGaps = 40
)

// How a time off came about (config.OffGap.How).
const (
	HowStopped  = "stopped"
	HowEnded    = "ended"
	HowDisabled = "disabled"
	HowRemoved  = "removed"
	HowPerson   = "person"
	// HowNotBack: ABA's own restart stopped the service and couldn't start
	// it again (told at once, by the restart itself).
	HowNotBack = "notBack"
)

// Now is the moment a decision is made in.
type Now struct {
	At   time.Time // now
	Boot time.Time // when the computer started
	Beat time.Time // the service's last sign of life (config.State.Heartbeat)
	// CanTell controls whether a gap can be claimed for delivery.
	CanTell bool
	// Clock: the system's own clocks now; BeatClock: at Beat (nil: not
	// known). See config.Clock.
	Clock     config.Clock
	BeatClock *config.Clock
	// Sign: the latest sign of life by the wall clock, from any start of
	// the computer (Beat is only this start's). ShutAt: when the computer
	// was last shut down before this start, where the system keeps a
	// record of it and doesn't tell the service as it goes down (macOS:
	// see shutdown_darwin.go); zero when not known.
	Sign   time.Time
	ShutAt time.Time
	// Hung: when the service was last restarted because it had stopped
	// responding (HangFile; zero: never).
	Hung time.Time
}

// within is how long ABA's own stop e promised to leave it off.
func within(e *config.OffExpect) time.Duration {
	if e.Within > 0 {
		return e.Within
	}
	if d := config.ExpectedBack(e.Why); d > 0 {
		return min(d, expectFor)
	}
	return expectFor
}

// offFor is how long ABA was off from from (the system's clocks then: c)
// until n: awake time, the computer's sleep left out. sure: the wall clock
// agrees with the system's own; else the date and time were changed
// meanwhile, and from and n.At can't be trusted (only "a while" is said).
// Without the clocks (a record from before, another start of the
// computer) it's the wall clock's difference.
func offFor(from time.Time, c *config.Clock, n Now) (time.Duration, bool) {
	wall := n.At.Sub(from)
	if c == nil || c.Up <= 0 || n.Clock.Up < c.Up {
		return max(wall, 0), wall >= 0
	}
	up := n.Clock.Up - c.Up
	sure := wall-up < clockSlack && up-wall < clockSlack
	if c.Awake > 0 && n.Clock.Awake >= c.Awake {
		return n.Clock.Awake - c.Awake, sure
	}
	return up, sure
}

// sameBoot: a and b are the same start of the computer.
func sameBoot(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return true // can't tell: take it the computer didn't restart
	}
	d := a.Sub(b)
	return d < bootSlack && d > -bootSlack
}

// expected: a stop was asked for, by ABA itself lately, or by the person
// (who was told then).
func expected(w *config.OffWatch, at time.Time) bool {
	e := w.Expect
	if e == nil {
		return false
	}
	return e.Why == config.StopByPerson || at.Sub(e.At) < within(e)
}

// open is the time off that hasn't ended yet, if any.
func open(w *config.OffWatch) *config.OffGap {
	for i := len(w.Gaps) - 1; i >= 0; i-- {
		if w.Gaps[i].To.IsZero() && w.Gaps[i].How != HowDisabled {
			return &w.Gaps[i]
		}
	}
	return nil
}

// add records g, and says whether to tell about it (claiming the message:
// whoever sends it marks nothing more). Never more than one message in
// quietFor (a service ended over and over is one message), except the
// catch-up when ABA starts again after a stop nobody told (late, once per
// stop, and each needs ABA to have been off longer than a restart: a stop
// right after another told one must not go unsaid).
func add(w *config.OffWatch, g config.OffGap, n Now) *config.OffGap { return addAs(w, g, n, true) }

func addAs(w *config.OffWatch, g config.OffGap, n Now, limited bool) *config.OffGap {
	if n.CanTell && (!limited || w.Told.IsZero() || n.At.Sub(w.Told) >= quietFor || n.At.Before(w.Told)) {
		g.Told = true
		w.Told = n.At
	}
	w.Gaps = append(w.Gaps, g)
	prune(w, n.At)
	if !g.Told {
		return nil
	}
	out := g
	return &out
}

// prune keeps the last few weeks, and at most keepGaps.
func prune(w *config.OffWatch, at time.Time) {
	sort.SliceStable(w.Gaps, func(i, j int) bool { return w.Gaps[i].From.Before(w.Gaps[j].From) })
	keep := w.Gaps[:0]
	for _, g := range w.Gaps {
		if !g.To.IsZero() && at.Sub(g.To) > keepFor {
			continue
		}
		keep = append(keep, g)
	}
	if len(keep) > keepGaps {
		keep = keep[len(keep)-keepGaps:]
	}
	w.Gaps = keep
}

// Started is the service starting: it closes the time off that ends now,
// and says how its last run ended. A run that neither stopped cleanly nor
// went down with the computer was ended (killed, or it crashed): that's
// told, even though the system started it again at once. A clean stop that
// nothing explains (the person's own, or ABA's own back within its
// promise) is told now, whether or not the stop check said anything
// (something may have taken the check away): it's the one look that can't
// be skipped. What it returns, if anything, is the message to send.
func Started(w *config.OffWatch, n Now) *config.OffGap {
	var tell *config.OffGap
	ranBefore := !w.Since.IsZero()
	cleanly := !w.Ended.IsZero() && !w.Ended.Before(w.Since)
	switch g := open(w); {
	case g != nil:
		g.To = n.At
		if !g.Told && g.How != HowPerson && g.To.Sub(g.From) < grace {
			drop(w, g)
		}
	case ranBefore && cleanly && !w.Shutdown && sameBoot(w.Boot, n.Boot):
		// It stopped cleanly and nobody said so (the stop check was
		// missing, or it was started again before the check looked).
		if off, sure := offFor(w.Ended, w.EndedClock, n); unexplained(w, off) {
			tell = addAs(w, config.OffGap{From: w.Ended, To: n.At, How: HowStopped, Off: off, Unsure: !sure}, n, false)
		}
	case ranBefore && cleanly && !w.Shutdown && w.ShutdownKnown && !n.Boot.IsZero() && n.Boot.After(w.Ended):
		// It stopped, not because the computer was going down (this
		// system says when it is), and the computer was restarted later:
		// off at least until then.
		if unexplained(w, n.Boot.Sub(w.Ended)) {
			tell = addAs(w, config.OffGap{From: w.Ended, To: n.At, How: HowStopped, Restarted: true}, n, false)
		}
	case ranBefore && !w.ShutdownKnown && !n.ShutAt.IsZero() && !sameBoot(w.Boot, n.Boot):
		// This system doesn't say when it's going down, but keeps a
		// record of it (macOS): ABA stopped (or its last sign of life
		// was) well before that shutdown: off, then the computer went
		// down.
		tell = offBeforeShutdown(w, n, cleanly)
	case ranBefore && !cleanly && sameBoot(w.Boot, n.Boot) && !expected(w, n.At):
		from := n.Beat
		if from.Before(w.Since) {
			from = w.Since
		}
		off, sure := offFor(from, n.BeatClock, n)
		how := HowEnded
		if !n.Hung.IsZero() && !n.Hung.Before(from) && !n.Hung.After(n.At) {
			how = HowHung // (it had stopped responding, and was ended for it)
		}
		tell = add(w, config.OffGap{From: from, To: n.At, How: how, Off: off, Unsure: !sure}, n)
	}
	w.Since, w.Boot, w.Ended, w.Shutdown, w.Expect = n.At, n.Boot, time.Time{}, false, nil
	w.EndedClock = nil
	prune(w, n.At)
	return tell
}

// shutSlack: how much earlier than the computer's shutdown ABA must have
// stopped to have been off before it: a shutdown stops ABA itself a
// moment before the record is written, and the record is to the minute.
const shutSlack = 3 * time.Minute

// offBeforeShutdown: the service stopped cleanly at w.Ended, or else was
// last seen alive at n.Sign, more than shutSlack before the shutdown that
// came before this start (n.ShutAt): it was off from then until the
// computer went down. Never for a shutdown that stopped ABA itself, nor
// for one before ABA started (an older record), nor for ABA's own stop
// that kept its promise.
func offBeforeShutdown(w *config.OffWatch, n Now, cleanly bool) *config.OffGap {
	from, how := w.Ended, HowStopped
	if !cleanly {
		from, how = n.Sign, HowEnded
	}
	if from.Before(w.Since) {
		from = w.Since
	}
	if !n.ShutAt.After(w.Since) || n.ShutAt.After(n.Boot.Add(time.Minute)) || n.ShutAt.Sub(from) <= shutSlack {
		return nil
	}
	off := n.ShutAt.Sub(from)
	if cleanly && !unexplained(w, off) || !cleanly && w.Expect != nil && (w.Expect.Why == config.StopByPerson || off <= within(w.Expect)) {
		return nil
	}
	return addAs(w, config.OffGap{From: from, To: n.ShutAt, How: how, Off: off, ShutDown: true}, n, false)
}

// unexplained: a clean stop that left the service off for off (awake time)
// is neither the person's (`aba stop`, told then) nor ABA's own that ended
// as promised, and is longer than a restart.
func unexplained(w *config.OffWatch, off time.Duration) bool {
	if e := w.Expect; e != nil {
		if e.Why == config.StopByPerson {
			return false
		}
		return off > within(e)
	}
	return off >= grace
}

// drop takes g off the record.
func drop(w *config.OffWatch, g *config.OffGap) {
	for i := range w.Gaps {
		if &w.Gaps[i] == g {
			w.Gaps = append(w.Gaps[:i], w.Gaps[i+1:]...)
			return
		}
	}
}

// Stopped is the service stopping cleanly; shutdown: because the computer
// is shutting down or restarting. ABA's own note of a stop covers only the
// stop right after it (expectBind); the person's covers until they start ABA.
func Stopped(w *config.OffWatch, at time.Time, shutdown bool) {
	StoppedNow(w, Now{At: at}, shutdown, false)
}

// StoppedNow is Stopped with the system's clocks (n.Clock), and whether
// this system says when it's going down (known: so a stop without
// shutdown wasn't the computer's).
func StoppedNow(w *config.OffWatch, n Now, shutdown, known bool) {
	w.Ended, w.Shutdown, w.ShutdownKnown = n.At, shutdown, known
	w.EndedClock = nil
	if n.Clock.Up > 0 {
		c := n.Clock
		w.EndedClock = &c
	}
	if e := w.Expect; e != nil && e.Why != config.StopByPerson && n.At.Sub(e.At) > expectBind {
		w.Expect = nil
	}
}

// Responding: the service gives signs of life again: a time it was left
// stuck (HowStuck) ends now (round 7: Home said "not protecting" until the
// next restart, while ABA was watching again).
func Responding(w *config.OffWatch, at time.Time) {
	if g := open(w); g != nil && g.How == HowStuck {
		g.To = at
	}
}

// Service is the service's state, as the check sees it.
type Service int

const (
	Running Service = iota
	NotRunning
	Removed // not registered with the system any more
	// Hung: running, but no sign of life for HungAfter (round 6).
	Hung
	// Unended: Hung, and the stop check's tries to end it so that it
	// starts again didn't end it (endHung).
	Unended
)

// Check is the stop check (and the running service's health check): it
// says whether ABA isn't protecting when it should be, and whether to tell
// (once per stop). enabled: the service starts with the computer.
func Check(w *config.OffWatch, n Now, svc Service, enabled bool) *config.OffGap {
	if w.Since.IsZero() {
		return nil // no run of this version on record yet: nothing to compare with
	}
	if svc == Hung || svc == Unended {
		// Running but not responding, after HangRestarts restarts this
		// hour: left as it is, told once, until it responds again.
		if expected(w, n.At) || open(w) != nil {
			return nil
		}
		return add(w, config.OffGap{From: n.Sign, How: HowStuck, Unended: svc == Unended}, n)
	}
	if svc == Running {
		if enabled {
			w.Disabled = time.Time{}
			return nil
		}
		if !w.Disabled.IsZero() || expected(w, n.At) {
			return nil
		}
		w.Disabled = n.At
		return add(w, config.OffGap{From: n.At, To: n.At, How: HowDisabled}, n)
	}
	if expected(w, n.At) || open(w) != nil {
		return nil
	}
	from := offFrom(w, n)
	switch {
	case !sameBoot(w.Boot, n.Boot) && n.Boot.After(from):
		// It went down with the computer, and should have started with
		// it again.
		if n.At.Sub(n.Boot) < bootGrace {
			return nil
		}
		from = n.Boot
	case w.Shutdown && n.At.Sub(from) < shutdownFor:
		return nil // the computer is still on its way down
	case n.At.Sub(from) < grace:
		return nil
	}
	how := HowStopped
	if svc == Removed {
		how = HowRemoved
	}
	return add(w, config.OffGap{From: from, How: how}, n)
}

// offFrom is since when a service that isn't running has been off, as far
// as the record says: its clean stop, else its last sign of life.
func offFrom(w *config.OffWatch, n Now) time.Time {
	from := w.Ended
	if from.IsZero() || from.Before(w.Since) {
		from = n.Beat
		if from.Before(w.Since) {
			from = w.Since
		}
	}
	if e := w.Expect; e != nil && e.At.After(from) {
		from = e.At // ABA stopped it, and left it off for too long
	}
	return from
}

// Due is when a stop the check saw within a restart's moment is worth
// looking at again: once it's grace old (zero: no stop to wait for).
func Due(w *config.OffWatch, n Now) time.Time {
	if w.Since.IsZero() || open(w) != nil {
		return time.Time{}
	}
	if expected(w, n.At) {
		if e := w.Expect; e.Why != config.StopByPerson {
			// ABA's own stop: looked at again once its promise is up.
			return e.At.Add(within(e))
		}
		return time.Time{}
	}
	return offFrom(w, n).Add(grace)
}

// Unwatched is the running service's look at its own watchers (the stop
// check and the "ABA isn't running" warning): inPlace, as the system lists
// them. It says whether one went missing in a way only something switching
// ABA off quietly does: seen in place before on this install, and not
// during ABA's own update, Setup or repair (which may put them back anew).
// Uninstalling takes the service away first, so it never gets here.
//
// Told once per time it goes missing: the service looks every minute, and
// one that can't be put back isn't said again until it was seen in place.
func Unwatched(w *config.OffWatch, at time.Time, inPlace bool) bool {
	if inPlace {
		w.Watched = true
		return false
	}
	if !w.Watched || expected(w, at) {
		return false
	}
	w.Watched = false
	return true
}

// NotBack is ABA's own restart that stopped the service and couldn't start
// it again: no promise covers it any more, and it's told now, by the
// restart (the stop check, if it's there, has nothing more to add).
func NotBack(w *config.OffWatch, n Now) *config.OffGap {
	w.Expect = nil
	if open(w) != nil {
		return nil
	}
	from := w.Ended
	if from.IsZero() || from.Before(w.Since) {
		from = n.At
	}
	return addAs(w, config.OffGap{From: from, How: HowNotBack}, n, false)
}

// Person is the person switching protection off (`aba stop`): noted before
// the service stops, so nothing takes it for someone else's doing, and
// told calmly.
func Person(w *config.OffWatch, n Now) *config.OffGap {
	w.Expect = &config.OffExpect{Why: config.StopByPerson, At: n.At}
	if g := open(w); g != nil {
		return nil // off already
	}
	return add(w, config.OffGap{From: n.At, How: HowPerson}, n)
}

// Expect notes a stop ABA asks for itself (or the person, why), unless the
// person's own stop is noted already (an update after `aba stop` keeps it).
func Expect(w *config.OffWatch, why string, at time.Time) { w.ExpectStop(why, at) }

// Recent is what the app's note shows: the times off since since, newest
// first.
func Recent(w *config.OffWatch, since time.Time) []config.OffGap {
	if w == nil {
		return nil
	}
	var out []config.OffGap
	for i := len(w.Gaps) - 1; i >= 0; i-- {
		g := w.Gaps[i]
		if g.From.After(since) || g.To.IsZero() || g.To.After(since) {
			out = append(out, g)
		}
	}
	return out
}
