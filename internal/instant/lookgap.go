package instant

import "time"

// A bait right after a look (an open that only looked at it, let go at
// once: see OnLook) can't be guarded again while the program that looked
// still has it open: the guard's lease needs the file to itself. A read by
// that program in that moment isn't paused. The fast watch covers a bait
// whose guard is down, but only once it has been down for heldAfter (a
// reader let go usually closes it within moments). Right after a look it
// covers it at once: the read that may follow is what it's for.

// quickRearm is how long after a look the guard tries to come back at
// once (every few ms) rather than at its usual pace.
const quickRearm = 300 * time.Millisecond

// heldAfter is how long a bait stays un-guardable before OnHeld is asked
// (a reader let go usually closes it within moments), and before the fast
// watch covers it (but see coverNow).
var heldAfter = 300 * time.Millisecond

// coverNow reports whether a bait whose guard has been down since busySince
// is handed to the fast watch at now: after heldAfter, or at once while
// it's just been looked at (quickUntil: see quickRearm).
func coverNow(now, busySince, quickUntil time.Time) bool {
	return now.Sub(busySince) >= heldAfter || now.Before(quickUntil)
}
