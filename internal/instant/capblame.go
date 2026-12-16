package instant

// Who the hold cap let go (Windows' guard, instant_windows.go; kept apart,
// with no Windows calls, so its test runs anywhere).

// Thread is a thread currently blocked in a kernel ("Executive") wait.
type Thread struct {
	PID, TID    uint32
	WaitTime    uint32 // tick count when the wait began
	CtxSwitches uint32
}

// lookBack is how far before tick0 findStuck's late list goes: 32 ticks,
// about half a second.
const lookBack = 32

// capBlame names the opener a guard's hold cap (maxHold) let go: the one
// program among the threads paused in an open of this bait just before the
// cap let go (before) that woke right after (after), the way letGo names
// one when it lets go itself.
//
// review-leftovers-2: when the cap fired, the opener woke then, and the
// guard named whoever woke when it let go later itself: nobody (the
// opener had woken already), or in a burst another bait's paused opener
// that happened to wake in that moment, which would be frozen in its place.
// Now the cap names the opener (or nobody), and the guard names nobody.
//
// A paused opener's wait began when the guard broke (tick, the moment the
// guard woke, a few ticks after the open; or up to lookBack ticks before it
// on a busy PC) and never before the guard was armed. Nobody is named when
// no such thread woke, when several programs woke at once (the event log
// still catches whichever reads), or when it's ABA itself (self).
func capBlame(before, after []Thread, tick, armed, self uint32) []uint32 {
	if before == nil || after == nil {
		return nil
	}
	still := map[[2]uint32]Thread{}
	for _, t := range after {
		still[[2]uint32{t.PID, t.TID}] = t
	}
	woke := map[uint32]bool{}
	for _, t := range before {
		d := int32(t.WaitTime - tick)
		if d > 2 || d < -lookBack || int32(t.WaitTime-armed) < 0 {
			continue // not waiting in this bait's open
		}
		if n, ok := still[[2]uint32{t.PID, t.TID}]; ok && n.WaitTime == t.WaitTime && n.CtxSwitches == t.CtxSwitches {
			continue // still in the same wait: not the opener
		}
		woke[t.PID] = true
	}
	if len(woke) != 1 {
		return nil
	}
	for pid := range woke {
		if pid == self || pid <= 4 {
			return nil
		}
		return []uint32{pid}
	}
	return nil
}
