package engine

// "Already frozen" only of a process that is.
//
// The event path marks a process it freezes (ownFreeze: eventFrozen) so
// that the instant path doesn't freeze it a second time (Windows stacks
// suspensions). A provisional freeze, made before the verdict, is let go
// again when the verdict doesn't freeze (the one look, a program that
// looks legitimate); and a freeze that found the process gone froze
// nothing. Either way the mark must go with it: left, it told the real-
// data guard that the running process was "already frozen (caught a
// moment ago): not judged again", and the instant path that its next
// bait was "already being handled", for two minutes (final Windows run,
// line 4: a build script's tool read three kinds of keys unjudged). The
// instant path's own claim is marked let go the same way (releaseClaim).

// unmarkEventFrozen drops the event path's freeze mark on pid (started at
// ct): nothing of it is frozen any more.
func (e *Engine) unmarkEventFrozen(pid uint32, ct int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m, ok := e.eventFrozen[pid]; ok && (m.ct == 0 || ct == 0 || m.ct == ct) {
		delete(e.eventFrozen, pid)
	}
}

// heldNowLocked reports whether pid (started at ct) is held frozen by ABA as
// far as its marks say: the event path's freeze, or the instant path's
// claim while it hasn't been let go.
func (e *Engine) heldNowLocked(pid uint32, ct int64) bool {
	c := e.claimed[pid]
	return (c.of(ct, window) && !c.released) || e.eventFrozen[pid].of(ct, window)
}

// letGo resumes what handle froze of pid (started at ct) when the verdict
// doesn't keep it frozen, and takes back the mark the freeze left: the
// instant path's claim is marked let go (releaseClaim), the event path's
// freeze mark goes. Only when this judgment froze something: another one
// of the same process may be holding it.
func (e *Engine) letGo(frozen []uint32, pid uint32, ct int64, instant bool) {
	e.Ops.Resume(frozen)
	switch {
	case instant:
		e.releaseClaim(pid, ct)
	case len(frozen) > 0:
		e.unmarkEventFrozen(pid, ct)
	}
}
