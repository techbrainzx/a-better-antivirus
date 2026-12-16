package instant

import (
	"testing"
	"time"
)

// A bait that can't be guarded again is handed to the fast watch after a
// moment; right after an open that only looked at it, at once.
func TestLookedAtBaitIsCoveredAtOnce(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	none := time.Time{}
	if coverNow(at(10), t0, none) {
		t.Error("a bait down 10 ms, no look: covered already (it should wait for the reader to close it)")
	}
	if !coverNow(at(300), t0, none) {
		t.Error("a bait down 300 ms: not covered")
	}
	look := at(0).Add(quickRearm)
	if !coverNow(at(2), t0, look) {
		t.Error("right after a look: not covered at once")
	}
	if coverNow(at(299), t0, at(100)) {
		t.Error("long after a look's moment, before heldAfter: covered")
	}
}
