package instant

import (
	"strings"
	"testing"
	"time"
)

// A fake table of the threads in a kernel wait: the opener (pid 100) is
// inside its open, an innocent (pid 200) in a pipe read, a burst's other
// opener (pid 300) inside its own bait's open, and ABA (pid 7).
var (
	opener   = Thread{PID: 100, TID: 1, WaitTime: 5000, CtxSwitches: 10}
	innocent = Thread{PID: 200, TID: 2, WaitTime: 4998, CtxSwitches: 40}
	other    = Thread{PID: 300, TID: 3, WaitTime: 5001, CtxSwitches: 7}
	abaOwn   = Thread{PID: 7, TID: 4, WaitTime: 5000, CtxSwitches: 99}
)

func key(t Thread) [2]uint32 { return [2]uint32{t.PID, t.TID} }

// Holding the candidates: those still in the very same wait keep their
// place (the hold comes as their open ends); one the hold reached in its
// wait (it left it) is "moved", to be let go again and looked at anew.
func TestHeldSplit(t *testing.T) {
	cands := []Thread{opener, innocent, other, abaOwn}
	held := map[[2]uint32]bool{key(opener): true, key(innocent): true, key(other): true} // never ABA's
	innocentMoved := innocent
	innocentMoved.CtxSwitches++ // the hold reached it in its pipe read
	now := []Thread{opener, innocentMoved, other, abaOwn}
	kept, moved := heldSplit(cands, held, now)
	if len(kept) != 3 || hasPID(stuckPIDs(kept), 200) {
		t.Fatalf("kept %v", kept)
	}
	if len(moved) != 1 || moved[0] != innocent {
		t.Fatalf("moved %v", moved)
	}
	// A candidate that left its wait by itself, not held, is simply gone
	// (as before: it wasn't the opener, who can't move while paused).
	now = []Thread{opener, other, abaOwn}
	kept, moved = heldSplit(cands, map[[2]uint32]bool{key(opener): true}, now)
	if len(kept) != 3 || len(moved) != 0 {
		t.Fatalf("kept %v moved %v", kept, moved)
	}
}

// Once who woke is known: the one program that woke stays held (until its
// decision); every other is let go again. Nobody, or several, woke: all go.
// ABA itself is never held.
func TestKeepHeld(t *testing.T) {
	held := []Thread{opener, innocent, other}
	keep, resume := keepHeld(held, []uint32{100}, 7)
	if len(keep) != 1 || keep[0] != opener || len(resume) != 2 {
		t.Fatalf("keep %v resume %v", keep, resume)
	}
	for _, woke := range [][]uint32{nil, {100, 300}, {7}} {
		if keep, resume := keepHeld(held, woke, 7); len(keep) != 0 || len(resume) != 3 {
			t.Fatalf("woke %v: keep %v resume %v", woke, keep, resume)
		}
	}
}

// Who a paused opener was, read while it was paused, is there for a reader
// that exits right after (its starter still holding it: Windows then no
// longer says its program); not for a later program given the same number,
// and not after two minutes.
func TestSeenImage(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 28, 53, 0, time.UTC)
	old := seenNow
	seenNow = func() time.Time { return now }
	defer func() { seenNow = old }()
	remember(Identity{PID: 1196, Created: 111, Image: `C:\Windows\System32\certutil.exe`})
	if img, ok := SeenImage(1196, 111); !ok || img != `C:\Windows\System32\certutil.exe` {
		t.Fatalf("%q %v", img, ok)
	}
	if _, ok := SeenImage(1196, 0); !ok {
		t.Fatal("start time unknown: still the one seen")
	}
	if _, ok := SeenImage(1196, 222); ok {
		t.Fatal("a later program with the same number took the image")
	}
	now = now.Add(seenFor)
	if _, ok := SeenImage(1196, 111); ok {
		t.Fatal("kept past seenFor")
	}
	remember(Identity{PID: 5, Created: 1}) // no image: nothing to keep
	if _, ok := SeenImage(5, 0); ok {
		t.Fatal("kept an empty identity")
	}
}

func TestHeldRecordWholeOrNothing(t *testing.T) {
	ls := []heldLine{{PID: 10, TID: 11, Start: 1234}, {PID: 10, TID: 12, Start: 5678}}
	rec := formatHeld(ls)
	got, err := parseHeld(rec)
	if err != nil || len(got) != 2 || got[0] != ls[0] || got[1] != ls[1] {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"cut short":     rec[:len(rec)-6],
		"no end":        strings.TrimSuffix(rec, heldEnd+"\n"),
		"lost a line":   strings.Replace(rec, "10 12 5678\n", "", 1),
		"half a line":   strings.Replace(rec, "10 12 5678", "10 12", 1),
		"no head":       strings.SplitN(rec, "\n", 2)[1],
		"zero start":    strings.Replace(rec, "1234", "0", 1),
		"bytes damaged": strings.Replace(rec, "5678", "56\x0078", 1),
		"old form":      "10 11 1234\n",
	} {
		if got, err := parseHeld(bad); err == nil || got != nil {
			t.Errorf("%s: read %v, want nothing and an error", name, got)
		}
	}
}
