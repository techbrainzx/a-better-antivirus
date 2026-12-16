package instant

import (
	"reflect"
	"testing"
)

// A fake sequence around the 10 s hold cap: the guard was armed at tick 100
// and woke at 110 (the open); 10 s later the cap lets go.
func TestCapBlame(t *testing.T) {
	const armed, tick, self = 100, 110, 4242
	opener := Thread{PID: 50, TID: 1, WaitTime: 109, CtxSwitches: 7}     // paused in this bait's open
	otherBait := Thread{PID: 60, TID: 2, WaitTime: 108, CtxSwitches: 3}  // paused in another bait's open: still paused
	oldWait := Thread{PID: 70, TID: 3, WaitTime: 20, CtxSwitches: 9}     // a long wait from before the guard was armed
	later := Thread{PID: 80, TID: 4, WaitTime: 400, CtxSwitches: 1}      // started waiting after the open
	abaOwn := Thread{PID: self, TID: 5, WaitTime: 110, CtxSwitches: 2}   // ABA's own thread
	busyPC := Thread{PID: 90, TID: 6, WaitTime: 110 - 6, CtxSwitches: 4} // the open, on a guard that woke late
	before := []Thread{opener, otherBait, oldWait, later, abaOwn}

	for _, c := range []struct {
		name   string
		before []Thread
		after  []Thread
		want   []uint32
	}{
		{"the opener woke when the cap let go", before, []Thread{otherBait, oldWait, later, abaOwn}, []uint32{50}},
		// (unrelated waits ending meanwhile don't count: before the guard, or after the open)
		{"waits that aren't this open end too", before, []Thread{otherBait, abaOwn}, []uint32{50}},
		{"another bait's opener woke in the same moment", before, []Thread{oldWait, later, abaOwn}, nil},
		{"nobody woke", before, before, nil},
		{"only ABA's own thread woke", before, []Thread{opener, otherBait, oldWait, later}, nil},
		{"the guard woke late (busy PC): still found", []Thread{busyPC, otherBait}, []Thread{otherBait}, []uint32{90}},
		{"a wait that only changed (same thread, new wait)", []Thread{opener}, []Thread{{PID: 50, TID: 1, WaitTime: 109, CtxSwitches: 8}}, []uint32{50}},
		{"the threads couldn't be listed before the cap let go", nil, []Thread{}, nil},
		{"...or after", before, nil, nil},
	} {
		if got := capBlame(c.before, c.after, tick, armed, self); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// the tick count wraps (every 49.7 days): still the same arithmetic
	w := Thread{PID: 51, TID: 1, WaitTime: 2, CtxSwitches: 1}
	if got := capBlame([]Thread{w}, []Thread{}, 3, 0xFFFFFFF0, self); !reflect.DeepEqual(got, []uint32{51}) {
		t.Errorf("across the wrap: %v", got)
	}
}
