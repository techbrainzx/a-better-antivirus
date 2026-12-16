package netrec

import (
	"testing"
	"time"
)

func offPIDs(l []Offspring) (all, running []uint32) {
	for _, o := range l {
		all = append(all, o.PID)
		if o.Running {
			running = append(running, o.PID)
		}
	}
	return
}

func samePIDs(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var lim = OffspringLimits{Depth: 6, Max: 64}

// A stealer's script double-forks a worker: the middle process exits at
// once, the worker is reparented to init. The record still knows it's the
// script's. A process that later gets the middle one's PID, and another of
// the same program started by someone else, are not.
func TestOffspringFindsADetachedWorker(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(1, 0, t0.Add(-time.Hour), "/sbin/init")
	r.Started(100, 1, t0.Add(-time.Hour), "/usr/bin/zsh")
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(60) }
	r.Started(200, 100, at(10), "/home/a/Downloads/grab.sh")
	r.Started(201, 200, at(11), "/usr/bin/bash")      // the fork in the middle
	r.Started(202, 201, at(11.1), "/usr/bin/python3") // the worker
	r.Exited(201, at(11), at(11.2))
	r.Started(300, 100, at(12), "/usr/bin/python3") // the person's own python, from the same terminal
	r.Started(201, 1, at(30), "/usr/bin/sleep")     // the PID used again
	got := r.Offspring(200, at(10), lim)
	all, running := offPIDs(got)
	if !samePIDs(all, []uint32{201, 202}) || !samePIDs(running, []uint32{202}) {
		t.Fatalf("offspring = %+v", got)
	}
	if got[1].PPID != 201 || got[1].Depth != 2 || got[0].Exit.IsZero() {
		t.Fatalf("worker = %+v", got[1])
	}
	// Depth one: only the middle process.
	if all, _ := offPIDs(r.Offspring(200, at(10), OffspringLimits{Depth: 1, Max: 64})); !samePIDs(all, []uint32{201}) {
		t.Fatalf("depth 1: %v", all)
	}
	// Asked about by the wrong start (a reused PID 200): nothing.
	if got := r.Offspring(200, at(40), lim); got != nil {
		t.Fatalf("a stranger's offspring: %+v", got)
	}
}

// Where the record lost reports, or began after the worker started, it
// can't be sure the worker is still the one it saw: it isn't listed as
// running. And a child heard to start after its "parent" exited is someone
// else's (the PID used again).
func TestOffspringOnlyWhereSure(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(60) }
	r.Started(200, 100, at(10), "/tmp/x")
	r.Started(202, 200, at(11), "/usr/bin/python3")
	r.Exited(200, at(10), at(12))
	r.Started(203, 200, at(20), "/usr/bin/curl") // after 200 exited: another 200's
	r.Lost(at(15), at(16), "dropped")
	got := r.Offspring(200, at(10), lim)
	all, running := offPIDs(got)
	if !samePIDs(all, []uint32{202}) || len(running) != 0 {
		t.Fatalf("offspring = %+v", got)
	}
}

// The cap holds.
func TestOffspringCap(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(60) }
	r.Started(200, 100, at(10), "/tmp/x")
	for i := uint32(0); i < 20; i++ {
		r.Started(1000+i, 200, at(11+float64(i)/10), "/usr/bin/sleep")
	}
	if got := r.Offspring(200, at(10), OffspringLimits{Depth: 6, Max: 5}); len(got) != 5 || got[0].PID != 1000 {
		t.Fatalf("capped = %+v", got)
	}
}

func TestOffspringUsesConfirmedCreator(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		want       uint32
	}{
		{"observed creator", `C:\Apps\starter.exe`, 2},
		{"system broker with identified requester", `C:\Windows\System32\wbem\WmiPrvSE.exe`, 1},
		{"unknown creator", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewWithClock(func() time.Time { return at(40) })
			r.Began(at(0), nil)
			r.Started(1, 0, at(1), `C:\Apps\named.exe`)
			if tc.path != "" {
				r.Started(2, 0, at(2), tc.path)
			}
			r.StartedFrom(3, 1, 2, at(8), `C:\Apps\child.exe`, 0, 0)
			r.StartedFrom(4, 3, 3, at(10), `C:\Apps\grandchild.exe`, 0, 0)
			for _, id := range []uint32{1, 2} {
				got := r.Offspring(id, at(float64(id)), lim)
				if id == tc.want {
					if len(got) != 2 || got[0].PPID != id || got[1].PPID != 3 {
						t.Fatalf("missing lineage %+v", got)
					}
				} else if len(got) != 0 {
					t.Fatalf("wrong attribution for %d: %+v", id, got)
				}
			}
		})
	}
}

func TestOffspringUnconfirmedWindowsParent(t *testing.T) {
	r := NewWithClock(func() time.Time { return at(10) })
	r.Began(at(0), nil)
	r.TellsCreators()
	r.Started(1, 0, at(1), "parent.exe")
	r.Started(2, 1, at(5), "preexisting.exe")
	if got := r.Offspring(1, at(1), lim); len(got) != 0 {
		t.Fatalf("unconfirmed parent: %+v", got)
	}
}
