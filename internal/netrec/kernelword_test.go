package netrec

import (
	"testing"
	"time"
)

// Where the kernel's own starts say who made a process, nothing written to
// the start reports afterwards turns that into "unconfirmed": not one
// contradicting report, not a late one, not a flood of them, not one sent
// first but written later, not one written after the process ended, and
// not one about an earlier process with the same number. Where the kernel's
// record can't answer, a contradiction still leaves the link unconfirmed.
func TestKernelWordBeatsTheReports(t *testing.T) {
	const helper = 800
	for _, c := range []struct {
		name   string
		kernel bool // the kernel's own starts answer for the helper
		maker  uint32
		after  func(r *Record)
		unconf bool
	}{
		{"honest", true, 500, func(r *Record) {}, false},
		{"one contradicting report", true, 500, func(r *Record) {
			r.StartedFromAt(helper, 100, 100, at(12), cmdExe, 0, 0, at(12).Add(200*time.Millisecond))
		}, false},
		{"a late report", true, 500, func(r *Record) {
			r.StartedFromAt(helper, 100, 100, at(12), cmdExe, 0, 0, at(25))
		}, false},
		{"a flood", true, 500, func(r *Record) {
			for i := 0; i < 500; i++ {
				r.StartedFromAt(helper, 100+uint32(i%7), 100+uint32(i%7), at(12), cmdExe, 0, 0, at(12).Add(time.Duration(i+1)*time.Millisecond))
			}
		}, false},
		{"sent first, written later", true, 500, func(r *Record) {}, false}, // (see below: the forged one arrives first)
		{"after it ended", true, 500, func(r *Record) {
			r.Exited(helper, at(12), at(14))
			r.StartedFromAt(helper, 100, 100, at(12), cmdExe, 0, 0, at(20))
		}, false},
		{"about an earlier holder of its number", true, 500, func(r *Record) {
			r.StartedFromAt(helper, 100, 100, at(3), cmdExe, 0, 0, at(3))
		}, false},
		{"the kernel names another maker", true, 100, func(r *Record) {}, true},
		{"kernel off, contradicted", false, 0, func(r *Record) {
			r.StartedFromAt(helper, 100, 100, at(12), cmdExe, 0, 0, at(12).Add(200*time.Millisecond))
		}, true},
		{"kernel off, honest", false, 0, func(r *Record) {}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := originRecord(t)
			r.StartedFromAt(500, 100, 100, at(10), stealer, 0, 0, at(10))
			if c.name == "sent first, written later" {
				r.StartedFromAt(helper, 100, 100, at(12), cmdExe, 0, 0, at(12).Add(300*time.Millisecond))
			}
			r.StartedFromAt(helper, 500, 500, at(12), cmdExe, 0, 0, at(12).Add(time.Millisecond))
			if c.kernel {
				k := r.Kernel()
				k.Began(t0.Add(-24 * time.Hour))
				k.Started(500, 100, at(10))
				k.Started(helper, c.maker, at(12))
			}
			c.after(r)
			l := r.Lineage(helper, at(12), 3)
			if len(l) == 0 || l[0].PID != 500 || l[0].Unconfirmed != c.unconf {
				t.Fatalf("lineage %+v, want the stealer first, unconfirmed %v", l, c.unconf)
			}
			if _, _, _, confirmed, ok := r.Origin(helper, at(12)); !ok || confirmed == c.unconf {
				t.Fatalf("origin confirmed %v ok %v, want %v", confirmed, ok, !c.unconf)
			}
		})
	}
}
