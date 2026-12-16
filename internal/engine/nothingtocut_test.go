package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// nothingRunsOps is a Mac where nothing runs the program the catch cuts
// off: it had finished (netguard.BlockProgram: config.ErrNothingToCut).
type nothingRunsOps struct{ *realOps }

func (nothingRunsOps) BlockProgram(string) error { return config.ErrNothingToCut }

// Mac night 2026-12-10: an unsigned program had cat read a bait and quit;
// the card said "Cut off." and offered "Kill it" and "Unfreeze once", and
// Home said "Something is cut off", though nothing ran its file and a Mac
// doesn't cut a file (a later start isn't cut). No cut was made: none is
// recorded, claimed or waited on. Where the cut is made, it's as before.
func TestNothingToCutIsNoCut(t *testing.T) {
	for _, running := range []bool{false, true} {
		e, o, own, bait := typedWindowEngine(t)
		if !running {
			e.Ops = nothingRunsOps{o}
		}
		const pid = 4041
		o.images[pid] = own
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: own, Created: o.CreateTime(pid)})
		as := o.alerts()
		if len(as) != 1 || as[0].Tier != config.TierCritical {
			t.Fatalf("running %v: alerts %s", running, alertWords(as))
		}
		a := as[0]
		cut := false
		for _, x := range a.Actions {
			cut = cut || x.Action == config.ActionBlockProgram
		}
		if cut != running || o.state.IsBlocked(own) != running {
			t.Fatalf("running %v: cut recorded %v, in state %v (%+v)", running, cut, o.state.IsBlocked(own), a.Actions)
		}
		if !running {
			// (frozen in this fake: the answers are for what's frozen, not a cut)
			o.state.Frozen = nil
			if bs := alerts.Answers(a, o.state); len(bs) != 1 || bs[0] != "trust" {
				t.Errorf("answers %v, want only It's mine", bs)
			}
		}
	}
}
