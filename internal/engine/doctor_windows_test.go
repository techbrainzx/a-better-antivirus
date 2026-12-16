package engine

import (
	"strings"
	"testing"
)

// Round 2, 2026-12-14 (V03): ABA's own program is let go only as the
// service itself. A copy of aba.exe run as administrator, as `aba.exe
// doctor` or anything else, in the install folder or elsewhere, is judged
// like any program: doctor doesn't open baits while the service runs, and
// the bait upkeep the command line asks for is done by the service. (This
// replaces the late-identity pass for `aba.exe doctor`.)
func TestABACommandIsJudgedLikeAnyProgram(t *testing.T) {
	const pid = 6748
	for _, image := range []string{`C:\Users\bob\fixture\aba.exe`, `C:\Program Files\File Access Monitor\aba.exe`} {
		for _, args := range []string{" doctor", " doctor --fix", " bait replant chrome-profile"} {
			e, f := setup("balanced")
			e.cfg.InstantFreeze = true
			f.elevated[pid], f.images[pid], f.cmdlines[pid] = true, image, `"`+image+`"`+args
			if _, why := e.DecideInstantWhy(pid, chromeBait); strings.Contains(why, "ABA's own") {
				t.Fatalf("%s%s let go as ABA's own: %s", image, args, why)
			}
			e, f = setup("balanced")
			f.elevated[pid], f.images[pid], f.cmdlines[pid] = true, image, `"`+image+`"`+args
			e.HandleAccess(ev(pid, image, chromeBait, 1))
			if a := lastAlert(f); a == nil {
				t.Fatalf("%s%s reading a bait: no alert", image, args)
			}
		}
	}
}

// The service never freezes or tells about itself, whatever it opens.
func TestServiceNeverJudgesItself(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	self := e.SelfPID
	f.images[self] = `C:\Program Files\File Access Monitor\aba.exe`
	f.elevated[self] = true
	for _, b := range []string{desktopBait, chromeBait, discordBait, metamaskBait} {
		if ok, why := e.DecideInstantWhy(self, b); ok {
			t.Fatalf("the service froze itself opening %s: %s", b, why)
		}
		e.HandleAccess(ev(self, f.images[self], b, 1))
	}
	if len(f.saved) != 0 || len(f.suspended) != 0 {
		t.Fatalf("alerts %d, suspended %v", len(f.saved), f.suspended)
	}
}
