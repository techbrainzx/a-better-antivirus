package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Security review 2026-12-14, U01: a bait read while the instant guards
// were paused (a slow PC) by a program nothing vouches for is critical, not
// a warning; outside the pause it is judged as before.
func TestReadWhileGuardsPausedIsStrict(t *testing.T) {
	app := `C:\Users\bob\AppData\Local\Programs\Some App\some.exe`
	read := func(paused bool) *alerts.Alert {
		e, f := setup("balanced")
		signed(f, app, "Some Maker Inc.")
		f.images[200] = app
		a := ev(200, app, desktopBait, 1)
		if paused {
			e.NoteGuardsDegraded(a.Time.Add(-10*time.Second), a.Time.Add(35*time.Second), "ABA's instant freeze was paused on a slow PC")
		} else {
			e.NoteGuardsDegraded(a.Time.Add(-2*time.Hour), a.Time.Add(-time.Hour), "ABA's instant freeze was paused on a slow PC")
		}
		e.HandleAccess(a)
		return lastAlert(f)
	}
	if a := read(false); a == nil || a.Tier == config.TierCritical {
		t.Fatalf("a signed app reading one bait outside a pause: %+v (want a warning)", a)
	}
	a := read(true)
	if a == nil || a.Tier != config.TierCritical || !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "instant freeze was paused") {
		t.Fatalf("during a pause: %+v", a)
	}
}

// Mac re-check 2026-12-15, row 2: once ABA has said "Discord is installed:
// retiring its decoy", the real Discord reading that decoy again while file
// events were being dropped is not a catch. Another program reading it, or
// Discord reading another bait, in that window still is; and before ABA
// decided anything, the blind-window rule stands as it was.
func TestRetiringDecoyReadWhileBlindIsNotACatch(t *testing.T) {
	discord := `C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe`
	decoy := `C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb`
	other := `C:\Users\bob\AppData\Local\Programs\Some App\some.exe`
	byPID := func(f *fakeOps, pid uint32) *alerts.Alert {
		for _, a := range f.saved {
			if a.Process.PID == pid {
				return a
			}
		}
		return nil
	}
	blind := func(e *Engine) {
		now := time.Now()
		e.NoteGuardsDegraded(now.Add(-10*time.Second), now.Add(2*time.Minute), "events about files were being dropped")
	}

	e, f := setup("balanced")
	signed(f, discord, "Discord Inc.")
	signed(f, other, "Some Maker Inc.")
	f.images[400], f.images[401], f.images[402], f.images[500] = discord, discord, discord, other
	e.HandleAccess(ev(400, discord, decoy, 1))
	if a := byPID(f, 400); a == nil || a.Kind != alerts.KindDecoyRetired || len(f.retired) != 1 {
		t.Fatalf("first read: %+v retired=%v", a, f.retired)
	}
	blind(e)
	e.HandleAccess(ev(401, discord, decoy, 1))
	if a := byPID(f, 401); a != nil && (a.Tier == config.TierCritical || len(a.Actions) != 0) {
		t.Fatalf("the real Discord re-reading the decoy being retired, in a blind window: %+v %q", a, a.Verdict.Reasons)
	}
	if len(f.state.Frozen) != 0 {
		t.Fatalf("frozen: %v", f.state.Frozen)
	}
	e.HandleAccess(ev(500, other, decoy, 1))
	if a := byPID(f, 500); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("another program reading the decoy in the blind window: %+v", a)
	}
	e.HandleAccess(ev(402, discord, desktopBait, 1))
	if a := byPID(f, 402); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("Discord reading another bait in the blind window: %+v", a)
	}

	// No decision yet: the blind-window rule as before (narrow by design).
	e2, f2 := setup("balanced")
	signed(f2, discord, "Discord Inc.")
	f2.images[410] = discord
	blind(e2)
	e2.HandleAccess(ev(410, discord, decoy, 1))
	if a := byPID(f2, 410); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("first read in a blind window, nothing decided yet: %+v", a)
	}
}
