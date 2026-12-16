package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The judge's side of a flood (the engine is the same on every system; only
// Linux's watcher reports floods): a reader that was only a warning is
// critical once its process is marked, and a typed command isn't.
func TestFloodMarkDecidesAWarnedReader(t *testing.T) {
	app := `C:\Users\bob\AppData\Local\Programs\Some App\some.exe`
	read := func(flood bool) *alerts.Alert {
		e, f := setup("balanced")
		signed(f, app, "Some Maker Inc.")
		f.images[200] = app
		if flood {
			e.NoteFlood(200, "it opened 40 fake secrets at the same moment")
		}
		e.HandleAccess(ev(200, app, desktopBait, 1))
		return lastAlert(f)
	}
	if a := read(false); a == nil || a.Tier == config.TierCritical {
		t.Fatalf("a signed app reading one bait: %+v (want a warning)", a)
	}
	if a := read(true); a == nil || a.Tier != config.TierCritical || !a.Verdict.Evasion {
		t.Fatalf("after a flood: %+v", a)
	}
}
