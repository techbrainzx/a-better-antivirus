package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// F2 of the 2026-12-10 test night: a stealer started by double-click
// (Explorer is its parent) is frozen with what it started, and the walk up
// its launch chain stops at Explorer: the desktop is never frozen, nor
// what started Explorer (userinit, winlogon).
func TestDoubleClickedStealerNeverFreezesTheDesktop(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	stealer := `C:\Users\bob\Downloads\Discord_file.exe`
	exp := `C:\Windows\explorer.exe`
	f.images[500] = stealer
	f.images[300] = exp
	f.images[200] = `C:\Windows\System32\userinit.exe`
	f.sigs[exp] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.sigs[f.images[200]] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.parents[500] = []procinfo.Ancestor{{PID: 300, Image: exp}, {PID: 200, Image: f.images[200]}}
	e.HandleOpenOp(500, desktopBait, detect.OpRead, time.Now(), []uint32{500})
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("the stealer: %+v", a)
	}
	for _, p := range f.suspended {
		if p == 300 || p == 200 {
			t.Fatalf("froze the desktop's own process %d (%s): suspended %v", p, f.images[p], f.suspended)
		}
	}
	for _, b := range f.blocked {
		if b == exp {
			t.Fatalf("cut Explorer's internet: %v", f.blocked)
		}
	}
}
