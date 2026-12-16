package engine

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	notepadApp = `C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2410.21.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe`
	notepadWin = `C:\Windows\System32\notepad.exe`
)

// Notepad and your password list is you reading a file: a note. Notepad and
// a wallet is something running inside Notepad: a loud warning, not a
// freeze. Then a chat app's login within the minute: frozen though it's a
// signed Microsoft program. (With the password list, that's three apps'
// data within 2 minutes too: the older sweep rule, which still applies and
// is weighed first, says so. Without it, see TestKindSweepWithoutYourFiles.)
//
// Round 2, 2026-12-14: that's for Notepad let run today. Otherwise the
// wallet is past its one look (the password list), held: see budget.go.
func TestNotepadByWhatItTouched(t *testing.T) {
	e, f := setup("balanced")
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2000] = notepadApp
	e.HandleAccess(ev(2000, notepadApp, desktopBait, 1))
	e.HandleAccess(ev(2000, notepadApp, metamaskBait, 1))
	if w := lastAlert(f); w.Tier != config.TierCritical || w.Verdict.Budget == nil {
		t.Fatalf("the password list, then a wallet: %+v", w)
	}

	e, f = setup("balanced")
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2000] = notepadApp
	letRun(e, f, 2000)

	e.HandleAccess(ev(2000, notepadApp, desktopBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierInfo || len(f.desktop) != 0 || !strings.Contains(a.Summary, "Notepad is a text editor") {
		t.Fatalf("Notepad and the password list: %+v (told %v)", a, f.desktop)
	}

	e.HandleAccess(ev(2000, notepadApp, metamaskBait, 1))
	w := lastAlert(f)
	if w.Tier != config.TierWarn || !w.Verdict.Unusual || len(f.suspended) != 0 || len(f.desktop) != 1 ||
		w.Title != "Notepad read metamask data: it has no reason to" || !strings.Contains(w.Summary, "Notepad has no reason to: this is often malware running inside a normal program") {
		t.Fatalf("Notepad and a wallet: %+v (suspended %v, told %v)", w, f.suspended, f.desktop)
	}

	e.HandleAccess(ev(2000, notepadApp, discordBait, 1))
	c := lastAlert(f)
	if c.Tier != config.TierCritical || len(c.Verdict.Swept) != 3 || !c.Did(config.ActionFreeze) || !strings.Contains(c.Summary, "3 different apps") {
		t.Fatalf("a wallet, then Discord: %+v", c)
	}
}

// A wallet, then Discord's login, in Notepad, with no other read: two
// unrelated kinds of secrets within the minute, a sweep of kinds.
func TestKindSweepWithoutYourFiles(t *testing.T) {
	e, f := setup("balanced")
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2010] = notepadApp
	e.HandleAccess(ev(2010, notepadApp, metamaskBait, 1))
	if w := lastAlert(f); w == nil || w.Tier != config.TierWarn || len(f.suspended) != 0 {
		t.Fatalf("Notepad and a wallet: %+v (suspended %v)", w, f.suspended)
	}
	e.HandleAccess(ev(2010, notepadApp, discordBait, 1))
	c := lastAlert(f)
	if c.Tier != config.TierCritical || len(c.Verdict.Swept) != 2 || !c.Did(config.ActionFreeze) ||
		!strings.Contains(c.Summary, "unrelated kinds of secrets") {
		t.Fatalf("a wallet, then Discord: %+v", c)
	}
}

// The same, decided inside the open (instant freeze).
func TestNotepadByWhatItTouchedInstantly(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2100] = notepadApp
	// (Round 2: past its one look, held; let run today, as before.)
	if e.DecideInstant(2100, desktopBait) || !e.DecideInstant(2100, metamaskBait) {
		t.Fatal("the password list, then a wallet: not held at the wallet")
	}
	e, f = setup("balanced")
	e.cfg.InstantFreeze = true
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2100] = notepadApp
	letRun(e, f, 2100)
	if ok, why := e.DecideInstantWhy(2100, desktopBait); ok {
		t.Fatalf("the password list: %s", why)
	}
	if ok, why := e.DecideInstantWhy(2100, metamaskBait); ok {
		t.Fatalf("one wallet is a warning, not a freeze: %s", why)
	}
	if ok, why := e.DecideInstantWhy(2100, discordBait); !ok {
		t.Fatalf("a wallet, then Discord: %s", why)
	}
	// Two of your own files (the password list, ~/.aws) aren't unrelated.
	e, f = setup("balanced")
	e.cfg.InstantFreeze = true
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2101] = notepadApp
	letRun(e, f, 2101)
	if e.DecideInstant(2101, desktopBait) || e.DecideInstant(2101, awsBait) {
		t.Fatal("your password list and ~/.aws are both your own files")
	}
}

// A wallet, then Discord's login a long while later: no sweep.
func TestKindsFarApartAreNoSweep(t *testing.T) {
	e, f := setup("balanced")
	signed(f, notepadApp, "Microsoft Corporation")
	f.images[2200] = notepadApp
	letRun(e, f, 2200) // (the kinds rule's; otherwise held as its second bait today: budget.go)
	e.HandleAccess(ev(2200, notepadApp, metamaskBait, 1))
	e.mu.Lock()
	for u := range e.touched[2200].baits {
		e.touched[2200].baits[u] = time.Now().Add(-90 * time.Second)
	}
	delete(e.incidents, 2200) // (judged anew, not a line in that alert)
	e.mu.Unlock()
	e.HandleAccess(ev(2200, notepadApp, discordBait, 1))
	for _, a := range f.saved {
		if a.Tier == config.TierCritical || len(f.suspended) != 0 {
			t.Fatalf("90 seconds apart: %+v", a)
		}
	}
}

// Edge reads the password list on your Desktop a minute after it starts
// (issue #35): a note, and no part of a sweep of kinds. (Round 2,
// 2026-12-14: it is its one look today, so a wallet after it is held.)
func TestEdgeDesktopScanStaysQuiet(t *testing.T) {
	e, f := setup("balanced")
	f.images[3000] = edgeExe
	signed(f, edgeExe, "Microsoft Corporation")
	e.HandleAccess(ev(3000, edgeExe, desktopBait, 1))
	if a := only(f); a == nil || a.Tier != config.TierInfo || len(f.desktop) != 0 {
		t.Fatalf("Edge on the Desktop: %+v", a)
	}
	e.HandleAccess(ev(3000, edgeExe, metamaskBait, 1))
	if a := lastAlert(f); a.Tier != config.TierCritical || a.Verdict.Budget == nil {
		t.Fatalf("Edge and a wallet, after the Desktop: %+v (suspended %v)", a, f.suspended)
	}
}

// You double-click passwords.txt in File Explorer; it opens in Notepad.
func TestYouOpenedYourOwnBait(t *testing.T) {
	e, f := setup("balanced")
	signed(f, notepadWin, "Microsoft Windows")
	signed(f, explorerExe, "Microsoft Windows")
	f.images[2300], f.images[4410] = notepadWin, explorerExe
	f.cmdlines[2300] = `"C:\Windows\system32\NOTEPAD.EXE" C:\Users\bob\Desktop\passwords.txt`
	f.parents[2300] = []procinfo.Ancestor{{PID: 4410, Image: explorerExe, CreateTime: 1}}
	e.HandleAccess(ev(2300, notepadWin, desktopBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierInfo || !a.Verdict.Yours || len(f.desktop) != 0 ||
		a.Title != "You opened passwords.txt in Notepad" ||
		a.Summary != "You opened passwords.txt in Notepad yourself (from File Explorer). That's fine: it's a fake file ABA keeps as a trap, and nothing in it is real" {
		t.Fatalf("%+v (told %v)", a, f.desktop)
	}
}

// Explorer is never frozen (Windows' desktop goes down with it): going
// through two unrelated kinds of secrets, it's a loud alert instead.
func TestKindSweepByExplorerIsALoudAlert(t *testing.T) {
	e, f := setup("balanced")
	signed(f, explorerExe, "Microsoft Windows")
	e.HandleAccess(ev(4410, explorerExe, desktopBait, 1))
	e.HandleAccess(ev(4410, explorerExe, discordBait, 1))
	a := lastAlert(f)
	if a.Tier != config.TierCritical || len(a.Verdict.Swept) != 2 || len(f.suspended) != 0 || !slices.Contains(f.desktop, a.ID) {
		t.Fatalf("%+v (suspended %v, told %v)", a, f.suspended, f.desktop)
	}
}
