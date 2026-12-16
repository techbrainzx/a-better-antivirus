package engine

import (
	"strings"
	"testing"
)

const installedApp = `C:\Program Files\File Access Monitor\aba-app.exe`

// The final Windows run (2026-12-15): the desktop app the service opened
// for an alert, elevated, was heard opening the baits just caught, judged
// each time ("judged as warn") and once frozen as "Possible stealer:
// aba-app.exe opened your bait" before the blocklist's "fingerprint of
// ABA's own program" let it go. A program the service started and
// registered (own.go: by its process number and start time) is ABA itself
// at a bait too, as it is at your real data: never judged, frozen or told.
func TestAProgramTheServiceRegisteredIsABAAtABait(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	const app = 5100
	f.images[app] = installedApp
	f.elevated[app] = true
	e.RegisterOwn(app, f.CreateTime(app))
	if ok, why := e.DecideInstantWhy(app, desktopBait); ok || !strings.Contains(why, "ABA itself") {
		t.Fatalf("the registered app at a bait: freeze=%v (%s)", ok, why)
	}
	e.HandleAccess(ev(app, installedApp, desktopBait, 1))
	e.HandleAccess(ev(app, installedApp, discordBait, 1))
	if len(f.saved) != 0 || len(f.suspended) != 0 || len(f.blocked) != 0 {
		t.Fatalf("the registered app was judged: alerts %d, suspended %v, blocked %v", len(f.saved), f.suspended, f.blocked)
	}
}

// What stays: the same installed file started by anything else is judged
// like any program (the pass is the process, never the file: a program of
// yours can start ABA's app and put its own code in it), and a copy of
// ABA's program elsewhere is frozen at once (line 5: tools\aba.exe).
func TestTheSameFileNotStartedByTheServiceIsJudged(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	const other = 5101
	f.images[other] = installedApp
	if _, why := e.DecideInstantWhy(other, desktopBait); strings.Contains(why, "ABA itself") {
		t.Fatalf("an unregistered aba-app.exe was let go as ABA itself: %s", why)
	}
	e.HandleAccess(ev(other, installedApp, desktopBait, 1))
	if len(f.saved) == 0 {
		t.Fatal("an unregistered aba-app.exe at a bait: nothing said")
	}
	// A registered process number reused by another start isn't ABA's.
	const reused = 5102
	f.images[reused] = installedApp
	e.RegisterOwn(reused, f.CreateTime(reused)+1)
	if _, why := e.DecideInstantWhy(reused, desktopBait); strings.Contains(why, "ABA itself") {
		t.Fatalf("a reused process number was let go as ABA itself: %s", why)
	}

	e, f = setup("balanced")
	e.cfg.InstantFreeze = true
	const cp = 5103
	tools := `C:\Users\bob\tools\aba.exe`
	f.images[cp] = tools
	if !e.DecideInstant(cp, desktopBait) {
		t.Fatal("a copy of ABA's program in tools\\ reading a bait: not frozen at once")
	}
}
