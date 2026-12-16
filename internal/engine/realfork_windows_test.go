package engine

import (
	"testing"
	"time"
)

// LibreWolf's Windows build isn't signed: its own program counts as
// LibreWolf only in its own folder in Program Files while it keeps the
// gentle treatment for installed software (there for days, or put there
// by an installer). One that arrived a moment ago with nothing to show an
// installer put it there, or one in your own folders, is judged.
func TestLibreWolfUnsignedOwnProgramOnWindows(t *testing.T) {
	own := `C:\Program Files\LibreWolf\librewolf.exe`
	withBorn(t, map[string]time.Time{own: time.Now().Add(-40 * 24 * time.Hour)})
	e, ops, _ := realEngine(t, true)
	ops.images[425500] = own
	e.HandleRealRead(forkRead(t, "librewolf", 425500, own))
	if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
		t.Fatalf("LibreWolf installed long ago, reading its own data: suspended %v, alerts %d", ops.suspended, len(ops.alerts()))
	}

	withBorn(t, map[string]time.Time{own: time.Now().Add(-2 * time.Minute)})
	e, ops, _ = realEngine(t, true)
	ops.images[425501] = own
	e.HandleRealRead(forkRead(t, "librewolf", 425501, own))
	if !ops.frozen(425501) {
		t.Fatalf("an unsigned librewolf.exe that arrived in Program Files a moment ago: not frozen; calls %v", ops.calls)
	}

	named := `C:\Users\bob\Downloads\LibreWolf\librewolf.exe`
	e, ops, _ = realEngine(t, true)
	ops.images[425502] = named
	e.HandleRealRead(forkRead(t, "librewolf", 425502, named))
	if !ops.frozen(425502) {
		t.Fatalf("librewolf.exe in Downloads: not frozen; calls %v", ops.calls)
	}
}
