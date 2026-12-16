package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

const bobSID = "S-1-5-21-1-2-3-1001"

func ownSetup(t *testing.T) (*Engine, *fakeOps, func(pid uint32, sid, path string)) {
	t.Helper()
	e, f := setup("balanced")
	e.cfg.User.SID = bobSID
	f.images[4000] = explorerExe
	signed(f, explorerExe, "Microsoft Windows")
	del := func(pid uint32, sid, path string) {
		a := ev(pid, f.images[pid], path, 0x10000)
		a.UserID = sid
		e.HandleAccess(a)
	}
	return e, f, del
}

func TestOwnDeleteInExplorerIsQuiet(t *testing.T) {
	e, f, del := ownSetup(t)
	del(4000, bobSID, desktopBait)
	a := only(f)
	if a == nil || a.Kind != alerts.KindDelete || a.Status != alerts.StatusNoted || len(a.Actions) != 0 {
		t.Fatalf("alert: %+v", a)
	}
	if len(f.desktop) != 0 {
		t.Fatalf("popups %v", f.desktop)
	}
	if !e.OwnDeleted("desktop-passwords") {
		t.Fatal("not on record as your own delete")
	}
	if e.OwnDeleted("desktop-passwords") {
		t.Fatal("still on record after the health check took it")
	}
}

// Several baits deleted that way (a program having Explorer empty your
// folders for it, say): told, and none is put back quietly.
func TestOwnDeleteOfSeveralBaitsIsTold(t *testing.T) {
	e, f, del := ownSetup(t)
	del(4000, bobSID, desktopBait)
	del(4000, bobSID, discordBait)
	if len(f.desktop) == 0 {
		t.Fatalf("a second bait deleted in Explorer: no popup (alerts %d)", len(f.saved))
	}
	if e.OwnDeleted("desktop-passwords") || e.OwnDeleted("discord") {
		t.Fatal("put back quietly after several baits went")
	}
	// The second one after the health check already put the first back: still
	// a second one.
	e, f, del = ownSetup(t)
	del(4000, bobSID, desktopBait)
	if !e.OwnDeleted("desktop-passwords") {
		t.Fatal("the first wasn't quiet")
	}
	f.images[4100] = explorerExe
	del(4100, bobSID, discordBait)
	if len(f.desktop) == 0 || e.OwnDeleted("discord") {
		t.Fatalf("a second bait after the first was put back: popups %v", f.desktop)
	}
	// The same from two Explorer processes.
	e, f, del = ownSetup(t)
	f.images[4100] = explorerExe
	del(4000, bobSID, desktopBait)
	del(4100, bobSID, discordBait)
	if len(f.desktop) == 0 || e.OwnDeleted("desktop-passwords") || e.OwnDeleted("discord") {
		t.Fatalf("two Explorer processes: popups %v", f.desktop)
	}
}

// Explorer moves a bait away (for a program, through its automation), then
// something reads the moved file: that read is a bait read (the service
// recognises the file by its identity: detect.Access.Alias), it's told, and
// the bait isn't put back quietly.
func TestReadOfAMovedBaitIsToldAndNotQuiet(t *testing.T) {
	e, f, del := ownSetup(t)
	del(4000, bobSID, desktopBait)
	stealer := `C:\Users\bob\AppData\Local\Temp\x.exe`
	f.images[5000] = stealer
	a := ev(5000, stealer, desktopBait, 1)
	a.Alias = `C:\Users\bob\AppData\Local\Temp\moved.txt`
	a.UserID = bobSID
	e.HandleAccess(a)
	if len(f.desktop) == 0 {
		t.Fatal("reading the moved bait wasn't told")
	}
	if e.OwnDeleted("desktop-passwords") {
		t.Fatal("put back quietly after its moved copy was read")
	}
}

// Not quiet: Explorer running as someone else, a bait recorded as another
// person's, a process that's gone (its ID may be someone else's now), a
// copy of Explorer elsewhere, an unsigned one.
func TestOwnDeleteOnlyForTheRealThing(t *testing.T) {
	e, f, del := ownSetup(t)
	del(4000, "S-1-5-21-1-2-3-1002", desktopBait)
	if len(f.desktop) != 1 || e.OwnDeleted("desktop-passwords") {
		t.Fatalf("another account's Explorer: popups %v", f.desktop)
	}

	e, f, del = ownSetup(t)
	e.baitOwners["desktop-passwords"] = "S-1-5-21-1-2-3-1002"
	del(4000, bobSID, desktopBait)
	if len(f.desktop) != 1 || e.OwnDeleted("desktop-passwords") {
		t.Fatalf("someone else's bait: popups %v", f.desktop)
	}

	e, f, del = ownSetup(t)
	f.gone[4000] = true
	del(4000, bobSID, desktopBait)
	if e.OwnDeleted("desktop-passwords") {
		t.Fatal("a process that's gone counted as the person's Explorer")
	}

	for _, c := range []struct{ image, signer string }{
		{`C:\Users\bob\Downloads\explorer.exe`, "Microsoft Windows"},
		{explorerExe, ""},
	} {
		e, f, del = ownSetup(t)
		f.images[4000] = c.image
		delete(f.sigs, explorerExe)
		if c.signer != "" {
			signed(f, c.image, c.signer)
		}
		del(4000, bobSID, desktopBait)
		if len(f.desktop) == 0 || e.OwnDeleted("desktop-passwords") {
			t.Fatalf("%s (signer %q) deleting a bait was quiet", c.image, c.signer)
		}
	}
}
