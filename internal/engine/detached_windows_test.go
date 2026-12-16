package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A stealer in Temp (pid 50) had started a Python worker through a cmd
// that exited (60): the worker (70) isn't in its tree. The record of
// process starts knows it's the stealer's: it's frozen with the catch, on
// the catch's frozen record (what "It's mine", "Kill it" and a service
// restart act on, by the alert), named in what ABA did and on the catch.
// Notepad++ the stealer opened (80), a signed installed app, is named and
// left running. (Run on Windows: the PC pass.)
func TestDetachedWorkerIsPartOfTheCatch(t *testing.T) {
	e, f := exitedWorld(t)
	const py = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
	const npp = `C:\Program Files\Notepad++\notepad++.exe`
	signed(f, npp, "Notepad++")
	f.images[50], f.images[70], f.images[80] = exStealer, py, npp
	f.created[50], f.created[70], f.created[80] = 5000, 7000, 8000
	now := time.Now()
	f.offspring = map[uint32][]Offspring{50: {
		{PID: 60, PPID: 50, Image: exCmd, Started: now.Add(-time.Minute), Exited: true, Depth: 1},
		{PID: 70, PPID: 60, Image: py, Started: now.Add(-time.Minute), CreateTime: 7000, Depth: 2},
		{PID: 80, PPID: 50, Image: npp, Started: now.Add(-time.Minute), CreateTime: 8000, Depth: 1},
	}}
	e.HandleAccess(ev(50, exStealer, exHome, 1))
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical {
		t.Fatalf("%+v", a)
	}
	if a.Detached == nil || len(a.Detached.Frozen) != 1 || a.Detached.Frozen[0].PID != 70 || len(a.Detached.Left) != 1 || a.Detached.Left[0].PID != 80 {
		t.Fatalf("detached: %+v", a.Detached)
	}
	onRecord := false
	for _, fp := range f.state.Frozen {
		if fp.PID == 70 {
			onRecord = fp.AlertID == a.ID && fp.CreateTime == 7000
		}
		if fp.PID == 80 {
			t.Fatalf("notepad++ frozen: %+v", f.state.Frozen)
		}
	}
	if !onRecord {
		t.Fatalf("the worker isn't on the catch's frozen record: %+v", f.state.Frozen)
	}
	if len(f.state.Pending) != 0 {
		t.Fatalf("left pending: %+v", f.state.Pending)
	}
	did := ""
	for _, x := range a.Actions {
		if x.Action == config.ActionFreeze {
			did = x.Detail
		}
	}
	if !strings.Contains(did, "python.exe (pid 70), started by it earlier") {
		t.Fatalf("freeze detail: %q", did)
	}
}
