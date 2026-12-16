package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A tool that read a bait and quit, started (the record's start reports
// say) by an unsigned program that had quit too: when the kernel's own
// record of process starts doesn't confirm that, or wasn't running, the
// read is still critical, but that program is only named: not shown as
// the catch, not cut off, its running copies not frozen. Confirmed: as
// before (TestExitedStarterIsTheCatch, TestExitedStarterCopiesAreFrozen).
func TestReportOnlyLauncherIsOnlyNamed(t *testing.T) {
	for _, c := range []struct {
		name      string
		confirmed bool
		kernel    bool
		want      string
	}{
		{"confirmed", true, true, ""},
		{"unconfirmed", false, true, "doesn't confirm it"},
		{"kernel off", false, false, "wasn't running"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := exitedWorld(t)
			if !c.kernel {
				e.Ops = kernelOffOps{f}
			}
			f.gone[50], f.gone[60], f.gone[70] = true, true, true
			f.starts[70] = procinfo.Ancestor{CreateTime: exStart, Image: exCat}
			f.lineage[70] = []procinfo.Ancestor{
				{PID: 60, Image: exCmd, CreateTime: exStart - 10, Exited: true, Unconfirmed: !c.confirmed},
				{PID: 50, Image: exStealer, CreateTime: exStart - 20, Exited: true, Unconfirmed: !c.confirmed}}
			f.running[exStealer] = []uint32{80}
			e.HandleAccess(ev(70, exCat, exHome, 1))
			a := lastAlert(f)
			if a == nil || a.Tier != config.TierCritical {
				t.Fatalf("%+v", a)
			}
			r := strings.Join(a.Verdict.Reasons, "|")
			if c.confirmed {
				if a.Process.Image != exStealer || !hasPID(f.suspended, 80) || !hasString(f.blocked, exStealer) || strings.Contains(r, "unconfirmed") {
					t.Fatalf("confirmed: want the starter caught: process %+v suspended %v blocked %v reasons %v", a.Process, f.suspended, f.blocked, a.Verdict.Reasons)
				}
				return
			}
			if a.Process != nil && a.Process.Image == exStealer {
				t.Fatalf("the unconfirmed starter is shown as the catch: %+v", a.Process)
			}
			if hasPID(f.suspended, 80) || hasString(f.blocked, exStealer) {
				t.Fatalf("the unconfirmed starter acted on: suspended %v blocked %v", f.suspended, f.blocked)
			}
			for _, b := range f.state.Blocked {
				if b.Path == exStealer {
					t.Fatalf("blocklisted: %+v", f.state.Blocked)
				}
			}
			if !strings.Contains(r, "unconfirmed") || !strings.Contains(r, "stealer.exe (pid 50)") || !strings.Contains(r, c.want) || !strings.Contains(r, "nothing was done to it") {
				t.Fatalf("reasons: %v", a.Verdict.Reasons)
			}
		})
	}
}

// A runtime still running, started by an unsigned program that runs too,
// where only the record names that program: the runtime is frozen (it
// read the bait), the program isn't.
func TestReportOnlyRunningLauncherIsNotFrozen(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		bigo  = `C:\Users\bob\AppData\Local\Programs\m14i33\BigoApp.exe`
	)
	for _, confirmed := range []bool{true, false} {
		e, f := setup("balanced")
		signed(f, javaw, "Eclipse Foundation")
		f.images[2400] = javaw
		f.cmdlines[2400] = javaw + ` -jar C:\Users\bob\AppData\Local\java\app.jar`
		f.images[5820], f.created = bigo, map[uint32]int64{5820: 5}
		f.lineage[2400] = []procinfo.Ancestor{{PID: 5820, Image: bigo, CreateTime: 5, Unconfirmed: !confirmed}}
		e.HandleOpen(2400, chromeBait, time.Now(), []uint32{2400})
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
			t.Fatalf("confirmed %v: the runtime must be caught: %+v suspended %v", confirmed, a, f.suspended)
		}
		if got := hasPID(f.suspended, 5820); got != confirmed {
			t.Fatalf("confirmed %v: BigoApp frozen %v (%v)", confirmed, got, f.suspended)
		}
		if got := hasString(f.blocked, bigo); got != confirmed {
			t.Fatalf("confirmed %v: BigoApp cut off %v (%v)", confirmed, got, f.blocked)
		}
	}
}

// A copy tool that finished: what started it (what a backup rule, "It's
// mine", is matched by) is never a program only the start reports name.
func TestGoneCopyStarterOnlyTheReportsNameIsNotTheBackup(t *testing.T) {
	const (
		robocopy = `C:\Windows\System32\Robocopy.exe`
		backup   = `C:\Users\bob\Tools\nightly-backup.exe`
	)
	for _, confirmed := range []bool{true, false} {
		e, f := setup("balanced")
		f.gone[900] = true
		f.lineage[900] = []procinfo.Ancestor{{PID: 800, Image: backup, CreateTime: 5, Exited: true, Unconfirmed: !confirmed}}
		got, _ := e.goneStarter(900, robocopy, 50)
		if (got == backup) != confirmed {
			t.Fatalf("confirmed %v: starter %q", confirmed, got)
		}
	}
}
