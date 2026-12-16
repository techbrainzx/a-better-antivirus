package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The owner's case (v0.12.3): T3 Code had Git's bash search the home
// folder. The bash had exited (a search lasts milliseconds) when Windows'
// event log reported its read, so ABA couldn't see what started it: a
// critical "Possible stealer" alert, a failed freeze, and Git's bash cut
// off from the internet. Now ABA's record of process starts says which
// process it was and what started it.
const (
	exT3       = `C:\Users\bob\AppData\Local\Programs\T3 Code (Beta)\T3 Code (Beta).exe`
	exExplorer = `C:\Windows\explorer.exe`
	exCmd      = `C:\Windows\System32\cmd.exe`
	exBash     = `C:\Program Files\Git\usr\bin\bash.exe`
	exCat      = `C:\Program Files\Git\usr\bin\cat.exe`
	exStealer  = `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	exHome     = `C:\Users\bob\accounts and passwords.txt`
	// exStart is when the exited reader started, as the record saw it (a
	// FILETIME: 2026-12-06).
	exStart int64 = 134094528000000000
)

// exitedState is the baits of exitedWorld: every test bait, and one in the
// home folder.
func exitedState() *config.State {
	st := stateWithAll()
	st.Baits["home-passwords"] = &config.BaitState{ID: "home-passwords", Name: "accounts and passwords.txt in your home folder", Files: []config.BaitFile{{Path: exHome, Audit: true}}}
	return st
}

func exitedWorld(t *testing.T) (*Engine, *fakeOps) {
	t.Helper()
	e, f := setup("balanced")
	e.Configure(e.cfg, exitedState())
	signed(f, exT3, "T3 Tools Inc")
	signed(f, exExplorer, "Microsoft Corporation")
	signed(f, exCmd, "Microsoft Corporation")
	e.classifier.Product = func(img string) string {
		if img == exT3 {
			return "T3 Code (Beta)"
		}
		return ""
	}
	e.classifier.Environ = func(uint32) []string { return nil }
	f.starts = map[uint32]procinfo.Ancestor{}
	f.created = map[uint32]int64{}
	return e, f
}

func TestExitedCommandOfAnAgentIsTheAgentAtWork(t *testing.T) {
	e, f := exitedWorld(t)
	// T3 Code (pid 20, started from Explorer, pid 10) ran Git's bash (pid
	// 31100), which read the bait and exited.
	f.images[20], f.images[10] = exT3, exExplorer
	f.cmdlines[20] = `"` + exT3 + `"`
	f.parents[20] = []procinfo.Ancestor{{PID: 10, Image: exExplorer, CreateTime: 1}}
	f.gone[31100] = true
	f.starts[31100] = procinfo.Ancestor{CreateTime: exStart, Image: exBash}
	f.lineage[31100] = []procinfo.Ancestor{{PID: 20, Image: exT3, CreateTime: 1}, {PID: 10, Image: exExplorer, CreateTime: 1}}
	e.HandleAccess(ev(31100, exBash, exHome, 1))
	// It's put down to the agent (from the record), not judged as an
	// unknown program; but a script host reading a password list outside a
	// project isn't covered by the agent's trust since S04 (round 2), so
	// it's judged like any program.
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical {
		t.Fatalf("%+v", a)
	}
	why := strings.Join(a.Verdict.Reasons, " ")
	if !strings.Contains(why, "started by T3 Code (a coding agent)") || !strings.Contains(why, "had finished before ABA looked") {
		t.Errorf("reasons: %q", a.Verdict.Reasons)
	}
}

// Without the record (it's switched off, or it didn't hear the start), the
// same read is judged as before: Git's bash, a script host, critical.
func TestExitedCommandWithoutTheRecordIsAsBefore(t *testing.T) {
	e, f := exitedWorld(t)
	f.gone[31100] = true
	e.HandleAccess(ev(31100, exBash, exHome, 1))
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || a.Verdict.Agent != "" {
		t.Fatalf("%+v", a)
	}
}

// A stealer in Temp has a script run Git's cat on the bait; cat and the
// script's cmd have exited when the event log reports the read. What
// started them is in the record: the read is critical, and the stealer,
// still running, is frozen and cut off. Nothing is done to the cat's PID.
func TestExitedGitToolOfAStealerFreezesTheStealer(t *testing.T) {
	e, f := exitedWorld(t)
	f.images[50] = exStealer
	f.gone[60], f.gone[70] = true, true
	f.starts[70] = procinfo.Ancestor{CreateTime: exStart, Image: exCat}
	f.lineage[70] = []procinfo.Ancestor{{PID: 60, Image: exCmd, CreateTime: exStart - 10, Exited: true}, {PID: 50, Image: exStealer, CreateTime: 1}}
	e.HandleAccess(ev(70, exCat, exHome, 1))
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || !strings.Contains(a.Verdict.Reasons[0], "stealer.exe") {
		t.Fatalf("%+v", a)
	}
	if hasPID(f.suspended, 70) || !hasPID(f.suspended, 50) {
		t.Fatalf("suspended %v", f.suspended)
	}
	if !a.Did(config.ActionFreeze) || !a.Did(config.ActionBlockProgram) {
		t.Fatalf("actions %+v", a.Actions)
	}
	blocked := strings.Join(f.blocked, "|")
	if !strings.Contains(blocked, exStealer) {
		t.Fatalf("blocked %v", f.blocked)
	}
	// The stealer runs on: it is the catch (exitedstarter.go), cat what it
	// opened the bait with.
	if p := a.Process; p.Image != exStealer || p.PID != 50 || p.Exited || p.Opener != exCat {
		t.Fatalf("the alert's program: %+v", p)
	}
}

// What's blocked for an alert about a reader that had exited is on record
// under that alert, which is what "It's mine" (respond.Resume) lifts.
func TestExitedReadersBlockIsTheAlerts(t *testing.T) {
	e, f := exitedWorld(t)
	f.images[50] = exStealer
	f.gone[70] = true
	f.starts[70] = procinfo.Ancestor{CreateTime: exStart, Image: exCat}
	f.lineage[70] = []procinfo.Ancestor{{PID: 50, Image: exStealer, CreateTime: 1}}
	e.HandleAccess(ev(70, exCat, exHome, 1))
	a := lastAlert(f)
	if a == nil || len(f.state.Blocked) == 0 {
		t.Fatalf("alert %+v, blocked %+v", a, f.state.Blocked)
	}
	for _, b := range f.state.Blocked {
		if b.AlertID != a.ID {
			t.Fatalf("block %+v isn't the alert's (%s)", b, a.ID)
		}
	}
}

// Git's tools look at a file (its permissions) right before they read it,
// and that read gets past the instant guard: the look is judged as the
// read. A stealer's cat is frozen at the look; one typed at a terminal, or
// a program that isn't Git's, isn't.
func TestLookByGitToolIsJudgedAsTheRead(t *testing.T) {
	const (
		mintty  = `C:\Program Files\Git\usr\bin\mintty.exe`
		notepad = `C:\Users\bob\AppData\Local\Temp\x\notepad.exe`
	)
	e, f := exitedWorld(t)
	e.cfg.InstantFreeze = true
	f.images[70], f.images[60], f.images[50] = exCat, exCmd, exStealer
	f.cmdlines[70], f.cmdlines[60] = `cat x`, `cmd /c run.bat`
	f.parents[70] = []procinfo.Ancestor{{PID: 60, Image: exCmd, CreateTime: 1}, {PID: 50, Image: exStealer, CreateTime: 1}}
	if ok, why := e.DecideLookWhy(70, exHome); !ok {
		t.Fatalf("a stealer's cat let through at its look: %s", why)
	}

	e, f = exitedWorld(t)
	e.cfg.InstantFreeze = true
	f.images[80], f.images[81], f.images[82] = exCat, exBash, mintty
	f.cmdlines[80], f.cmdlines[81] = `cat x`, `/usr/bin/bash --login -i`
	f.parents[80] = []procinfo.Ancestor{{PID: 81, Image: exBash, CreateTime: 1}, {PID: 82, Image: mintty, CreateTime: 1}}
	if ok, why := e.DecideLookWhy(80, exHome); ok {
		t.Fatalf("cat typed at a terminal frozen at its look: %s", why)
	}

	f.images[90] = notepad
	if ok, why := e.DecideLookWhy(90, exHome); ok {
		t.Fatalf("a program that isn't Git's frozen at a look: %s", why)
	}
	if len(f.suspended) != 0 {
		t.Fatalf("suspended %v", f.suspended)
	}
}

// The same, and the stealer had exited too (Mac night 2026-12-10, the
// Windows side of it): the alert is about the stealer, from the record,
// not Git's cat: its file, its signature, "Not mine" on it; cat is only
// what it opened the bait with. Nothing is done to any PID.
func TestExitedStarterIsTheCatch(t *testing.T) {
	e, f := exitedWorld(t)
	const stealerStart = exStart - 20
	f.gone[50], f.gone[60], f.gone[70] = true, true, true
	f.starts[70] = procinfo.Ancestor{CreateTime: exStart, Image: exCat}
	f.lineage[70] = []procinfo.Ancestor{{PID: 60, Image: exCmd, CreateTime: exStart - 10, Exited: true}, {PID: 50, Image: exStealer, CreateTime: stealerStart, Exited: true}}
	e.HandleAccess(ev(70, exCat, exHome, 1))
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || !strings.Contains(a.Verdict.Reasons[0], "stealer.exe") {
		t.Fatalf("%+v", a)
	}
	p := a.Process
	if p.Image != exStealer || p.Opener != exCat || p.PID != 0 || !p.Exited || p.Signature.Valid {
		t.Fatalf("the alert's program: %+v", p)
	}
	if a.ShownName() != "stealer.exe" || !strings.Contains(a.Title, "stealer.exe") || strings.Contains(a.Title, "cat.exe") {
		t.Fatalf("named %q, title %q", a.ShownName(), a.Title)
	}
	if len(a.Verdict.Reasons) < 2 || !strings.HasPrefix(a.Verdict.Reasons[1], "stealer.exe: ") {
		t.Fatalf("reasons %q", a.Verdict.Reasons)
	}
	if hasPID(f.suspended, 70) || hasPID(f.suspended, 50) || hasPID(f.suspended, 60) || len(f.killed) != 0 {
		t.Fatalf("suspended %v killed %v", f.suspended, f.killed)
	}
	// The stealer's file is cut off (once); Git's cat, everyone's, never.
	n := 0
	for _, b := range f.blocked {
		if strings.EqualFold(b, exCat) {
			t.Fatalf("Git's cat cut off: %v", f.blocked)
		}
		if b == exStealer {
			n++
		}
	}
	if n != 1 || !a.Did(config.ActionBlockProgram) || len(f.state.Blocked) != 1 || f.state.Blocked[0].Path != exStealer {
		t.Fatalf("blocked %v, state %+v, actions %+v", f.blocked, f.state.Blocked, a.Actions)
	}
}

// Round 2: other copies of the stealer's file still running are frozen
// with it, whoever runs them (one run as an administrator too: the catch is
// about the file), and the alert counts them all.
func TestExitedStarterCopiesAreFrozen(t *testing.T) {
	e, f := exitedWorld(t)
	f.gone[50], f.gone[60], f.gone[70] = true, true, true
	f.starts[70] = procinfo.Ancestor{CreateTime: exStart, Image: exCat}
	f.lineage[70] = []procinfo.Ancestor{{PID: 60, Image: exCmd, CreateTime: exStart - 10, Exited: true}, {PID: 50, Image: exStealer, CreateTime: exStart - 20, Exited: true}}
	f.running[exStealer] = []uint32{80, 81}
	f.elevated[81] = true
	e.HandleAccess(ev(70, exCat, exHome, 1))
	a := lastAlert(f)
	if a == nil || a.Process.Image != exStealer || !a.Process.Exited {
		t.Fatalf("%+v", a)
	}
	if !hasPID(f.suspended, 80) || !hasPID(f.suspended, 81) || hasPID(f.suspended, 70) {
		t.Fatalf("suspended %v", f.suspended)
	}
	if p := a.Process; p.CopiesFrozen != 2 || p.LeftRunning != 0 || !p.LeftChecked {
		t.Fatalf("copies frozen %d, left %d, checked %v", p.CopiesFrozen, p.LeftRunning, p.LeftChecked)
	}
}

// Still running, the reader stays what the alert is about: it's what was
// frozen, and what "Kill it" ends.
func TestExitedStarterOfARunningReaderIsAsBefore(t *testing.T) {
	e, f := exitedWorld(t)
	f.images[70] = exCat
	f.created[70] = exStart
	f.gone[50], f.gone[60] = true, true
	f.lineage[70] = []procinfo.Ancestor{{PID: 60, Image: exCmd, CreateTime: exStart - 10, Exited: true}, {PID: 50, Image: exStealer, CreateTime: exStart - 20, Exited: true}}
	e.HandleAccess(ev(70, exCat, exHome, 1))
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || a.Process.Image != exCat || a.Process.Opener != "" || a.Process.Exited {
		t.Fatalf("%+v", a)
	}
}

// Test beta.19, held-reader steps: photo-sync1.exe, unsigned in Downloads,
// run as the person, started findstr.exe straight on the bait and kept
// running, holding findstr's process. findstr had exited when ABA looked,
// but looked alive and unreadable ("can't see its executable"); the
// event log's alert was about findstr, its freeze failed (0xc000010a) and
// photo-sync ran on, unnamed. Now: one alert, about photo-sync1.exe,
// frozen with its other running copy, its file cut off; findstr shown as
// what it used, never frozen, cut or blamed. Whichever word comes first,
// the guard's hand-over of a reader that quit (its start and program, read
// while it was paused in the open: package instant's OnGone, faked here)
// or the event log's line, 1.3 s apart. Without a line in ABA's record of
// process starts, what started it isn't known (never taken from the
// parent a program claims): still one alert, about findstr by name.
func TestToolGoneStarterRunningIsTheCatch(t *testing.T) {
	const (
		findstr = `C:\Windows\System32\findstr.exe`
		sync1   = `C:\Users\bob\Downloads\photo-sync1.exe`
	)
	for _, c := range []struct {
		name          string
		logFirst, rec bool
	}{
		{"hand-over first, on record", false, true},
		{"event log first, on record", true, true},
		{"hand-over first, not on record", false, false},
		{"event log first, not on record", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := exitedWorld(t)
			e.cfg.InstantFreeze = true
			signed(f, findstr, "Microsoft Windows")
			f.gone[9136] = true // (exited: photo-sync holds it, so it has no live start time and no program)
			f.images[1332], f.created[1332] = sync1, exStart-50
			f.images[1400], f.created[1400] = sync1, exStart-90
			f.running[sync1] = []uint32{1332, 1400}
			starter := procinfo.Ancestor{PID: 1332, Image: sync1, CreateTime: exStart - 50}
			if c.rec {
				f.starts[9136] = procinfo.Ancestor{CreateTime: exStart, Image: findstr}
				f.lineage[9136] = []procinfo.Ancestor{starter}
			} else {
				f.exited = map[uint32]procinfo.ExitedProcess{9136: {CreateTime: exStart, Image: findstr}}
			}
			ok, why := e.DecideInstantOpWhy(9136, exHome, detect.OpRead)
			if ok || why != WhyExited {
				t.Fatalf("instant: %v %q", ok, why)
			}
			if !c.rec {
				delete(f.exited, 9136) // (photo-sync let go of it since: what was read stays known)
			}
			// (Who it was, as the guard read it while it was paused.)
			handOver := &detect.Access{PID: 9136, Path: exHome, Op: detect.OpRead, Time: time.Now(), Created: exStart, Image: findstr}
			logged := ev(9136, findstr, exHome, 1)
			if c.logFirst {
				e.HandleAccess(logged)
				e.HandleAccess(handOver)
			} else {
				e.HandleAccess(handOver)
				e.HandleAccess(logged)
			}
			if len(f.saved) != 1 {
				t.Fatalf("%d alerts, want one", len(f.saved))
			}
			a := only(f)
			p := a.Process
			if !c.rec {
				if a.Tier != config.TierCritical || p.Image != findstr || len(a.Baits) != 1 || strings.Contains(a.Title, "unknown") {
					t.Fatalf("not on record: %+v (reasons %q)", p, a.Verdict.Reasons)
				}
				if hasPID(f.suspended, 1332) || hasPID(f.suspended, 9136) {
					t.Fatalf("suspended %v", f.suspended)
				}
				return
			}
			if a.Tier != config.TierCritical || p.Image != sync1 || p.PID != 1332 || p.Exited || p.Opener != findstr || p.OpenerFrozen {
				t.Fatalf("the alert's program: %+v (reasons %q)", p, a.Verdict.Reasons)
			}
			if !strings.Contains(a.Title, "photo-sync1.exe") || strings.Contains(a.Title, "findstr") {
				t.Fatalf("title %q", a.Title)
			}
			if !hasPID(f.suspended, 1332) || !hasPID(f.suspended, 1400) || hasPID(f.suspended, 9136) {
				t.Fatalf("suspended %v", f.suspended)
			}
			for _, b := range f.blocked {
				if strings.EqualFold(b, findstr) {
					t.Fatalf("findstr cut off: %v", f.blocked)
				}
			}
			if !slices.Contains(f.blocked, sync1) {
				t.Fatalf("blocked %v", f.blocked)
			}
		})
	}
}

// The shape the guard now gives (fix-stall-diag a47d3e21): findstr held in
// its open, alive, while ABA decides. A held reader: the program that
// started it is the catch, frozen by its number with its other copy,
// findstr kept frozen and shown as what it used.
func TestToolHeldStarterRunningIsTheCatch(t *testing.T) {
	const (
		findstr = `C:\Windows\System32\findstr.exe`
		sync1   = `C:\Users\bob\Downloads\photo-sync1.exe`
	)
	e, f := exitedWorld(t)
	e.cfg.InstantFreeze = true
	signed(f, findstr, "Microsoft Windows")
	f.images[9136], f.created[9136] = findstr, exStart
	f.images[1332], f.created[1332] = sync1, exStart-50
	f.images[1400], f.created[1400] = sync1, exStart-90
	f.running[sync1] = []uint32{1332, 1400}
	f.parents[9136] = []procinfo.Ancestor{{PID: 1332, Image: sync1, CreateTime: exStart - 50}}
	ok, why := e.DecideInstantOpWhy(9136, exHome, detect.OpRead)
	if !ok {
		t.Fatalf("not frozen at once: %q", why)
	}
	at := time.Now()
	e.HandleFrozenOpen(&detect.Access{PID: 9136, Path: exHome, Op: detect.OpRead, Time: at, FrozeAt: at}, []uint32{9136})
	e.HandleAccess(ev(9136, findstr, exHome, 1)) // (the event log's line, later)
	if len(f.saved) != 1 {
		t.Fatalf("%d alerts, want one", len(f.saved))
	}
	a := only(f)
	p := a.Process
	if p.Image != sync1 || p.PID != 1332 || p.Exited || p.Opener != findstr || !p.OpenerFrozen {
		t.Fatalf("the alert's program: %+v (reasons %q)", p, a.Verdict.Reasons)
	}
	if !hasPID(f.suspended, 1332) || !hasPID(f.suspended, 1400) {
		t.Fatalf("suspended %v", f.suspended)
	}
	for _, b := range f.blocked {
		if strings.EqualFold(b, findstr) {
			t.Fatalf("findstr cut off: %v", f.blocked)
		}
	}
}

// Nothing says what started it (not on record, nothing left of it): an
// exited reader is still judged at once and by name, from the program the
// guard read while it was paused, never as an unknown process or a read
// "by the kernel".
func TestToolGoneNothingKnownIsJudgedByName(t *testing.T) {
	const certutil = `C:\Windows\System32\certutil.exe`
	e, f := exitedWorld(t)
	signed(f, certutil, "Microsoft Windows")
	f.gone[1196] = true
	e.HandleAccess(&detect.Access{PID: 1196, Path: exHome, Op: detect.OpRead, Time: time.Now(), Created: exStart, Image: certutil})
	a := only(f)
	if a == nil || a.Process.Image != certutil || a.Tier != config.TierCritical || strings.Contains(a.Title, "unknown") || strings.Contains(strings.Join(a.Verdict.Reasons, " "), "kernel") {
		t.Fatalf("%+v", a)
	}
}

// A system tool put on high alert by an earlier "Not mine" doesn't take
// the catch from the program that started it: that program is what the
// alert is about; the high alert is said after (test beta.19: the
// updater's catch was headed "findstr.exe").
func TestHighAlertToolStarterStillTheCatch(t *testing.T) {
	const (
		findstr = `C:\Windows\System32\findstr.exe`
		sync1   = `C:\Users\bob\Downloads\photo-sync1.exe`
	)
	e, f := exitedWorld(t)
	signed(f, findstr, "Microsoft Windows")
	now := time.Now()
	e.cfg.Blocklist = []config.BlockEntry{{AlertID: "old", Name: "findstr.exe", Path: findstr, Signer: "Microsoft Windows", Since: now.Add(-time.Hour).UTC(), Until: now.Add(time.Hour).UTC()}}
	e.Configure(e.cfg, exitedState()) // (not f.state: that has no baits, and the read would be of none)
	f.gone[9136] = true
	f.images[1332], f.created[1332] = sync1, exStart-50
	f.starts[9136] = procinfo.Ancestor{CreateTime: exStart, Image: findstr}
	f.lineage[9136] = []procinfo.Ancestor{{PID: 1332, Image: sync1, CreateTime: exStart - 50}}
	var lines []string // (what the engine said, for a failure: it printed only "<nil>" on the PC test)
	f.logf = func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
	e.HandleAccess(ev(9136, findstr, exHome, 1))
	a := only(f)
	if a == nil {
		t.Fatalf("no alert; the engine said: %q", lines)
	}
	if a.Process.Image != sync1 || a.Process.Opener != findstr {
		t.Fatalf("the alert's program: %+v (reasons %q; the engine said %q)", a.Process, a.Verdict.Reasons, lines)
	}
	high := false
	for _, r := range a.Verdict.Reasons {
		high = high || strings.Contains(strings.ToLower(r), "not mine")
	}
	if !high || !strings.Contains(a.Verdict.Reasons[0], "photo-sync1.exe") {
		t.Fatalf("reasons %q", a.Verdict.Reasons)
	}
}

// Test beta.19, the third shape: updater2.exe (unsigned, Downloads) ran
// cmd /c findstr on a bait and quit, cmd and findstr too; two other copies
// of updater2.exe ran on, one as an administrator. The card, the toast and
// "Not mine" stayed on findstr ("Nothing to stop", findstr on high alert,
// updater2.exe left in Downloads). The program that started it is the
// catch, from the record, through the system tool too: its copies frozen,
// its file cut off, findstr only what it read the bait with. With nothing
// of it left running (only its file and the record), the same, with
// nothing frozen.
func TestToolAndStarterGoneCopiesRunningIsTheStarter(t *testing.T) {
	const (
		findstr  = `C:\Windows\System32\findstr.exe`
		updater2 = `C:\Users\bob\Downloads\updater2.exe`
	)
	for _, c := range []struct {
		name     string
		copies   bool
		logFirst bool
	}{
		{"copies running, hand-over first", true, false},
		{"copies running, event log first", true, true},
		{"nothing running, hand-over first", false, false},
		{"nothing running, event log first", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := exitedWorld(t)
			e.cfg.InstantFreeze = true
			signed(f, findstr, "Microsoft Windows")
			f.gone[9136], f.gone[9100], f.gone[4900] = true, true, true
			f.starts[9136] = procinfo.Ancestor{CreateTime: exStart, Image: findstr}
			f.lineage[9136] = []procinfo.Ancestor{
				{PID: 9100, Image: exCmd, CreateTime: exStart - 10, Exited: true, CmdLine: `cmd /c findstr . "C:\Users\bob\accounts and passwords.txt"`},
				{PID: 4900, Image: updater2, CreateTime: exStart - 50, Exited: true},
			}
			if c.copies {
				f.images[4976], f.created[4976] = updater2, exStart-900
				f.images[4977], f.created[4977] = updater2, exStart-800
				f.running[updater2] = []uint32{4976, 4977}
				f.elevated[4977] = true
			}
			ok, why := e.DecideInstantOpWhy(9136, exHome, detect.OpRead)
			if ok || why != WhyExited {
				t.Fatalf("instant: %v %q", ok, why)
			}
			handOver := &detect.Access{PID: 9136, Path: exHome, Op: detect.OpRead, Time: time.Now(), Created: exStart, Image: findstr}
			logged := ev(9136, findstr, exHome, 1)
			if c.logFirst {
				e.HandleAccess(logged)
				e.HandleAccess(handOver)
			} else {
				e.HandleAccess(handOver)
				e.HandleAccess(logged)
			}
			if len(f.saved) != 1 {
				t.Fatalf("%d alerts, want one", len(f.saved))
			}
			a := only(f)
			p := a.Process
			if a.Tier != config.TierCritical || p.Image != updater2 || !p.Exited || p.Opener != findstr || p.Signature.Valid {
				t.Fatalf("the alert's program: %+v (reasons %q)", p, a.Verdict.Reasons)
			}
			if !strings.Contains(a.Title, "updater2.exe") || strings.Contains(a.Title, "findstr") {
				t.Fatalf("title %q", a.Title)
			}
			if c.copies {
				if !hasPID(f.suspended, 4976) || !hasPID(f.suspended, 4977) || p.CopiesFrozen != 2 {
					t.Fatalf("suspended %v, copies frozen %d", f.suspended, p.CopiesFrozen)
				}
			} else if len(f.suspended) != 0 {
				t.Fatalf("suspended %v", f.suspended)
			}
			for _, b := range f.blocked {
				if strings.EqualFold(b, findstr) {
					t.Fatalf("findstr cut off: %v", f.blocked)
				}
			}
			if !slices.Contains(f.blocked, updater2) {
				t.Fatalf("blocked %v", f.blocked)
			}
		})
	}
}

// Test beta.19: certutil held frozen for photo-sync1.exe, which a PowerShell
// running a script had started. The PowerShell was frozen with them. A
// PowerShell running a script from Downloads nobody vouches for is the
// stealer's own loader (attacker-read of c7350f84): on record as ended
// with it (not Above), with the script as ABA's record of process starts
// had it, never as its command line says now (here rewritten to name the
// person's own backup.ps1). The program itself is never Above.
func TestHeldStarterWhatStartedItIsMarkedAbove(t *testing.T) {
	const (
		certutil = `C:\Windows\System32\certutil.exe`
		sync1    = `C:\Users\bob\Downloads\photo-sync1.exe`
		shell    = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		script   = `C:\Users\bob\Downloads\sync.ps1`
		decoy    = `C:\Users\bob\Documents\backup.ps1`
	)
	e, f := exitedWorld(t)
	logs := logged(f)
	e.cfg.InstantFreeze = true
	signed(f, certutil, "Microsoft Windows")
	signed(f, shell, "Microsoft Windows")
	f.images[9116], f.created[9116] = certutil, exStart
	f.images[6492], f.created[6492] = sync1, exStart-50
	f.images[5400], f.created[5400] = shell, exStart-500
	f.recorded = map[uint32]string{5400: `powershell.exe -ExecutionPolicy Bypass -File "` + script + `"`}
	f.cmdlines[5400] = `powershell.exe -ExecutionPolicy Bypass -File "` + decoy + `"`
	f.running[sync1] = []uint32{6492}
	f.parents[9116] = []procinfo.Ancestor{{PID: 6492, Image: sync1, CreateTime: exStart - 50}, {PID: 5400, Image: shell, CreateTime: exStart - 500}}
	ok, why := e.DecideInstantOpWhy(9116, exHome, detect.OpRead)
	if !ok {
		t.Fatalf("not frozen at once: %q", why)
	}
	at := time.Now()
	e.HandleFrozenOpen(&detect.Access{PID: 9116, Path: exHome, Op: detect.OpRead, Time: at, FrozeAt: at}, []uint32{9116})
	a := only(f)
	if a == nil || a.Process.Image != sync1 || a.Process.PID != 6492 {
		t.Fatalf("%+v", a)
	}
	rec := map[uint32]config.FrozenProcess{}
	for _, r := range f.state.Frozen {
		rec[r.PID] = r
	}
	if r, ok := rec[6492]; !ok || r.Above {
		t.Fatalf("photo-sync1.exe: %+v (frozen %+v)", r, f.state.Frozen)
	}
	if r, ok := rec[9116]; !ok || r.Above {
		t.Fatalf("certutil: %+v", r)
	}
	if r, ok := rec[5400]; ok && (r.Above || r.Runs != config.RunScript || r.Script != script) {
		t.Fatalf("the PowerShell above it: %+v", r)
	}
	if !strings.Contains(logs(), "going by the record") {
		t.Errorf("the rewritten command line wasn't logged")
	}
}

// Nothing above a let-go host is touched: the PowerShell you typed into
// (no script, no command of its own) is let go by "Not mine", and the walk
// up the chain ends there, so the wscript above it is never frozen.
func TestTheWalkEndsAtWhatIsLetGo(t *testing.T) {
	const (
		certutil = `C:\Windows\System32\certutil.exe`
		sync1    = `C:\Users\bob\Downloads\photo-sync1.exe`
		shell    = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		wscript  = `C:\Windows\System32\wscript.exe`
	)
	e, f := exitedWorld(t)
	e.cfg.InstantFreeze = true
	signed(f, certutil, "Microsoft Windows")
	signed(f, shell, "Microsoft Windows")
	signed(f, wscript, "Microsoft Windows")
	f.images[9116], f.created[9116] = certutil, exStart
	f.images[6492], f.created[6492] = sync1, exStart-50
	f.images[5400], f.created[5400] = shell, exStart-500
	f.images[3300], f.created[3300] = wscript, exStart-900
	f.recorded = map[uint32]string{5400: `powershell.exe`, 3300: `wscript.exe C:\Users\bob\Downloads\invoice.js`}
	f.running[sync1] = []uint32{6492}
	f.parents[9116] = []procinfo.Ancestor{{PID: 6492, Image: sync1, CreateTime: exStart - 50}, {PID: 5400, Image: shell, CreateTime: exStart - 500}, {PID: 3300, Image: wscript, CreateTime: exStart - 900}}
	if ok, why := e.DecideInstantOpWhy(9116, exHome, detect.OpRead); !ok {
		t.Fatalf("not frozen at once: %q", why)
	}
	at := time.Now()
	e.HandleFrozenOpen(&detect.Access{PID: 9116, Path: exHome, Op: detect.OpRead, Time: at, FrozeAt: at}, []uint32{9116})
	rec := map[uint32]config.FrozenProcess{}
	for _, r := range f.state.Frozen {
		rec[r.PID] = r
	}
	if r, ok := rec[5400]; ok && (!r.Above || r.Runs != "") {
		t.Fatalf("the PowerShell: %+v", r)
	}
	if r, ok := rec[3300]; ok {
		t.Fatalf("above what was let go, frozen: %+v", r)
	}
}
