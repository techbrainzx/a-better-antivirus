package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Security review 2026-12-14, U02 round 2 (the logic is the same on every
// system; macOS feeds it): a flood that blinds the watch, split over
// several processes, names them together and deals with them like a
// program going for ABA's eyes.

func floodAlerts(f *fakeOps) []*alerts.Alert {
	var out []*alerts.Alert
	for _, a := range f.saved {
		if a.Kind == alerts.KindDefender {
			out = append(out, a)
		}
	}
	return out
}

func suspendedHas(f *fakeOps, pid uint32) bool {
	for _, p := range f.suspended {
		if p == pid {
			return true
		}
	}
	return false
}

// The re-checker's case 4: one program starts three that share the flood.
// Grouped by what started them: one group, named, frozen with all three.
func TestSplitFloodIsNamedAndFrozen(t *testing.T) {
	e, f := setup("balanced")
	starter := `C:\Users\bob\AppData\Local\Temp\q\starter.exe`
	worker := `C:\Users\bob\AppData\Local\Temp\q\worker.exe`
	f.images[500] = starter
	explorer := procinfo.Ancestor{PID: 400, Image: `C:\Windows\explorer.exe`, CreateTime: 1}
	f.lineage[500] = []procinfo.Ancestor{explorer}
	for _, p := range []uint32{510, 520, 530} {
		f.images[p] = worker
		f.lineage[p] = []procinfo.Ancestor{{PID: 500, Image: starter, CreateTime: 1}, explorer}
	}
	groups := e.FloodBlinders(prods(510, 34000, 520, 33000, 530, 33000, 900, 2000), "test", time.Now())
	if len(groups) != 1 || groups[0].Starter.PID != 500 || len(groups[0].PIDs) != 3 {
		t.Fatalf("groups: %+v", groups)
	}
	if n := FloodNames(groups); len(n) != 1 || !strings.Contains(n[0], "starter.exe (pid 500) with 3 processes") {
		t.Fatalf("named: %v", n)
	}
	al := floodAlerts(f)
	if len(al) != 1 || al[0].Tier != config.TierCritical || !al[0].Did(config.ActionFreeze) {
		t.Fatalf("alerts: %+v", al)
	}
	for _, p := range []uint32{500, 510, 520, 530} {
		if !suspendedHas(f, p) {
			t.Fatalf("pid %d not frozen: %v", p, f.suspended)
		}
	}
}

// Three unrelated programs, a third each: no single one is behind most of
// it, all three are named, each dealt with.
func TestFloodOfThreeProgramsNamesAll(t *testing.T) {
	e, f := setup("balanced")
	// (Numbers far apart: the fake freezes a process's child pid+1 with it.)
	for i, p := range []uint32{610, 620, 630} {
		f.images[p] = `C:\Users\bob\Downloads\f` + string(rune('a'+i)) + `.exe`
	}
	groups := e.FloodBlinders(prods(610, 30000, 620, 30000, 630, 30000), "test", time.Now())
	if len(groups) != 3 {
		t.Fatalf("groups: %+v", groups)
	}
	if len(floodAlerts(f)) != 3 {
		t.Fatalf("alerts: %d", len(floodAlerts(f)))
	}
	for _, p := range []uint32{610, 620, 630} {
		if !suspendedHas(f, p) {
			t.Fatalf("pid %d not frozen", p)
		}
	}
}

// An installed, signed backup tool making the flood: told about, never
// frozen on this alone.
func TestFloodByAnInstalledToolIsOnlyTold(t *testing.T) {
	e, f := setup("balanced")
	tool := `C:\Program Files\Backup Co\backup.exe`
	signed(f, tool, "Backup Co Ltd")
	f.images[700] = tool
	groups := e.FloodBlinders(prods(700, 90000), "test", time.Now())
	if len(groups) != 1 {
		t.Fatalf("groups: %+v", groups)
	}
	for _, a := range floodAlerts(f) {
		if a.Tier == config.TierCritical || a.Did(config.ActionFreeze) {
			t.Fatalf("an installed backup tool: %+v", a)
		}
	}
	if len(f.suspended) != 0 {
		t.Fatalf("frozen: %v", f.suspended)
	}
}

// prods: pid, events pairs, as eslogger's tally gives them.
func prods(kv ...int) []FloodProducer {
	var out []FloodProducer
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, FloodProducer{PID: uint32(kv[i]), Events: kv[i+1]})
	}
	return out
}

// Round 3 (c): a flood by a known build, index or backup tool, or by a
// build the user typed, only warns, in every preset: never frozen,
// stopped, cut off or isolated, even under Strict.
func TestFloodByToolOrTypedBuildOnlyWarnsInEveryPreset(t *testing.T) {
	for _, preset := range []string{"balanced", "strict"} {
		for _, c := range []string{"tool", "typed", "typed-unsigned"} {
			e, f := setup(preset)
			var pid uint32 = 800
			switch c {
			case "tool":
				tool := `C:\Program Files\Backup Co\backup.exe`
				signed(f, tool, "Backup Co Ltd")
				f.images[pid] = tool
			default:
				// A compiler the user started from a terminal (unsigned in
				// the last case: a build of their own project).
				cc := `C:\Users\bob\proj\tools\build.exe`
				if c == "typed" {
					signed(f, cc, "Build Tools Inc")
				}
				f.images[pid] = cc
				f.lineage[pid] = []procinfo.Ancestor{{PID: 790, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 1},
					{PID: 400, Image: `C:\Windows\explorer.exe`, CreateTime: 1}}
			}
			if g := e.FloodBlinders(prods(int(pid), 90000), "test", time.Now()); len(g) != 1 {
				t.Fatalf("%s/%s groups: %+v", preset, c, g)
			}
			al := floodAlerts(f)
			if len(al) != 1 {
				t.Fatalf("%s/%s alerts: %d", preset, c, len(al))
			}
			a := al[0]
			if a.Tier == config.TierCritical || a.Did(config.ActionFreeze) || a.Did(config.ActionKill) || a.Did(config.ActionIsolate) {
				t.Fatalf("%s/%s: %+v", preset, c, a)
			}
			if len(f.suspended) != 0 || len(f.killed) != 0 || f.isolated != 0 || len(f.blocked) != 0 {
				t.Fatalf("%s/%s ops: suspended=%v killed=%v isolated=%d blocked=%v", preset, c, f.suspended, f.killed, f.isolated, f.blocked)
			}
		}
	}
}

// Round 4 (N3): a shell started by some other program (cmd /c, sh -c) is
// that program's, not a command you typed: a flood under it from a program
// nothing vouches for is critical and frozen. A typed build let off is
// frozen after all once a bait read unseen during the flood turns up.
func TestFloodUnderAProgramsShellIsNotTyped(t *testing.T) {
	e, f := setup("balanced")
	mal := `C:\Users\bob\Downloads\invoice.exe`
	flooder := `C:\Users\bob\AppData\Local\Temp\w\worker.exe`
	explorer := procinfo.Ancestor{PID: 400, Image: `C:\Windows\explorer.exe`, CreateTime: 1}
	f.images[880] = flooder
	f.lineage[880] = []procinfo.Ancestor{{PID: 870, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 1},
		{PID: 860, Image: mal, CreateTime: 1}, explorer}
	e.FloodBlinders(prods(880, 90000), "test", time.Now())
	al := floodAlerts(f)
	if len(al) != 1 || al[0].Tier != config.TierCritical || !suspendedHas(f, 880) {
		t.Fatalf("cmd /c by a program from Downloads: %+v (frozen %v)", al, f.suspended)
	}
}

func TestLetOffFloodFrozenOnAnUnseenRead(t *testing.T) {
	e, f := setup("balanced")
	cc := `C:\Users\bob\proj\tools\build.exe`
	f.images[800] = cc
	f.lineage[800] = []procinfo.Ancestor{{PID: 790, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 1},
		{PID: 400, Image: `C:\Windows\explorer.exe`, CreateTime: 1}}
	start := time.Now()
	e.FloodBlinders(prods(800, 90000), "test", start)
	if al := floodAlerts(f); len(al) != 1 || al[0].Tier == config.TierCritical || len(f.suspended) != 0 {
		t.Fatalf("a typed build: %+v", al)
	}
	e.FloodReadFound(`C:\Users\bob\Documents\Passwords.txt`, start)
	al := floodAlerts(f)
	crit := 0
	for _, a := range al {
		if a.Tier == config.TierCritical && strings.Contains(strings.Join(a.Verdict.Reasons, " "), "the program that read it wasn't seen, so ABA froze the one that caused the flood") {
			crit++
		}
	}
	if len(al) != 2 || crit != 1 || !suspendedHas(f, 800) {
		t.Fatalf("after an unseen read: %d alerts, %d critical (frozen %v)", len(al), crit, f.suspended)
	}
	// (Once: a second read doesn't deal with it again.)
	e.FloodReadFound(`C:\Users\bob\Documents\Passwords.txt`, start)
	if len(floodAlerts(f)) != 2 {
		t.Fatalf("dealt with twice")
	}
}

// Round 5: only a flood let off as typed is frozen when a bait read unseen
// turns up; a signed tool's (or Apple's own, built in, or covered by a rule
// of yours) is never blamed for a read it has nothing to do with.
func TestVouchedFloodNotBlamedForAnUnseenRead(t *testing.T) {
	e, f := setup("balanced")
	tool := `C:\Program Files\Backup Co\backup.exe`
	signed(f, tool, "Backup Co Ltd")
	f.images[700] = tool
	start := time.Now()
	e.FloodBlinders(prods(700, 90000), "test", start)
	e.FloodReadFound(`C:\Users\bob\Documents\Passwords.txt`, start)
	for _, a := range floodAlerts(f) {
		if a.Tier == config.TierCritical || a.Did(config.ActionFreeze) {
			t.Fatalf("a signed tool blamed: %+v", a)
		}
	}
	if len(f.suspended) != 0 {
		t.Fatalf("frozen: %v", f.suspended)
	}
}

// Round 5 (the re-checker's Q2a-5): a typed build's flood from a test
// program run by make, git or another system tool below the shell is still
// typed: below the shell any program is skipped, system or not.
func TestTypedBuildUnderASystemToolIsTyped(t *testing.T) {
	e, f := setup("strict")
	test := `C:\Users\bob\proj\out\unit_test.exe`
	f.images[800] = test
	f.lineage[800] = []procinfo.Ancestor{{PID: 795, Image: `C:\Windows\System32\make.exe`, CreateTime: 1},
		{PID: 790, Image: `C:\Windows\System32\cmd.exe`, CreateTime: 1},
		{PID: 400, Image: `C:\Windows\explorer.exe`, CreateTime: 1}}
	e.FloodBlinders(prods(800, 90000), "test", time.Now())
	al := floodAlerts(f)
	if len(al) != 1 || al[0].Tier == config.TierCritical || len(f.suspended) != 0 {
		t.Fatalf("make test: %+v (frozen %v)", al, f.suspended)
	}
}
