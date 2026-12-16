package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	blindPS     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	blindReg    = `C:\Windows\System32\reg.exe`
	blindExp    = `C:\Windows\explorer.exe`
	blindLoader = `C:\Users\bob\AppData\Local\Temp\setup_x64.exe`
)

// blindSetup is an engine whose fake knows Windows' own programs as signed.
func blindSetup(preset string) (*Engine, *fakeOps) {
	e, f := setup(preset)
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	for _, p := range []string{blindPS, blindReg, blindExp} {
		f.sigs[p] = ms
	}
	return e, f
}

// undoCounter is a change's Undo that counts its calls.
type undoCounter struct{ n int }

func (u *undoCounter) undo() (string, error) { u.n++; return "removed the exclusion", nil }

func exclusion(pid uint32, image, target string, u *undoCounter) *detect.Access {
	return &detect.Access{Op: detect.OpBlind, PID: pid, Image: image, Time: time.Now(), User: `PC\bob`,
		Blind: &detect.Blind{Kind: "exclusion", Key: "exclusion paths " + strings.ToLower(target), Target: target,
			What: "added an exclusion to Defender: the folder " + target, How: "Windows' WMI log", Restore: u.undo}}
}

// PowerShell, started by an unsigned loader in Temp, excludes a folder: both
// are frozen, the loader is the one shown, the exclusion is put back.
func TestBlinderFrozenAndPutBack(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200], f.images[100] = blindPS, blindLoader
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}, {PID: 50, Image: blindExp, CreateTime: 1}}
	u := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `C:\Users\bob\AppData\Local\Temp`, u))
	a := only(f)
	if a == nil || a.Kind != alerts.KindDefender || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if a.Process == nil || a.Process.Image != blindLoader || a.Process.PID != 100 {
		t.Fatalf("want the loader shown: %+v", a.Process)
	}
	if !a.Did(config.ActionFreeze) || !a.Did(config.ActionPutBack) || u.n != 1 {
		t.Fatalf("want frozen and put back (undo %d): %+v", u.n, a.Actions)
	}
	if !hasPID(f.suspended, 200) || !hasPID(f.suspended, 100) {
		t.Fatalf("want powershell and its loader frozen: %v", f.suspended)
	}
	if len(f.blocked) != 1 || f.blocked[0] != blindLoader {
		t.Fatalf("want only the loader cut off: %v", f.blocked)
	}
	if !strings.Contains(a.Title, "setup_x64.exe") || !strings.Contains(a.Summary, "put it back") {
		t.Fatalf("title %q summary %q", a.Title, a.Summary)
	}
	if !strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "how ABA knows") {
		t.Fatalf("reasons: %v", a.Verdict.Reasons)
	}

	// Its next change within the window joins the alert, and is put back too.
	u2 := &undoCounter{}
	second := exclusion(200, blindPS, `C:\ProgramData\x`, u2)
	e.HandleAccess(second)
	if len(f.saved) != 1 || u2.n != 1 {
		t.Fatalf("want one alert with both, both put back: %d alerts, undo %d", len(f.saved), u2.n)
	}
	if a := only(f); len(a.Baits) != 2 {
		t.Fatalf("want two changes on the alert: %+v", a.Baits)
	}

	// Reported again within seconds (Defender's log after the WMI one): once.
	// (A second report of a change carries that change's own time, from
	// before ABA put it back; one stamped after that is the change made
	// again, news (blind_readd_windows_test.go). Stamped with the clock
	// now, this passed only when Windows' clock hadn't ticked since the undo.)
	u3 := &undoCounter{}
	repeat := exclusion(200, blindPS, `C:\ProgramData\x`, u3)
	repeat.Time = second.Time
	e.HandleAccess(repeat)
	if u3.n != 0 || len(only(f).Baits) != 2 {
		t.Fatalf("want the repeat dropped: undo %d, %d changes", u3.n, len(only(f).Baits))
	}
}

// You, at an administrator console: told, nothing frozen, nothing undone.
func TestBlinderFromExplorerWarns(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200] = blindPS
	f.parents[200] = []procinfo.Ancestor{{PID: 50, Image: blindExp, CreateTime: 1}}
	u := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `D:\dev`, u))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || len(f.suspended) != 0 || u.n != 0 || a.Did(config.ActionPutBack) {
		t.Fatalf("want a warning only: %+v suspended %v undo %d", a, f.suspended, u.n)
	}
	if !strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "Manage settings > Exclusions") {
		t.Fatalf("want how to undo it yourself: %v", a.Verdict.Reasons)
	}
}

// What Tamper Protection stopped is reported (a program tried), not undone.
func TestBlockedChangeIsNotUndone(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[100] = blindLoader
	u := &undoCounter{}
	oa := &detect.Access{Op: detect.OpBlind, PID: 100, Image: blindLoader, Time: time.Now(),
		Blind: &detect.Blind{Kind: "protection", Key: "protection disablerealtimemonitoring", Target: "real-time protection",
			What: "tried to switch off Defender's real-time protection", Blocked: true, Restore: u.undo}}
	e.HandleAccess(oa)
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || a.Did(config.ActionPutBack) || u.n != 0 {
		t.Fatalf("want it frozen, nothing undone: %+v undo %d", a, u.n)
	}
	if !strings.Contains(a.Title, "tried to switch Defender off") {
		t.Fatalf("title %q", a.Title)
	}
}

// reg.exe that has exited, started by a loader that has too: found through
// the record of what started what; nothing to freeze, still put back.
func TestExitedRegWriterFoundByLineage(t *testing.T) {
	e, f := blindSetup("balanced")
	f.gone[300], f.gone[100] = true, true
	f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 7}}
	u := &undoCounter{}
	oa := &detect.Access{Op: detect.OpBlind, PID: 300, Image: blindReg, Created: 5, Time: time.Now(),
		Blind: &detect.Blind{Kind: "abe", Key: `policy hklm\software\policies\google\chrome\applicationboundencryptionenabled`, Target: "Chrome",
			Setting: `HKLM\SOFTWARE\Policies\Google\Chrome\ApplicationBoundEncryptionEnabled`, Strong: true,
			What: "switched off Chrome's App-Bound Encryption", Restore: u.undo}}
	e.HandleAccess(oa)
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || u.n != 1 || len(f.suspended) != 0 {
		t.Fatalf("want critical, put back, nothing to freeze: %+v undo %d suspended %v", a, u.n, f.suspended)
	}
	if a.Process == nil || a.Process.Image != blindLoader || !a.Process.Exited || a.Process.PID != 0 {
		t.Fatalf("want the exited loader shown: %+v", a.Process)
	}
}

// Nobody known (no PID): a strong change is critical and undone anyway.
func TestStrongChangeByNobodyKnown(t *testing.T) {
	e, f := blindSetup("balanced")
	u := &undoCounter{}
	e.HandleAccess(&detect.Access{Op: detect.OpBlind, Time: time.Now(),
		Blind: &detect.Blind{Kind: "browser-file", Key: `file c:\program files\google\chrome\application\version.dll`, Target: "Chrome",
			Setting: `C:\Program Files\Google\Chrome\Application\version.dll`, Strong: true,
			What: "put a file nothing vouches for in Chrome's install folder", Restore: u.undo}})
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || a.Process != nil || u.n != 1 {
		t.Fatalf("want critical and undone: %+v undo %d", a, u.n)
	}
	if !strings.HasPrefix(a.Verdict.Reasons[0], "A program running as administrator") {
		t.Fatalf("reasons: %v", a.Verdict.Reasons)
	}
}

func TestBlinderIgnoredByRule(t *testing.T) {
	e, f := blindSetup("balanced")
	e.cfg.Ignore = []config.IgnoreRule{{Path: blindLoader, Baits: []string{ProtectionChange}}}
	e.Configure(e.cfg, stateWithAll())
	f.images[200], f.images[100] = blindPS, blindLoader
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
	u := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `C:\x`, u))
	if len(f.saved) != 0 || u.n != 0 || len(f.suspended) != 0 {
		t.Fatalf("want it ignored: %d alerts, undo %d", len(f.saved), u.n)
	}
}

// The same PID reused by another program after the change: not touched.
func TestBlinderPIDReused(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200] = `C:\Program Files\Other\other.exe`
	u := &undoCounter{}
	oa := exclusion(200, blindLoader, `C:\x`, u)
	oa.Created = 42 // (the fake's live one started at 1)
	e.HandleAccess(oa)
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || len(f.suspended) != 0 || u.n != 1 {
		t.Fatalf("want critical, undone, nobody frozen: %+v suspended %v", a, f.suspended)
	}
	if a.Process == nil || a.Process.Image != blindLoader || a.Process.PID != 0 {
		t.Fatalf("want the exited writer shown by its file: %+v", a.Process)
	}
}

// The same loader run again (a new process of the same file) after the
// first was dealt with: its own alert, and it's frozen too.
func TestBlinderRunAgainIsFrozenAgain(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200], f.images[100] = blindPS, blindLoader
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
	e.HandleAccess(exclusion(200, blindPS, `C:\a`, &undoCounter{}))
	f.gone[100], f.gone[200] = true, true // (killed)
	f.images[300], f.images[110] = blindReg, blindLoader
	f.parents[300] = []procinfo.Ancestor{{PID: 110, Image: blindLoader, CreateTime: 1}}
	u := &undoCounter{}
	oa := exclusion(300, blindReg, `C:\b`, u)
	oa.Blind.Key = "other"
	e.HandleAccess(oa)
	if len(f.saved) != 2 || u.n != 1 || !hasPID(f.suspended, 110) || !hasPID(f.suspended, 300) {
		t.Fatalf("want a second alert with the new copy frozen: %d alerts, suspended %v, undo %d", len(f.saved), f.suspended, u.n)
	}
}

// reg.exe that has exited, with nothing known of what started it (the change
// was made while ABA was stopped): the tool isn't called a stealer.
func TestOnlyTheToolKnown(t *testing.T) {
	e, f := blindSetup("balanced")
	f.gone[300] = true
	u := &undoCounter{}
	e.HandleAccess(&detect.Access{Op: detect.OpBlind, PID: 300, Image: blindReg, Created: 5, Time: time.Now(),
		Blind: &detect.Blind{Kind: "abe", Key: "k", Target: "Chrome", Setting: `HKLM\SOFTWARE\Policies\Google\Chrome\ApplicationBoundEncryptionEnabled`,
			Strong: true, What: "switched off Chrome's App-Bound Encryption", Restore: u.undo}})
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || u.n != 1 || a.Title != "Something switched off Chrome's password protection (with reg.exe)" {
		t.Fatalf("alert: %+v (title %q) undo %d", a, a.Title, u.n)
	}
	if len(f.blocked) != 0 {
		t.Fatalf("Windows' own reg.exe cut off: %v", f.blocked)
	}
}

const blindSc = `C:\Windows\System32\sc.exe`

// eventLogStop is the Event Log watch's word that sc.exe (pid; 0: nobody
// known) stopped Windows' Event Log, and ABA started it again.
func eventLogStop(pid uint32) *detect.Access {
	oa := &detect.Access{Op: detect.OpBlind, Time: time.Now(),
		Blind: &detect.Blind{Kind: "eventlog", Key: "eventlog-stop", Target: "Windows Event Log",
			Setting: "Windows Event Log (the EventLog service)",
			What:    "stopped Windows' Event Log, which ABA reads to see which program opens a bait",
			Done:    "ABA started Windows' Event Log again"}}
	if pid != 0 {
		oa.PID, oa.Image, oa.Created = pid, blindSc, 5
		oa.Blind.How = `ABA's record of program starts: it ran "sc stop eventlog" at 08:37:29`
	}
	return oa
}

// F3 (PC test 2026-12-14): a miner stopped Windows' Event Log. sc.exe, run
// by an unsigned program in Temp, did it: the program is named, frozen as
// one that blinded Defender, cut off, and the alert says ABA started the
// log again.
func TestEventLogStopperIsNamedAndFrozen(t *testing.T) {
	e, f := blindSetup("balanced")
	f.sigs[blindSc] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.gone[300] = true
	f.images[100] = blindLoader
	f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
	f.parents[100] = []procinfo.Ancestor{{PID: 50, Image: blindExp, CreateTime: 1}}
	e.HandleAccess(eventLogStop(300))
	a := only(f)
	if a == nil || a.Kind != alerts.KindDefender || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if a.Process == nil || a.Process.Image != blindLoader {
		t.Fatalf("want the program behind sc.exe shown: %+v", a.Process)
	}
	if !a.Did(config.ActionFreeze) || !hasPID(f.suspended, 100) {
		t.Fatalf("want it frozen: %+v suspended %v", a.Actions, f.suspended)
	}
	if !strings.Contains(a.Title, "stopped Windows' Event Log") || !strings.Contains(a.Summary, "ABA started Windows' Event Log again") {
		t.Fatalf("title %q summary %q", a.Title, a.Summary)
	}
	if r := strings.Join(a.Verdict.Reasons, "|"); !strings.Contains(r, "sc stop eventlog") || !strings.Contains(r, "leave no trace") {
		t.Fatalf("reasons: %v", a.Verdict.Reasons)
	}
	if len(a.Baits) != 1 || a.Baits[0].Name != "Windows Event Log" {
		t.Fatalf("hit: %+v", a.Baits)
	}
}

// Nobody ABA can name (the record has no command line that did it): told
// as "something", never a guess, nothing frozen; still says it was started
// again.
func TestEventLogStopByNobodyKnown(t *testing.T) {
	e, f := blindSetup("balanced")
	e.HandleAccess(eventLogStop(0))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || a.Process != nil || len(f.suspended) != 0 {
		t.Fatalf("want a warning naming nobody: %+v suspended %v", a, f.suspended)
	}
	if a.Title != "Something stopped Windows' Event Log" || !strings.Contains(a.Summary, "started Windows' Event Log again") {
		t.Fatalf("title %q summary %q", a.Title, a.Summary)
	}
}

// You stopped it yourself, at an administrator console: told, not frozen.
func TestEventLogStopFromYourConsoleWarns(t *testing.T) {
	e, f := blindSetup("balanced")
	f.sigs[blindSc] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.images[300] = blindSc
	f.parents[300] = []procinfo.Ancestor{{PID: 200, Image: blindPS, CreateTime: 1}, {PID: 50, Image: blindExp, CreateTime: 1}}
	f.images[200] = blindPS
	e.HandleAccess(eventLogStop(300))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || len(f.suspended) != 0 {
		t.Fatalf("want a warning only: %+v suspended %v", a, f.suspended)
	}
}

// kernelOffOps is fakeOps on a PC whose kernel record of process starts
// isn't running (detached_live.go's KernelStarts, unchecked).
type kernelOffOps struct{ *fakeOps }

func (kernelOffOps) KernelOffspring(uint32, int64) ([]Offspring, bool) { return nil, false }

func blindChange(kind string, pid uint32, image string) *detect.Access {
	if kind == "eventlog" {
		oa := eventLogStop(pid)
		oa.Image = image
		return oa
	}
	return &detect.Access{Op: detect.OpBlind, PID: pid, Image: image, Created: 5, Time: time.Now(), User: `PC\bob`,
		Blind: &detect.Blind{Kind: kind, Key: kind + " test", Target: `C:\x`, Setting: `C:\x`,
			What: "changed something (" + kind + ")", How: "Windows' own log"}}
}

func TestProtectionChangeStarterFollowsTheKernel(t *testing.T) {
	writers := map[string]string{"exclusion": blindPS, "protection": blindPS, "abe": blindReg, "browser-file": blindPS, "eventlog": blindSc}
	for _, kind := range []string{"exclusion", "protection", "abe", "browser-file", "eventlog"} {
		for _, c := range []struct {
			name      string
			live      bool // the writer still runs (its parent is Windows' own word)
			confirmed bool // the kernel's own starts confirm the starter
			kernel    bool // the kernel's own record of starts is being read
			frozen    bool // the starter is judged, frozen and cut off
			want      string
		}{
			{"exited, confirmed", false, true, true, true, ""},
			{"exited, unconfirmed", false, false, true, false, "doesn't confirm it"},
			{"exited, kernel off", false, false, false, false, "wasn't running"},
			{"running", true, true, true, true, ""},
			{"running, kernel off", true, false, false, true, ""},
		} {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				e, f := blindSetup("balanced")
				if !c.kernel {
					e.Ops = kernelOffOps{f}
				}
				w := writers[kind]
				f.sigs[blindSc] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
				f.sigs[w] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
				f.images[100] = blindLoader
				if c.live {
					f.images[300], f.created = w, map[uint32]int64{300: 5}
					f.parents[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
					f.origins = map[uint32]originAnswer{300: {confirmed: c.confirmed}}
				} else {
					f.gone[300] = true
					f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1, Unconfirmed: !c.confirmed}}
				}
				f.parents[100] = []procinfo.Ancestor{{PID: 50, Image: blindExp, CreateTime: 1}}
				e.HandleAccess(blindChange(kind, 300, w))
				a := only(f)
				if a == nil || a.Kind != alerts.KindDefender {
					t.Fatalf("alert: %+v", a)
				}
				r := strings.Join(a.Verdict.Reasons, "|")
				if c.frozen {
					if a.Tier != config.TierCritical || !hasPID(f.suspended, 100) || !hasString(f.blocked, blindLoader) ||
						a.Process == nil || a.Process.Image != blindLoader || strings.Contains(r, "unconfirmed") {
						t.Fatalf("want the starter judged, frozen, cut off and shown: tier %s suspended %v blocked %v process %+v reasons %v",
							a.Tier, f.suspended, f.blocked, a.Process, a.Verdict.Reasons)
					}
					return
				}
				if hasPID(f.suspended, 100) || hasString(f.blocked, blindLoader) {
					t.Fatalf("the unconfirmed starter was acted on: suspended %v blocked %v", f.suspended, f.blocked)
				}
				if a.Process != nil && a.Process.Image == blindLoader {
					t.Fatalf("the unconfirmed starter is shown as the one that did it: %+v", a.Process)
				}
				if !strings.Contains(r, "unconfirmed") || !strings.Contains(r, "setup_x64.exe (pid 100)") || !strings.Contains(r, c.want) ||
					!strings.Contains(r, "nothing was done to it") {
					t.Fatalf("reasons: %v", a.Verdict.Reasons)
				}
			})
		}
	}
}
